//! Tier-1 Single Application Runtime & Future `flutter_rust_bridge` v2 FFI Entrypoint (`crates/app-runtime/src/lib.rs`).
//!
//! Injects `Arc<dyn ClockPort>` strictly inside the runtime (`SEC-P4S1-03`) so untrusted UI/FFI
//! callers can NEVER spoof Spend PIN or rate-freshness timestamps.

pub mod ffi_cabi;
pub mod network;
pub mod outbox;
pub mod queries;
pub mod security;
pub mod townsquare_chat;
pub mod workshop_settings;

pub use adapter_merchant_delegation::ActiveDelegationSnapshot;
pub use townsquare_chat::{
    ChatGroupDto, EventRsvpSummaryDto, GroupChatMessageDto, LoadChatGroupsResponseDto,
    ModerationAuditEntryDto, TownsquareStateDto,
};
pub use workshop_settings::{
    LoadWorkshopToolsResponseDto, SettingsPreferencesDto, WorkshopCommunityInfoDto,
    WorkshopStewardDto, WorkshopToolDto,
};
pub use network::{
    FetchBlossomImageResponseDto, FlushOutboxResponseDto, HandlePutWireResponse,
    JoinCommunityLiveResponseDto, LiveNetworkTransport, MapBoundingBoxWire, MapMerchantPinWire,
    MapMerchantsWireResponse, Nip11PreviewResponseDto, PublicBtcFiatRateQuote, RedactedInviteCode,
    SyncActiveCommunityResponseDto, SyncConnectivity, SyncStatusDto,
    UploadBlossomImageResponseDto,
};
use adapter_admission::AdmissionAdapter;
use adapter_blossom_security::strip_image_metadata_strict;
use adapter_merchant_delegation::{MerchantDelegationAdapter, MerchantOperation};
use adapter_relay_sync::http_client::{
    build_handle_put_request_body, detect_image_magic_mime, sha256_hex,
    validate_blossom_origin_for_https, validate_http_header_value_strict,
    validate_relay_origin_for_https,
};
#[cfg(feature = "live-spark-sdk")]
use adapter_wallet_spark::live_spark::{
    LiveSparkConfig, LiveSparkNetwork, LiveSparkWalletAdapter,
};
use adapter_wallet_spark::lnurl_http::{
    fetch_lnurl_callback_invoice, fetch_lnurl_pay_metadata, PinnedLnurlHttpsClient,
};
#[cfg(feature = "test-ffi-harness")]
use adapter_wallet_spark::SparkSettlementMode;
use adapter_wallet_spark::{
    validate_bitcoin_payment_target, BoundLightningAddressRecord, SparkWalletAdapter,
};
use core_custody::{
    build_unsigned_nip59_rumor, create_double_ephemeral_confidential_report_gift_wrap,
    encode_nostr_npub_bech32, is_canonical_lower_hex, verify_nostr_event_signature,
    PersistedVaultRecord, SeparatedKeyVault, NIP49_MIN_EXPORT_LOG_N,
};
use core_ports::{
    AdmissionPort, ClockPort, EntropyPort, ExchangeRateSnapshot, LnurlHttpClientPort,
    LocalPersistencePort, MerchantDelegationPort, PaymentReceipt, SignerAndKeyCustodyPort,
    WalletPaymentPort,
};
use core_protocol_engine::{
    classroom::{
        can_learner_access_course, compute_course_reward_status, evaluate_quiz_v1,
        parse_course_allowed_roles, reject_raw_html_or_script, validate_homework_recipients,
        DripClockFloor, KIND_CLASSROOM_LESSON, KIND_CLASSROOM_SYLLABUS,
    },
    commerce::{
        build_market_listing_30402_event_with_categories, canonicalize_lnurl_recipient,
        classify_and_hash_payout_target_for_network, classify_rate_freshness,
        classify_smart_send_target, convert_sats_to_fiat_minor,
        decode_and_verify_payout_pin_record, default_market_listing_categories,
        evaluate_customer_payout_pin, is_timestamp_within_72h_or_future,
        parse_market_listing_30402_event_with_categories, validate_market_category_with_allowlist,
        validate_market_p2p_expiry_days, validate_quick_zap_default_sats, MarketListing30402Input,
        MerchantPayoutPinRecord, PayoutPinDecision, PayoutTargetClass, StoredPayoutPinState,
        NS_MERCHANT_PAYOUT_PINS,
    },
    directory_and_gps::{enforce_zero_gps_on_event, parse_and_validate_bare_https_origin},
    handles_and_profiles::{
        has_forbidden_control_or_bidi, is_canonical_hex64, normalize_and_validate_handle,
        resolve_effective_lnurl_domain, resolve_optional_community_alias_domain,
        validate_lud16_format, validate_profile_metadata, validate_public_https_url,
    },
    moderation_and_blossom::assert_reporter_blind_wire_json,
    nip42::canonicalize_wss_relay_url,
    nip57::{
        is_valid_local_zap_receipt_wrapper, is_zappable_addressable_kind, parse_addressable_coord,
        parse_bolt11_for_nip57, validate_local_zap_request_9734, validate_public_wss_relay_url,
        validate_public_zap_request_9734, KIND_ZAP_RECEIPT, KIND_ZAP_REQUEST,
        MAX_BOLT11_AMOUNT_SATS, MAX_PUBLIC_ZAP_RELAYS, MAX_ZAP_COMMENT_CHARS,
    },
    receipt::format_escpos_receipt,
    scope_firewall::validate_outbound_scope,
    ssrf::is_valid_public_fqdn,
};
use core_redaction::contains_gps_pattern;
use core_types::{
    ActiveLightningAddressSource, BitcoinNetwork, CommunityLnurlMode, CommunityRole,
    CourseProvenanceMode, DirectoryCard7Fields, DomainError, ErrorCode, LightningAddressState,
    ListingType, MarketFulfillmentMode, MarketListingStatus, MarketPaymentPreference,
    MarketStockMode, MediaClass, NostrEventEnvelope, NostrProfileMetadata, PaymentStatus,
    ProfileSlot, QuizSchemaV1, RateFreshnessBand, ReceiptDocument, RelayScope, ReportCategory,
    WalletBackupState, ALLOWED_FIAT_PREFERENCES, DEFAULT_FALLBACK_LNURL_DOMAIN,
    DEFAULT_MARKET_P2P_EXPIRY_DAYS, DEFAULT_PLATFORM_LNURL_DOMAIN, MAX_COURSE_EDUCATORS_FANOUT,
    MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS, PAYMENT_DUPLICATE_WINDOW_SECONDS,
    SECONDS_PER_DAY, SECONDS_PER_WEEK, WALLET_BACKUP_QUIZ_WORDS,
};
use k256::schnorr::SigningKey;
#[cfg(feature = "live-network")]
use network::RustlsLiveNetworkTransport;
use network::{
    purge_private_media_b1_and_staging, read_bounded_staged_file, validate_staged_file_path,
    write_cached_media_atomic, DisabledLiveNetworkTransport, Nip42SignerFn,
    StagingFileCleanupGuard,
};
use outbox::{
    compute_clamped_next_cursor, is_readable_public_international_note,
    validate_inbound_synced_event, validate_public_relay_list, OutboxEntry, OutboxStore,
    PersistedOutboxQueue, PersistedPublicRelays, PersistedSyncCursors, APP_STATE_KEY_OUTBOX_QUEUE,
    APP_STATE_KEY_PUBLIC_RELAYS, APP_STATE_KEY_SYNC_CURSORS, MAX_FEED_EVENTS_IN_RAM,
};
use queries::{
    build_home_snapshot, build_wallet_snapshot, compute_rate_delta_bps, AgendaDayDto,
    AgendaEventSummaryDto, CityWeatherCode, ClassroomCertificateDto, ClassroomCourseDto,
    ClassroomHomeworkSubmissionResultDto, ClassroomLessonCompletionResultDto, ClassroomLessonDto,
    ClassroomOverviewDto, CommunityStateDto, HomeSnapshotDto, HomeTileDto, HomeTilesSnapshotDto,
    MarketListingDto, PersistedWalletPrefsDto, PrivateDmRecordDto, ProfileSlotSnapshotDto,
    ProfileStateSnapshotDto, RateHistoryPointDto, ReceivedConfidentialReportDto,
    SyncedProfileSnapshotDto, UnreadDmSenderSummaryDto, WalletContactDto, WalletSnapshotDto,
};
pub use queries::{ReceivedConfidentialReportDto as ReceivedConfidentialReport, WalletContactDto as WalletContact};
use security::{
    RuntimeSecurityBoundary, RuntimeWebAuthMode, SqlitePersistenceStore, NS_APP_STATE,
    NS_VAULT_PERSONAL, NS_VAULT_SHOP,
};
use townsquare_chat::{
    PersistedTownsquareChatState, PublishTownsquarePostParams, TownsquareAndChatState,
};
use workshop_settings::{UpdateSettingsPreferencesParams, WorkshopRuntimeState};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const DEFAULT_COMMUNITY_ID: &str = "kijiji-local";
const DEFAULT_COMMUNITY_NAME: &str = "Kijiji Community";
const DEFAULT_COMMUNITY_RELAY_URL: &str = "wss://relay.kijiji.example";
const DEFAULT_COMMUNITY_BLOSSOM_URL: &str = "https://media.kijiji.example";
const KILIFI_COMMUNITY_ID: &str = "kilifi-coast";
const KILIFI_COMMUNITY_NAME: &str = "Kilifi Circular Economy";
const KILIFI_COMMUNITY_RELAY_URL: &str = "wss://kilifi.circular.example";
const KILIFI_COMMUNITY_BLOSSOM_URL: &str = "https://media.kilifi.circular.example";
const KILIFI_COMMUNITY_LNURL_DOMAIN: &str = "kilifi.circular.example";

/// Deterministic offline invite code seeded for the joinable 2nd community (`kilifi-coast`,
/// strictly scoped to RFC 2606 `.example` offline relay `wss://kilifi.circular.example`).
pub const DEFAULT_KILIFI_INVITE_CODE: &str = "inv_20260000000000000000000000000002";

/// Human-friendly offline showcase alias strictly scoped to RFC 2606 `.example` demo relay
/// `wss://kilifi.circular.example` (matches Flutter showcase hint; real production relays
/// exclusively verify 128-bit CSPRNG `inv_<32hex>` codes via `AdmissionAdapter::issue_invite_code`).
pub const DEMO_KILIFI_INVITE_CODE: &str = "KIJIJI-KILIFI-2026";

const DEFAULT_FIAT_CURRENCY: &str = "KES";
const DEFAULT_SATS_PER_FIAT_MAJOR_X100: u64 = 1_000;
const MAX_TOWNSQUARE_POST_BYTES: usize = 4_096;
const MAX_PRIVATE_DM_BYTES: usize = 4_096;
const MAX_CHANNEL_H_LEN: usize = 64;
const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;
const MAX_PENDING_PAYOUT_CONFIRMATIONS: usize = 64;
const PENDING_PAYOUT_CONFIRMATION_TTL_SECONDS: i64 = 120;
const MAX_RECENT_ZAP_ATTEMPTS: usize = 256;
const KIND_METADATA: u16 = 0;
const KIND_FOLLOW_LIST: u16 = 3;
const KIND_GIFT_WRAP: u16 = 1059;
const KIND_CONFIDENTIAL_REPORT_RUMOR: u16 = 1984;
const MAX_SYNCED_PROFILES_IN_RAM: usize = 512;
const MAX_INTERNATIONAL_PROFILES_IN_RAM: usize = 256;
const MAX_SYNCED_PROFILE_JSON_BYTES: usize = 16_384;
const MAX_MARKET_LISTINGS_CACHE: usize = 256;
const MAX_PRIVATE_DMS_IN_RAM: usize = 500;
const MAX_PERSISTED_PRIVATE_DMS: usize = 100;
const MAX_PERSISTED_LOCAL_EVENTS: usize = 120;
const MAX_RECEIVED_CONFIDENTIAL_REPORTS: usize = 128;
const MAX_FOLLOWED_PUBKEYS: usize = 500;
const MAX_WALLET_CONTACTS: usize = 256;
const MAX_CLASSROOM_COURSES_PER_COMMUNITY: usize = 64;
const MAX_CLASSROOM_LESSONS_PER_COMMUNITY: usize = 256;
const MAX_PERSISTED_CLASSROOM_COMPLETED_LESSONS: usize = 512;
const MAX_PERSISTED_CLASSROOM_CERTIFICATES: usize = 64;
const MAX_CLASSROOM_HOMEWORK_CHARS: usize = 4_000;
const MAX_CLASSROOM_ID_LEN: usize = 128;
const APP_STATE_KEY_COMMUNITIES: &str = "communities_v1";
const APP_STATE_KEY_PROFILES: &str = "profiles_v1";
const APP_STATE_KEY_WALLET_PREFS: &str = "wallet_prefs_v1";
const APP_STATE_KEY_RATE_HISTORY: &str = "rate_history_v1";
const APP_STATE_KEY_FIAT_RATES_CACHE: &str = "fiat_rates_cache_v1";
pub(crate) const APP_STATE_KEY_TOWNSQUARE_CHAT: &str = "townsquare_chat_v1";
pub(crate) const APP_STATE_KEY_SETTINGS_PREFS: &str = "settings_prefs_v1";
const APP_STATE_KEY_FOLLOWED_PUBKEYS: &str = "followed_pubkeys_v1";
const APP_STATE_KEY_WALLET_CONTACTS: &str = "wallet_contacts_v1";
const APP_STATE_KEY_SYNCED_LOCAL_EVENTS: &str = "synced_local_events_v1";
const APP_STATE_KEY_PRIVATE_DMS: &str = "private_dms_v1";
const APP_STATE_KEY_CLASSROOM_STATE: &str = "classroom_state_v1";
const RATE_HISTORY_MAX_POINTS: usize = 24;
const RATE_HISTORY_MIN_CADENCE_SECS: i64 = 300;
const MAX_PERSISTED_FIAT_RATES_ENTRIES: usize = 32;
const MAX_FIAT_RATE_SATS_PER_MAJOR_X100: u64 = 100_000_000_000;

/// Default RAM-only volatile `LocalPersistencePort` (strictly used on Web `DAG-04` and default constructors).
#[derive(Default)]
struct VolatilePersistenceStore {
    store: Mutex<BTreeMap<(String, String), Vec<u8>>>,
}

impl LocalPersistencePort for VolatilePersistenceStore {
    fn put(&self, namespace: &str, key: &str, value: Vec<u8>) -> Result<(), DomainError> {
        if let Ok(mut g) = self.store.lock() {
            g.insert((namespace.to_string(), key.to_string()), value);
        }
        Ok(())
    }

    fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, DomainError> {
        Ok(self
            .store
            .lock()
            .ok()
            .and_then(|g| g.get(&(namespace.to_string(), key.to_string())).cloned()))
    }

    fn delete(&self, namespace: &str, key: &str) -> Result<(), DomainError> {
        if let Ok(mut g) = self.store.lock() {
            g.remove(&(namespace.to_string(), key.to_string()));
        }
        Ok(())
    }

    fn list_keys(&self, namespace: &str) -> Result<Vec<String>, DomainError> {
        Ok(self
            .store
            .lock()
            .ok()
            .map(|g| {
                g.keys()
                    .filter(|(ns, _)| ns == namespace)
                    .map(|(_, k)| k.clone())
                    .collect()
            })
            .unwrap_or_default())
    }

    fn wipe_namespace(&self, namespace: &str) -> Result<(), DomainError> {
        if let Ok(mut g) = self.store.lock() {
            g.retain(|(ns, _), _| ns != namespace);
        }
        Ok(())
    }
}

struct RecentZapAttempt {
    attempt_seq: u64,
    idempotency_key: String,
    slot: ProfileSlot,
    recipient_pubkey: String,
    target_event_id: Option<String>,
    target_address: Option<String>,
    amount_sats: u64,
    timestamp_unix: i64,
}

impl RecentZapAttempt {
    fn zeroize_fields(&mut self) {
        self.idempotency_key.zeroize();
        self.recipient_pubkey.zeroize();
        if let Some(ref mut v) = self.target_event_id {
            v.zeroize();
        }
        if let Some(ref mut v) = self.target_address {
            v.zeroize();
        }
        self.amount_sats = 0;
        self.timestamp_unix = 0;
    }
}

/// Ephemeral FFI return DTO for `SendNip57Zap` (`SEC-P4S6-SPEC-11`, R3.3 Class 5).
/// MUST NEVER be logged into telemetry or persisted into `LocalPersistencePort`.
/// Manual `fmt::Debug` redacts `zap_request_event` and `bolt11_payment_hash`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendNip57ZapReceiptDto {
    pub payment_receipt: PaymentReceipt,
    pub zap_request_event: NostrEventEnvelope,
    pub lnurl_nostr_pubkey: String,
    pub bolt11_payment_hash: String,
    pub scope: RelayScope,
}

impl fmt::Debug for SendNip57ZapReceiptDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendNip57ZapReceiptDto")
            .field("payment_receipt", &self.payment_receipt)
            .field("zap_request_event", &"<REDACTED_ZAP_REQUEST_EVENT>")
            .field("lnurl_nostr_pubkey", &self.lnurl_nostr_pubkey)
            .field("bolt11_payment_hash", &"<REDACTED_PAYMENT_HASH>")
            .field("scope", &self.scope)
            .finish()
    }
}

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
        "tourist" => Ok(CommunityRole::Tourist),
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

/// Zeroizing, NON-`Clone` 64-char lowercase hex wrapper for transient 32-byte Master Storage Key (`SEC-M21-03`).
#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RedactedMskHex(Zeroizing<String>);

impl RedactedMskHex {
    #[must_use]
    pub fn new(hex: impl Into<String>) -> Self {
        Self(Zeroizing::new(hex.into()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<String> for RedactedMskHex {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl From<&str> for RedactedMskHex {
    fn from(value: &str) -> Self {
        Self(Zeroizing::new(value.to_string()))
    }
}

impl fmt::Debug for RedactedMskHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED_MSK>")
    }
}

impl Serialize for RedactedMskHex {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for RedactedMskHex {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self(Zeroizing::new(raw)))
    }
}

/// Zeroizing, NON-`Clone` secret string wrapper for transient imported Nostr keys,
/// NIP-49 passphrases, and BIP-39 wallet mnemonics (`SEC-S24R2-02`).
/// Guarantees immediate `Zeroizing<String>` wrapping during deserialization so even failed
/// partial JSON parses zeroize all allocated secret bytes on drop.
#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RedactedSecretString(Zeroizing<String>);

impl RedactedSecretString {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<String> for RedactedSecretString {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl From<&str> for RedactedSecretString {
    fn from(value: &str) -> Self {
        Self(Zeroizing::new(value.to_string()))
    }
}

impl fmt::Debug for RedactedSecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED_SECRET>")
    }
}

impl Serialize for RedactedSecretString {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for RedactedSecretString {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self(Zeroizing::new(raw)))
    }
}

/// Non-secret status payload serialized inside `RuntimeCommandResponse::Ok { message }`
/// for `RuntimeCommand::ConfigureNativeStorage` (`ARCH-M2S1-001` §1.2 #4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigureNativeStorageStatusDto {
    pub storage_configured: bool,
    pub has_personal_vault: bool,
    pub has_shop_vault: bool,
    pub personal_backup_state: Option<WalletBackupState>,
    pub shop_backup_state: Option<WalletBackupState>,
    pub personal_nostr_backup_confirmed: bool,
}

/// Non-secret response payload serialized inside `RuntimeCommandResponse::Ok { message }`
/// for `RuntimeCommand::QueryPublicRelays` and `RuntimeCommand::ConfigurePublicRelays`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicRelaysResponseDto {
    pub public_relays: Vec<String>,
    pub configured: bool,
}

/// Non-secret response payload serialized inside `RuntimeCommandResponse::Ok { message }`
/// for `RuntimeCommand::ImportSovereignAccount`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSovereignAccountResponseDto {
    pub pubkey_hex: String,
    pub npub: String,
    pub wallet_backup_state: WalletBackupState,
    pub has_personal_vault: bool,
}

/// Townsquare feed event enriched with scope-isolated author metadata returned by
/// `RuntimeCommand::QueryTownsquareFeed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TownsquareFeedEntryDto {
    #[serde(flatten)]
    pub event: NostrEventEnvelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_picture_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_banner_url: Option<String>,
}

/// Read-only response payload serialized inside `RuntimeCommandResponse::Ok { message }`
/// for `RuntimeCommand::QueryTownsquareFeed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryTownsquareFeedResponseDto {
    pub scope: RelayScope,
    pub events: Vec<TownsquareFeedEntryDto>,
}

/// Single resolved profile record returned by `RuntimeCommand::QueryProfileByPubkey`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileByPubkeyDto {
    pub pubkey: String,
    pub name: String,
    pub display_name: String,
    pub about: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lud16: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nip05: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    pub updated_at_unix: i64,
    pub is_international: bool,
    #[serde(default)]
    pub is_verified_merchant: bool,
    #[serde(default)]
    pub is_community_steward: bool,
}

/// Read-only response payload serialized inside `RuntimeCommandResponse::Ok { message }`
/// for `RuntimeCommand::QueryProfileByPubkey`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryProfileByPubkeyResponseDto {
    pub found: bool,
    #[serde(default)]
    pub profile: Option<ProfileByPubkeyDto>,
}

/// Canonical JSON command envelope for FFI / host-parity dispatch across Flutter and Rust.
/// Zero caller-supplied clock parameters (`SEC-P4S1-03`); strictly non-`Clone` (`SEC-M21-03`).
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuntimeCommand {
    /// One-shot native encrypted SQLite storage bootstrap & vault hydration (`ARCH-M2S1-001` §1.1).
    ConfigureNativeStorage {
        storage_root_dir: String,
        db_path: String,
        master_storage_key_hex: RedactedMskHex,
    },
    RequestReceiveInvoice {
        amount_sats: u64,
    },
    RequestSendPayment {
        amount_sats: u64,
    },
    CreateReceiveInvoice {
        amount_sats: u64,
        #[serde(default)]
        slot: ProfileSlot,
    },
    ExecuteSendPayment {
        idempotency_key: String,
        target: String,
        amount_sats: u64,
        #[serde(default)]
        label: String,
        #[serde(default)]
        merchant_pubkey: Option<String>,
        #[serde(default)]
        confirmed_target_sha256: Option<String>,
        #[serde(default)]
        relay_payout_target_updated_at_unix: Option<i64>,
        #[serde(default)]
        slot: ProfileSlot,
        #[serde(default)]
        confirmed_shop_wallet: bool,
    },
    /// Signed NIP-57 Zap execution (`SEC-P4S5-CODE-06` (a), `LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md` §5).
    SendNip57Zap {
        idempotency_key: String,
        #[serde(default)]
        slot: ProfileSlot,
        recipient_pubkey: String,
        recipient_lud16: String,
        amount_sats: u64,
        #[serde(deserialize_with = "deserialize_relay_scope_compat")]
        scope: RelayScope,
        #[serde(default, deserialize_with = "deserialize_opt_relay_scope_compat")]
        origin_scope: Option<RelayScope>,
        #[serde(default)]
        target_event_id: Option<String>,
        #[serde(default)]
        target_address: Option<String>,
        #[serde(default)]
        comment: String,
        #[serde(default)]
        is_restricted_channel: bool,
        #[serde(default)]
        public_relays: Vec<String>,
        #[serde(default)]
        confirmed_target_sha256: Option<String>,
        #[serde(default)]
        relay_payout_target_updated_at_unix: Option<i64>,
    },
    ReconcilePendingPayment {
        idempotency_key: String,
        #[serde(default)]
        slot: ProfileSlot,
    },
    UnlockSpendPin {
        pin: RedactedPin,
    },
    #[serde(rename = "unlock_shop_spend_pin")]
    UnlockShopSpendPin {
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
        #[serde(default)]
        post_kind: Option<String>,
        #[serde(default)]
        author_slot: Option<ProfileSlot>,
        #[serde(default)]
        image_refs: Vec<String>,
        #[serde(default)]
        linked_listing_id: Option<String>,
        #[serde(default)]
        discount_expires_at_unix: Option<i64>,
        #[serde(default)]
        event_title: Option<String>,
        #[serde(default)]
        event_start_unix: Option<i64>,
        #[serde(default)]
        event_location_label: Option<String>,
        #[serde(default)]
        pin_announcement: bool,
        #[serde(default)]
        reply_to_post_id: Option<String>,
        #[serde(default)]
        reply_to_author_pubkey: Option<String>,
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
    ReserveLightningHandle {
        slot: ProfileSlot,
        handle: String,
    },
    SetCustomByoLightningAddress {
        slot: ProfileSlot,
        lud16: String,
    },
    ResetToCommunityLightningAddress {
        slot: ProfileSlot,
    },
    PublishMarketListing {
        #[serde(default)]
        listing_id: Option<String>,
        #[serde(default, alias = "author_slot")]
        slot: Option<ProfileSlot>,
        title: String,
        #[serde(default)]
        description: String,
        price_sats: u64,
        #[serde(default)]
        price_amount_str: Option<String>,
        #[serde(default)]
        currency: Option<String>,
        #[serde(default)]
        category: Option<String>,
        #[serde(default)]
        discount_label: Option<String>,
        #[serde(default)]
        image_ref: Option<String>,
        #[serde(default)]
        image_refs: Vec<String>,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        stock_mode: Option<MarketStockMode>,
        #[serde(default)]
        fulfillment_mode: Option<MarketFulfillmentMode>,
        #[serde(default)]
        payment_preference: Option<MarketPaymentPreference>,
        #[serde(default)]
        pickup_area: Option<String>,
    },
    UpdateMarketListingStatus {
        listing_id: String,
        status: MarketListingStatus,
    },
    RenewMarketListing {
        listing_id: String,
    },
    DeleteMarketListing {
        listing_id: String,
    },
    PublishProfileMetadata {
        slot: ProfileSlot,
        display_name: String,
        #[serde(default)]
        about: String,
        #[serde(default)]
        picture_url: Option<String>,
        #[serde(default)]
        banner_url: Option<String>,
        #[serde(default)]
        clear_picture: bool,
        #[serde(default)]
        clear_banner: bool,
        #[serde(default)]
        website: Option<String>,
        #[serde(default)]
        neighborhood_label: Option<String>,
        #[serde(default)]
        linked_shop_pubkey: Option<String>,
        #[serde(default)]
        linked_owner_pubkey: Option<String>,
    },
    JoinCommunityWithInvite {
        relay_url: String,
        invite_code: String,
    },
    SwitchActiveCommunity {
        community_id: String,
    },
    SendPrivateDm {
        recipient_pubkey: String,
        content: String,
        protocol: String,
    },
    SubmitConfidentialReport {
        category: String,
        target_ref: String,
    },
    FetchCommunityNip11Preview {
        relay_url: String,
    },
    JoinCommunityLive {
        relay_url: String,
        #[serde(default)]
        invite_code: Option<RedactedInviteCode>,
        #[serde(default)]
        expected_blossom_url: Option<String>,
    },
    SyncActiveCommunity {
        #[serde(default)]
        include_public_international: bool,
        #[serde(default)]
        flush_outbox_first: bool,
    },
    FlushOutbox,
    QuerySyncStatus,
    QueryPublicRelays,
    ConfigurePublicRelays {
        public_relays: Vec<String>,
    },
    UploadBlossomImageFile {
        staged_file_path: String,
        mime: String,
        #[serde(default)]
        storage_class: Option<MediaClass>,
    },
    FetchBlossomImageFile {
        sha256: String,
        storage_class: MediaClass,
        #[serde(default)]
        blossom_url: Option<String>,
    },
    // Milestone 2 · Slice M2.3 Commands (`ARCH-M2S3-001` §6.2 — 0 new C-ABI exports!)
    SetActiveWalletSlot {
        slot: ProfileSlot,
    },
    QueryWalletSlotSnapshot {
        slot: ProfileSlot,
    },
    QueryHomeTiles,
    RefreshFiatRates,
    ConfigureFiatPreferences {
        #[serde(default)]
        preferred_currency: Option<String>,
    },
    ConfigureQuickZapDefault {
        amount_sats: u64,
    },
    ClassifyPaymentTarget {
        target: String,
    },
    CreateReceiveAddress {
        #[serde(default)]
        slot: ProfileSlot,
        rail: String,
    },
    ClaimCommunityLnurlAlias {
        #[serde(default)]
        slot: ProfileSlot,
        handle: String,
        #[serde(default)]
        set_active: bool,
    },
    SelectActiveLightningAddress {
        #[serde(default)]
        slot: ProfileSlot,
        source: ActiveLightningAddressSource,
    },
    FormatEscposReceipt {
        receipt: ReceiptDocument,
    },
    DrainReceivedZapReceipts {
        #[serde(default)]
        slot: ProfileSlot,
    },
    // Federated Classroom LMS Commands (`ADR-0006` §9 — 0 new C-ABI exports!)
    QueryClassroomOverview {
        #[serde(default)]
        caller_roles: Option<Vec<CommunityRole>>,
    },
    CompleteClassroomLesson {
        course_id: String,
        lesson_id: String,
        #[serde(default)]
        quiz_answers: BTreeMap<String, String>,
        #[serde(default)]
        educator_pubkeys: Vec<String>,
    },
    SubmitClassroomHomework {
        course_id: String,
        lesson_id: String,
        message_plain_text: String,
        #[serde(default)]
        attachment_sha256: Option<String>,
        #[serde(default)]
        educator_pubkeys: Vec<String>,
    },
    ToggleCourseOfflineSaved {
        course_id: String,
        saved_offline: bool,
    },
    ToggleCertificateOnProfile {
        certificate_id: String,
        show_on_profile: bool,
    },
    // ADR-0006 §10 Townsquare Interactions, Moderation & Hybrid Group Chats (0 new C-ABI exports!)
    RepostTownsquarePost {
        #[serde(deserialize_with = "deserialize_relay_scope_compat")]
        scope: RelayScope,
        post_id: String,
        #[serde(default, deserialize_with = "deserialize_opt_relay_scope_compat")]
        origin_scope: Option<RelayScope>,
    },
    ToggleLikeTownsquarePost {
        #[serde(deserialize_with = "deserialize_relay_scope_compat")]
        scope: RelayScope,
        post_id: String,
    },
    ConfigureInternationalMedia {
        #[serde(default)]
        public_blossom_server_url: Option<String>,
        #[serde(default)]
        show_international_images: Option<bool>,
    },
    UploadPublicBlossomImageFile {
        staged_file_path: String,
        mime: String,
    },
    RsvpTownsquareEvent {
        event_post_id: String,
        status: String,
    },
    ToggleSaveTownsquarePost {
        post_id: String,
        saved: bool,
    },
    DeleteTownsquarePost {
        post_id: String,
        #[serde(deserialize_with = "deserialize_relay_scope_compat")]
        scope: RelayScope,
    },
    ModerateTownsquarePost {
        post_id: String,
        action: String,
        #[serde(default)]
        reason: Option<String>,
    },
    ToggleMutePubkey {
        pubkey: String,
        muted: bool,
    },
    LoadTownsquareState,
    LoadChatGroups,
    CreateChatGroup {
        name: String,
        kind: String,
        #[serde(default)]
        visibility: Option<String>,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        member_pubkeys: Vec<String>,
        #[serde(default)]
        slug: Option<String>,
    },
    JoinOrLeaveChatGroup {
        group_id: String,
        join: bool,
    },
    SendGroupChatMessage {
        group_id: String,
        content: String,
    },
    LoadGroupChatMessages {
        group_id: String,
    },
    ArchiveChatGroup {
        group_id: String,
        reason: String,
    },
    MarkChatRead {
        thread_id: String,
        #[serde(default)]
        read_at_unix: Option<i64>,
    },
    // ADR-0006 §11 Tab 5 Workshop Toolbox & Tab 6 Samsung-Style Settings (0 new C-ABI exports!)
    LoadWorkshopTools,
    IssuePhysicalQrInvite,
    AskLocalAiHelper {
        prompt: String,
    },
    LoadSettingsPreferences,
    UpdateSettingsPreferences {
        #[serde(default)]
        notifications_enabled: Option<bool>,
        #[serde(default)]
        notify_chats: Option<bool>,
        #[serde(default)]
        notify_payments: Option<bool>,
        #[serde(default)]
        notify_announcements: Option<bool>,
        #[serde(default)]
        notify_market: Option<bool>,
        #[serde(default)]
        notify_classroom: Option<bool>,
        #[serde(default)]
        hide_lockscreen_preview: Option<bool>,
        #[serde(default)]
        quiet_hours_enabled: Option<bool>,
        #[serde(default)]
        quiet_start_hour: Option<u8>,
        #[serde(default)]
        quiet_end_hour: Option<u8>,
        #[serde(default)]
        auto_lock_seconds: Option<u64>,
        #[serde(default)]
        language_code: Option<String>,
        #[serde(default)]
        show_dock_labels: Option<bool>,
    },
    ChangeSpendPin {
        current_pin: RedactedPin,
        new_pin: RedactedPin,
        #[serde(default)]
        slot: Option<ProfileSlot>,
    },
    LeaveActiveCommunity,
    ResetDeviceToOnboarding {
        confirm_backup_acknowledged: bool,
        confirm_wipe_phrase: String,
        #[serde(default)]
        spend_pin: Option<RedactedPin>,
    },
    BuildSafeDiagnostics {
        #[serde(default)]
        app_version: Option<String>,
        #[serde(default)]
        platform: Option<String>,
        #[serde(default)]
        last_trace_id: Option<String>,
    },
    /// Imports an existing sovereign Nostr identity (`ncryptsec1...` + passphrase, OR `nsec1...`)
    /// with optional 12-word BIP-39 Bitcoin wallet restore (0 new C-ABI exports!).
    ImportSovereignAccount {
        spend_pin: RedactedPin,
        nostr_key: RedactedSecretString,
        #[serde(default)]
        nostr_passphrase: Option<RedactedSecretString>,
        #[serde(default)]
        wallet_mnemonic: Option<RedactedSecretString>,
    },
    /// Queries a scope-isolated Townsquare feed enriched with scope-isolated author metadata
    /// (`author_name`, `author_picture_url`, `author_banner_url`).
    QueryTownsquareFeed {
        #[serde(deserialize_with = "deserialize_relay_scope_compat")]
        scope: RelayScope,
    },
    /// Resolves a single profile by canonical 64-hex pubkey (LocalCommunity first with
    /// `is_international: false`, falling back to isolated `international_profiles` with
    /// `is_international: true`).
    QueryProfileByPubkey {
        pubkey: String,
        #[serde(default, deserialize_with = "deserialize_opt_relay_scope_compat")]
        scope: Option<RelayScope>,
    },
    /// Steward-only query for decrypted `kind:1984` confidential abuse reports (`CRIT-02`, `0` new C-ABI exports).
    QueryReceivedConfidentialReports,
    /// Fetches community map bounding box & verified merchant pins via NIP-98 (`C7b`, `ADR-0007`).
    FetchMapMerchants,
    /// Returns the community-scoped cached `MapMerchantsWireResponse` JSON (or `"null"`).
    QueryCachedMapMerchants,
    /// Toggles following a member pubkey, persists encrypted `followed_pubkeys_v1`, and emits `LocalCommunity` `kind:3` (`H5`).
    ToggleFollowPubkey {
        pubkey: String,
    },
    /// Returns persisted `followed_pubkeys_v1` JSON (`{ "pubkeys": [...] }`).
    QueryFollowedPubkeys,
    /// Adds a validated wallet address-book contact into encrypted `wallet_contacts_v1` (`H5`).
    AddWalletContact {
        display_name: String,
        lud16: String,
        #[serde(default)]
        role_badge: Option<String>,
        #[serde(default)]
        pubkey: Option<String>,
    },
    /// Removes a saved wallet contact by `contact_id` from encrypted `wallet_contacts_v1`.
    RemoveWalletContact {
        contact_id: String,
    },
    /// Queries saved wallet contacts (`{ "contacts": [...] }`).
    QueryWalletContacts,
    /// Configures an opt-in Breez Spark API key strictly in RAM (`Zeroizing<String>`, never persisted
    /// to disk, never logged, unconditionally zeroized on lock/wipe/reset/drop — `H1`).
    ConfigureSparkApiKey {
        api_key: RedactedSecretString,
    },
    LockAndWipeSession,
}

impl fmt::Debug for RuntimeCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfigureNativeStorage { .. } => f
                .debug_struct("ConfigureNativeStorage")
                .field("storage_root_dir", &"<REDACTED_PATH>")
                .field("db_path", &"<REDACTED_PATH>")
                .field("master_storage_key_hex", &"<REDACTED_MSK>")
                .finish(),
            Self::RequestReceiveInvoice { amount_sats } => f
                .debug_struct("RequestReceiveInvoice")
                .field("amount_sats", amount_sats)
                .finish(),
            Self::RequestSendPayment { amount_sats } => f
                .debug_struct("RequestSendPayment")
                .field("amount_sats", amount_sats)
                .finish(),
            Self::CreateReceiveInvoice { amount_sats, slot } => f
                .debug_struct("CreateReceiveInvoice")
                .field("amount_sats", amount_sats)
                .field("slot", slot)
                .finish(),
            Self::ExecuteSendPayment {
                idempotency_key,
                amount_sats,
                merchant_pubkey,
                confirmed_target_sha256,
                relay_payout_target_updated_at_unix,
                slot,
                confirmed_shop_wallet,
                ..
            } => f
                .debug_struct("ExecuteSendPayment")
                .field("idempotency_key", idempotency_key)
                .field("target", &"<REDACTED_TARGET>")
                .field("amount_sats", amount_sats)
                .field("label", &"<REDACTED_LABEL>")
                .field("slot", slot)
                .field("confirmed_shop_wallet", confirmed_shop_wallet)
                .field(
                    "merchant_pubkey",
                    &merchant_pubkey.as_ref().map(|_| "<REDACTED_PUBKEY>"),
                )
                .field(
                    "has_confirmed_target_sha256",
                    &confirmed_target_sha256.is_some(),
                )
                .field(
                    "relay_payout_target_updated_at_unix",
                    relay_payout_target_updated_at_unix,
                )
                .finish(),
            Self::SendNip57Zap {
                idempotency_key,
                slot,
                amount_sats,
                scope,
                origin_scope,
                target_event_id,
                target_address,
                is_restricted_channel,
                public_relays,
                confirmed_target_sha256,
                ..
            } => f
                .debug_struct("SendNip57Zap")
                .field("idempotency_key", idempotency_key)
                .field("slot", slot)
                .field("recipient_pubkey", &"<REDACTED_PUBKEY>")
                .field("recipient_lud16", &"<REDACTED_LUD16>")
                .field("amount_sats", amount_sats)
                .field("scope", scope)
                .field("origin_scope", origin_scope)
                .field("has_target_event_id", &target_event_id.is_some())
                .field("has_target_address", &target_address.is_some())
                .field("comment", &"<REDACTED_COMMENT>")
                .field("is_restricted_channel", is_restricted_channel)
                .field("public_relays_len", &public_relays.len())
                .field(
                    "has_confirmed_target_sha256",
                    &confirmed_target_sha256.is_some(),
                )
                .finish(),
            Self::ReconcilePendingPayment {
                idempotency_key,
                slot,
            } => f
                .debug_struct("ReconcilePendingPayment")
                .field("idempotency_key", idempotency_key)
                .field("slot", slot)
                .finish(),
            Self::UnlockSpendPin { pin } => f
                .debug_struct("UnlockSpendPin")
                .field("pin", pin)
                .finish(),
            Self::UnlockShopSpendPin { pin } => f
                .debug_struct("UnlockShopSpendPin")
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
                post_kind,
                author_slot,
                image_refs,
                pin_announcement,
                reply_to_post_id,
                ..
            } => f
                .debug_struct("PublishTownsquarePost")
                .field("scope", scope)
                .field("channel_h", channel_h)
                .field("content", &"<REDACTED_CONTENT>")
                .field("discount_percent", discount_percent)
                .field("origin_scope", origin_scope)
                .field("post_kind", post_kind)
                .field("author_slot", author_slot)
                .field("image_refs_len", &image_refs.len())
                .field("pin_announcement", pin_announcement)
                .field("has_reply_to_post_id", &reply_to_post_id.is_some())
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
            Self::ReserveLightningHandle { slot, .. } => f
                .debug_struct("ReserveLightningHandle")
                .field("slot", slot)
                .field("handle", &"<REDACTED_HANDLE>")
                .finish(),
            Self::SetCustomByoLightningAddress { slot, .. } => f
                .debug_struct("SetCustomByoLightningAddress")
                .field("slot", slot)
                .field("lud16", &"<REDACTED_LUD16>")
                .finish(),
            Self::ResetToCommunityLightningAddress { slot } => f
                .debug_struct("ResetToCommunityLightningAddress")
                .field("slot", slot)
                .finish(),
            Self::PublishMarketListing {
                slot,
                price_sats,
                stock_mode,
                fulfillment_mode,
                payment_preference,
                ..
            } => f
                .debug_struct("PublishMarketListing")
                .field("listing_id", &"<REDACTED_LISTING_FIELD>")
                .field("slot", slot)
                .field("title", &"<REDACTED_LISTING_FIELD>")
                .field("description", &"<REDACTED_LISTING_FIELD>")
                .field("price_sats", price_sats)
                .field("price_amount_str", &"<REDACTED_LISTING_FIELD>")
                .field("currency", &"<REDACTED_LISTING_FIELD>")
                .field("category", &"<REDACTED_LISTING_FIELD>")
                .field("discount_label", &"<REDACTED_LISTING_FIELD>")
                .field("image_ref", &"<REDACTED_LISTING_FIELD>")
                .field("image_refs", &"<REDACTED_LISTING_FIELD>")
                .field("tags", &"<REDACTED_LISTING_FIELD>")
                .field("stock_mode", stock_mode)
                .field("fulfillment_mode", fulfillment_mode)
                .field("payment_preference", payment_preference)
                .field("pickup_area", &"<REDACTED_LISTING_FIELD>")
                .finish(),
            Self::UpdateMarketListingStatus { status, .. } => f
                .debug_struct("UpdateMarketListingStatus")
                .field("listing_id", &"<REDACTED_LISTING_FIELD>")
                .field("status", status)
                .finish(),
            Self::RenewMarketListing { .. } => f
                .debug_struct("RenewMarketListing")
                .field("listing_id", &"<REDACTED_LISTING_FIELD>")
                .finish(),
            Self::DeleteMarketListing { .. } => f
                .debug_struct("DeleteMarketListing")
                .field("listing_id", &"<REDACTED_LISTING_FIELD>")
                .finish(),
            Self::PublishProfileMetadata {
                slot,
                clear_picture,
                clear_banner,
                ..
            } => f
                .debug_struct("PublishProfileMetadata")
                .field("slot", slot)
                .field("clear_picture", clear_picture)
                .field("clear_banner", clear_banner)
                .field("profile", &"<REDACTED_PROFILE_METADATA>")
                .finish(),
            Self::JoinCommunityWithInvite { .. } => f
                .debug_struct("JoinCommunityWithInvite")
                .field("relay_url", &"<REDACTED_RELAY_URL>")
                .field("invite_code", &"<REDACTED_INVITE_CODE>")
                .finish(),
            Self::SwitchActiveCommunity { community_id } => f
                .debug_struct("SwitchActiveCommunity")
                .field("community_id", community_id)
                .finish(),
            Self::SendPrivateDm { protocol, .. } => f
                .debug_struct("SendPrivateDm")
                .field("recipient_pubkey", &"<REDACTED_PUBKEY>")
                .field("content", &"<REDACTED_DM_CONTENT>")
                .field("protocol", protocol)
                .finish(),
            Self::SubmitConfidentialReport { category, .. } => f
                .debug_struct("SubmitConfidentialReport")
                .field("category", category)
                .field("target_ref", &"<REDACTED_TARGET_REF>")
                .finish(),
            Self::FetchCommunityNip11Preview { .. } => f
                .debug_struct("FetchCommunityNip11Preview")
                .field("relay_url", &"<REDACTED_RELAY_URL>")
                .finish(),
            Self::JoinCommunityLive {
                invite_code,
                expected_blossom_url,
                ..
            } => f
                .debug_struct("JoinCommunityLive")
                .field("relay_url", &"<REDACTED_RELAY_URL>")
                .field("has_invite_code", &invite_code.is_some())
                .field("has_expected_blossom_url", &expected_blossom_url.is_some())
                .finish(),
            Self::SyncActiveCommunity {
                include_public_international,
                flush_outbox_first,
            } => f
                .debug_struct("SyncActiveCommunity")
                .field("include_public_international", include_public_international)
                .field("flush_outbox_first", flush_outbox_first)
                .finish(),
            Self::FlushOutbox => f.write_str("FlushOutbox"),
            Self::QuerySyncStatus => f.write_str("QuerySyncStatus"),
            Self::QueryPublicRelays => f.write_str("QueryPublicRelays"),
            Self::ConfigurePublicRelays { public_relays } => f
                .debug_struct("ConfigurePublicRelays")
                .field("public_relays_len", &public_relays.len())
                .finish(),
            Self::UploadBlossomImageFile {
                mime,
                storage_class,
                ..
            } => f
                .debug_struct("UploadBlossomImageFile")
                .field("staged_file_path", &"<REDACTED_PATH>")
                .field("mime", mime)
                .field("storage_class", storage_class)
                .finish(),
            Self::FetchBlossomImageFile {
                sha256,
                storage_class,
                blossom_url,
            } => f
                .debug_struct("FetchBlossomImageFile")
                .field("sha256", sha256)
                .field("storage_class", storage_class)
                .field("has_blossom_url", &blossom_url.is_some())
                .finish(),
            Self::SetActiveWalletSlot { slot } => f
                .debug_struct("SetActiveWalletSlot")
                .field("slot", slot)
                .finish(),
            Self::QueryWalletSlotSnapshot { slot } => f
                .debug_struct("QueryWalletSlotSnapshot")
                .field("slot", slot)
                .finish(),
            Self::QueryHomeTiles => f.write_str("QueryHomeTiles"),
            Self::RefreshFiatRates => f.write_str("RefreshFiatRates"),
            Self::ConfigureFiatPreferences { preferred_currency } => f
                .debug_struct("ConfigureFiatPreferences")
                .field("preferred_currency", preferred_currency)
                .finish(),
            Self::ConfigureQuickZapDefault { amount_sats } => f
                .debug_struct("ConfigureQuickZapDefault")
                .field("amount_sats", amount_sats)
                .finish(),
            Self::ClassifyPaymentTarget { .. } => f
                .debug_struct("ClassifyPaymentTarget")
                .field("target", &"<REDACTED_TARGET>")
                .finish(),
            Self::CreateReceiveAddress { slot, rail } => f
                .debug_struct("CreateReceiveAddress")
                .field("slot", slot)
                .field("rail", rail)
                .finish(),
            Self::ClaimCommunityLnurlAlias {
                slot, set_active, ..
            } => f
                .debug_struct("ClaimCommunityLnurlAlias")
                .field("slot", slot)
                .field("handle", &"<REDACTED_HANDLE>")
                .field("set_active", set_active)
                .finish(),
            Self::SelectActiveLightningAddress { slot, source } => f
                .debug_struct("SelectActiveLightningAddress")
                .field("slot", slot)
                .field("source", source)
                .finish(),
            Self::FormatEscposReceipt { .. } => f
                .debug_struct("FormatEscposReceipt")
                .field("receipt", &"<REDACTED_RECEIPT>")
                .finish(),
            Self::DrainReceivedZapReceipts { slot } => f
                .debug_struct("DrainReceivedZapReceipts")
                .field("slot", slot)
                .finish(),
            Self::QueryClassroomOverview { caller_roles } => f
                .debug_struct("QueryClassroomOverview")
                .field("caller_roles", caller_roles)
                .finish(),
            Self::CompleteClassroomLesson {
                course_id,
                lesson_id,
                quiz_answers,
                educator_pubkeys,
            } => f
                .debug_struct("CompleteClassroomLesson")
                .field("course_id", course_id)
                .field("lesson_id", lesson_id)
                .field("quiz_answers_len", &quiz_answers.len())
                .field("educator_pubkeys_len", &educator_pubkeys.len())
                .finish(),
            Self::SubmitClassroomHomework {
                course_id,
                lesson_id,
                attachment_sha256,
                educator_pubkeys,
                ..
            } => f
                .debug_struct("SubmitClassroomHomework")
                .field("course_id", course_id)
                .field("lesson_id", lesson_id)
                .field("message_plain_text", &"<REDACTED_HOMEWORK>")
                .field("has_attachment_sha256", &attachment_sha256.is_some())
                .field("educator_pubkeys_len", &educator_pubkeys.len())
                .finish(),
            Self::ToggleCourseOfflineSaved {
                course_id,
                saved_offline,
            } => f
                .debug_struct("ToggleCourseOfflineSaved")
                .field("course_id", course_id)
                .field("saved_offline", saved_offline)
                .finish(),
            Self::ToggleCertificateOnProfile {
                certificate_id,
                show_on_profile,
            } => f
                .debug_struct("ToggleCertificateOnProfile")
                .field("certificate_id", certificate_id)
                .field("show_on_profile", show_on_profile)
                .finish(),
            Self::RepostTownsquarePost {
                scope,
                origin_scope,
                ..
            } => f
                .debug_struct("RepostTownsquarePost")
                .field("scope", scope)
                .field("post_id", &"<REDACTED_POST_ID>")
                .field("origin_scope", origin_scope)
                .finish(),
            Self::ToggleLikeTownsquarePost { scope, .. } => f
                .debug_struct("ToggleLikeTownsquarePost")
                .field("scope", scope)
                .field("post_id", &"<REDACTED_POST_ID>")
                .finish(),
            Self::ConfigureInternationalMedia {
                public_blossom_server_url,
                show_international_images,
            } => f
                .debug_struct("ConfigureInternationalMedia")
                .field("has_public_blossom_server_url", &public_blossom_server_url.is_some())
                .field("show_international_images", show_international_images)
                .finish(),
            Self::UploadPublicBlossomImageFile { mime, .. } => f
                .debug_struct("UploadPublicBlossomImageFile")
                .field("staged_file_path", &"<REDACTED_PATH>")
                .field("mime", mime)
                .finish(),
            Self::RsvpTownsquareEvent { status, .. } => f
                .debug_struct("RsvpTownsquareEvent")
                .field("event_post_id", &"<REDACTED_POST_ID>")
                .field("status", status)
                .finish(),
            Self::ToggleSaveTownsquarePost { saved, .. } => f
                .debug_struct("ToggleSaveTownsquarePost")
                .field("post_id", &"<REDACTED_POST_ID>")
                .field("saved", saved)
                .finish(),
            Self::DeleteTownsquarePost { scope, .. } => f
                .debug_struct("DeleteTownsquarePost")
                .field("post_id", &"<REDACTED_POST_ID>")
                .field("scope", scope)
                .finish(),
            Self::ModerateTownsquarePost { action, .. } => f
                .debug_struct("ModerateTownsquarePost")
                .field("post_id", &"<REDACTED_POST_ID>")
                .field("action", action)
                .field("reason", &"<REDACTED_REASON>")
                .finish(),
            Self::ToggleMutePubkey { muted, .. } => f
                .debug_struct("ToggleMutePubkey")
                .field("pubkey", &"<REDACTED_PUBKEY>")
                .field("muted", muted)
                .finish(),
            Self::LoadTownsquareState => f.write_str("LoadTownsquareState"),
            Self::LoadChatGroups => f.write_str("LoadChatGroups"),
            Self::CreateChatGroup {
                kind,
                visibility,
                member_pubkeys,
                slug,
                ..
            } => f
                .debug_struct("CreateChatGroup")
                .field("name", &"<REDACTED_GROUP_NAME>")
                .field("kind", kind)
                .field("visibility", visibility)
                .field("description", &"<REDACTED_DESCRIPTION>")
                .field("member_pubkeys_len", &member_pubkeys.len())
                .field("has_slug", &slug.is_some())
                .finish(),
            Self::JoinOrLeaveChatGroup { join, .. } => f
                .debug_struct("JoinOrLeaveChatGroup")
                .field("group_id", &"<REDACTED_GROUP_ID>")
                .field("join", join)
                .finish(),
            Self::SendGroupChatMessage { .. } => f
                .debug_struct("SendGroupChatMessage")
                .field("group_id", &"<REDACTED_GROUP_ID>")
                .field("content", &"<REDACTED_CONTENT>")
                .finish(),
            Self::LoadGroupChatMessages { .. } => f
                .debug_struct("LoadGroupChatMessages")
                .field("group_id", &"<REDACTED_GROUP_ID>")
                .finish(),
            Self::ArchiveChatGroup { .. } => f
                .debug_struct("ArchiveChatGroup")
                .field("group_id", &"<REDACTED_GROUP_ID>")
                .field("reason", &"<REDACTED_REASON>")
                .finish(),
            Self::MarkChatRead { read_at_unix, .. } => f
                .debug_struct("MarkChatRead")
                .field("thread_id", &"<REDACTED_THREAD_ID>")
                .field("read_at_unix", read_at_unix)
                .finish(),
            Self::LoadWorkshopTools => f.write_str("LoadWorkshopTools"),
            Self::IssuePhysicalQrInvite => f.write_str("IssuePhysicalQrInvite"),
            Self::AskLocalAiHelper { .. } => f
                .debug_struct("AskLocalAiHelper")
                .field("prompt", &"<REDACTED_PROMPT>")
                .finish(),
            Self::LoadSettingsPreferences => f.write_str("LoadSettingsPreferences"),
            Self::UpdateSettingsPreferences {
                notifications_enabled,
                quiet_hours_enabled,
                auto_lock_seconds,
                ..
            } => f
                .debug_struct("UpdateSettingsPreferences")
                .field("notifications_enabled", notifications_enabled)
                .field("quiet_hours_enabled", quiet_hours_enabled)
                .field("auto_lock_seconds", auto_lock_seconds)
                .finish(),
            Self::ChangeSpendPin { slot, .. } => f
                .debug_struct("ChangeSpendPin")
                .field("current_pin", &"<REDACTED_PIN>")
                .field("new_pin", &"<REDACTED_PIN>")
                .field("slot", slot)
                .finish(),
            Self::LeaveActiveCommunity => f.write_str("LeaveActiveCommunity"),
            Self::ResetDeviceToOnboarding {
                confirm_backup_acknowledged,
                spend_pin,
                ..
            } => f
                .debug_struct("ResetDeviceToOnboarding")
                .field("confirm_backup_acknowledged", confirm_backup_acknowledged)
                .field("confirm_wipe_phrase", &"<REDACTED_CONFIRM>")
                .field("has_spend_pin", &spend_pin.is_some())
                .finish(),
            Self::BuildSafeDiagnostics {
                app_version,
                platform,
                ..
            } => f
                .debug_struct("BuildSafeDiagnostics")
                .field("app_version", app_version)
                .field("platform", platform)
                .finish(),
            Self::ImportSovereignAccount {
                nostr_passphrase,
                wallet_mnemonic,
                ..
            } => f
                .debug_struct("ImportSovereignAccount")
                .field("spend_pin", &"<REDACTED_PIN>")
                .field("nostr_key", &"<REDACTED_NOSTR_KEY>")
                .field("has_nostr_passphrase", &nostr_passphrase.is_some())
                .field("has_wallet_mnemonic", &wallet_mnemonic.is_some())
                .finish(),
            Self::QueryTownsquareFeed { scope } => f
                .debug_struct("QueryTownsquareFeed")
                .field("scope", scope)
                .finish(),
            Self::QueryProfileByPubkey { scope, .. } => f
                .debug_struct("QueryProfileByPubkey")
                .field("pubkey", &"<REDACTED_PUBKEY>")
                .field("scope", scope)
                .finish(),
            Self::QueryReceivedConfidentialReports => {
                f.write_str("QueryReceivedConfidentialReports")
            }
            Self::FetchMapMerchants => f.write_str("FetchMapMerchants"),
            Self::QueryCachedMapMerchants => f.write_str("QueryCachedMapMerchants"),
            Self::ToggleFollowPubkey { .. } => f
                .debug_struct("ToggleFollowPubkey")
                .field("pubkey", &"<REDACTED_PUBKEY>")
                .finish(),
            Self::QueryFollowedPubkeys => f.write_str("QueryFollowedPubkeys"),
            Self::AddWalletContact {
                role_badge, pubkey, ..
            } => f
                .debug_struct("AddWalletContact")
                .field("display_name", &"<REDACTED_NAME>")
                .field("lud16", &"<REDACTED_LUD16>")
                .field("has_role_badge", &role_badge.is_some())
                .field("has_pubkey", &pubkey.is_some())
                .finish(),
            Self::RemoveWalletContact { .. } => f
                .debug_struct("RemoveWalletContact")
                .field("contact_id", &"<REDACTED_ID>")
                .finish(),
            Self::QueryWalletContacts => f.write_str("QueryWalletContacts"),
            Self::ConfigureSparkApiKey { .. } => f
                .debug_struct("ConfigureSparkApiKey")
                .field("api_key", &"<REDACTED_SECRET>")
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

/// Returns `true` if `relay_url` targets an RFC 2606 `.example` demonstration host
/// (case-insensitive, e.g., `wss://relay.local.example`, `wss://relay.kijiji.example`,
/// `wss://kilifi.circular.example`, `wss://relay.kimbo.example`).
#[must_use]
pub(crate) fn is_example_demo_relay(relay_url: &str) -> bool {
    let trimmed = relay_url.trim();
    if trimmed.is_empty() {
        return false;
    }
    let without_scheme = trimmed
        .split_once("://")
        .map_or(trimmed, |(_, rest)| rest);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, h)| h);
    let host = if host_port.starts_with('[') {
        host_port
    } else {
        host_port.split_once(':').map_or(host_port, |(h, _)| h)
    };
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    normalized == "example" || normalized.ends_with(".example")
}

/// Returns the active community's custom category allowlist when populated, or `None` so callers
/// fall back safely to the 12 canonical `MARKET_LISTING_CATEGORIES`.
fn active_community_custom_categories(comm: &CommunityStateDto) -> Option<&[String]> {
    if comm.market_categories.is_empty() {
        None
    } else {
        Some(comm.market_categories.as_slice())
    }
}

struct CommunityRegistryState {
    active_community_id: String,
    joined: Vec<CommunityStateDto>,
    catalog_by_relay: BTreeMap<String, CommunityStateDto>,
}

impl CommunityRegistryState {
    fn empty() -> Self {
        Self {
            active_community_id: String::new(),
            joined: Vec::new(),
            catalog_by_relay: BTreeMap::new(),
        }
    }

    fn unjoined_placeholder() -> CommunityStateDto {
        CommunityStateDto {
            community_id: String::new(),
            name: "Kijiji".to_string(),
            relay_url: String::new(),
            blossom_url: String::new(),
            lnurl_domain: DEFAULT_FALLBACK_LNURL_DOMAIN.to_string(),
            address_rail_mode: CommunityLnurlMode::SharedFallbackDomain,
            relay_pubkey: None,
            authoritative_lnurl_nostr_pubkey: None,
            fiat_currency: DEFAULT_FIAT_CURRENCY.to_string(),
            city_weather_code: CityWeatherCode::Rainy,
            role: CommunityRole::Neighbor,
            p2p_listing_expiry_days: DEFAULT_MARKET_P2P_EXPIRY_DAYS,
            market_categories: default_market_listing_categories(),
        }
    }

    fn seeded() -> Self {
        let default_community = CommunityStateDto {
            community_id: DEFAULT_COMMUNITY_ID.to_string(),
            name: DEFAULT_COMMUNITY_NAME.to_string(),
            relay_url: DEFAULT_COMMUNITY_RELAY_URL.to_string(),
            blossom_url: DEFAULT_COMMUNITY_BLOSSOM_URL.to_string(),
            lnurl_domain: DEFAULT_FALLBACK_LNURL_DOMAIN.to_string(),
            address_rail_mode: CommunityLnurlMode::SharedFallbackDomain,
            relay_pubkey: None,
            authoritative_lnurl_nostr_pubkey: None,
            fiat_currency: DEFAULT_FIAT_CURRENCY.to_string(),
            city_weather_code: CityWeatherCode::Rainy,
            role: CommunityRole::Neighbor,
            p2p_listing_expiry_days: DEFAULT_MARKET_P2P_EXPIRY_DAYS,
            market_categories: default_market_listing_categories(),
        };
        let kilifi = CommunityStateDto {
            community_id: KILIFI_COMMUNITY_ID.to_string(),
            name: KILIFI_COMMUNITY_NAME.to_string(),
            relay_url: KILIFI_COMMUNITY_RELAY_URL.to_string(),
            blossom_url: KILIFI_COMMUNITY_BLOSSOM_URL.to_string(),
            lnurl_domain: KILIFI_COMMUNITY_LNURL_DOMAIN.to_string(),
            address_rail_mode: CommunityLnurlMode::BreezManagedCustomDomain,
            relay_pubkey: None,
            authoritative_lnurl_nostr_pubkey: None,
            fiat_currency: DEFAULT_FIAT_CURRENCY.to_string(),
            city_weather_code: CityWeatherCode::Sunny,
            role: CommunityRole::Neighbor,
            p2p_listing_expiry_days: DEFAULT_MARKET_P2P_EXPIRY_DAYS,
            market_categories: default_market_listing_categories(),
        };
        let mut catalog_by_relay = BTreeMap::new();
        catalog_by_relay.insert(
            default_community.relay_url.clone(),
            default_community.clone(),
        );
        catalog_by_relay.insert(kilifi.relay_url.clone(), kilifi);
        Self {
            active_community_id: DEFAULT_COMMUNITY_ID.to_string(),
            joined: vec![default_community],
            catalog_by_relay,
        }
    }

    fn prune_example_demo_communities(&mut self) -> bool {
        let before_joined = self.joined.len();
        let before_catalog = self.catalog_by_relay.len();
        let before_active = self.active_community_id.clone();

        self.joined.retain(|c| !is_example_demo_relay(&c.relay_url));
        self.catalog_by_relay.retain(|relay, c| {
            !is_example_demo_relay(relay) && !is_example_demo_relay(&c.relay_url)
        });

        let active_still_exists = !self.active_community_id.is_empty()
            && self
                .joined
                .iter()
                .any(|c| c.community_id == self.active_community_id);
        if !active_still_exists {
            self.active_community_id = self
                .joined
                .first()
                .map(|c| c.community_id.clone())
                .unwrap_or_default();
        }

        self.joined.len() != before_joined
            || self.catalog_by_relay.len() != before_catalog
            || self.active_community_id != before_active
    }

    fn active(&self) -> CommunityStateDto {
        self.joined
            .iter()
            .find(|c| c.community_id == self.active_community_id)
            .cloned()
            .or_else(|| self.joined.first().cloned())
            .unwrap_or_else(Self::unjoined_placeholder)
    }

    /// Collects deduplicated union of BOTH `relay_url` AND `blossom_url` across `joined ∪ catalog_by_relay`
    /// (`SEC-P4S6-SPEC-08`) so zero community relay or Blossom origins can leak onto `PublicInternational`.
    fn known_private_origins(&self) -> Vec<String> {
        let mut out = Vec::new();
        for c in self.joined.iter().chain(self.catalog_by_relay.values()) {
            for candidate in [&c.relay_url, &c.blossom_url] {
                let norm = candidate.trim();
                if !norm.is_empty() && !out.iter().any(|existing| existing == norm) {
                    out.push(norm.to_string());
                }
            }
        }
        out
    }
}

#[derive(Clone)]
struct SyncedProfileRecord {
    name: String,
    display_name: String,
    about: String,
    picture: Option<String>,
    banner: Option<String>,
    lud16: Option<String>,
    nip05: Option<String>,
    website: Option<String>,
    is_shop_profile: bool,
    role_badge: Option<String>,
    neighborhood_label: Option<String>,
    linked_owner_pubkey: Option<String>,
    event_id: String,
    updated_at_unix: i64,
}

impl SyncedProfileRecord {
    fn zeroize_fields(&mut self) {
        self.name.zeroize();
        self.display_name.zeroize();
        self.about.zeroize();
        if let Some(ref mut v) = self.picture {
            v.zeroize();
        }
        if let Some(ref mut v) = self.banner {
            v.zeroize();
        }
        if let Some(ref mut v) = self.lud16 {
            v.zeroize();
        }
        if let Some(ref mut v) = self.nip05 {
            v.zeroize();
        }
        if let Some(ref mut v) = self.website {
            v.zeroize();
        }
        self.is_shop_profile = false;
        if let Some(ref mut v) = self.role_badge {
            v.zeroize();
        }
        if let Some(ref mut v) = self.neighborhood_label {
            v.zeroize();
        }
        if let Some(ref mut v) = self.linked_owner_pubkey {
            v.zeroize();
        }
        self.event_id.zeroize();
        self.updated_at_unix = 0;
    }
}

#[derive(Default)]
struct VolatileProfileStore {
    by_slot: BTreeMap<ProfileSlot, (NostrProfileMetadata, Option<NostrEventEnvelope>)>,
    synced_by_pubkey: BTreeMap<String, SyncedProfileRecord>,
    /// Strictly isolated `PublicInternational` `kind:0` profile cache (capped at `256` entries,
    /// NEVER writes into `LocalCommunity` `synced_by_pubkey` or own `by_slot`, `SEC-B1-02`).
    international_profiles: HashMap<String, SyncedProfileRecord>,
}

/// Extracts canonical lowercase host from a `wss://` or `https://` origin string.
#[must_use]
fn extract_origin_host_lower(raw_origin: &str) -> Option<String> {
    let trimmed = raw_origin.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = trimmed
        .split_once("://")
        .map_or(trimmed, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hp)| hp);
    let host = if host_port.starts_with('[') {
        host_port
    } else {
        host_port.split_once(':').map_or(host_port, |(h, _)| h)
    };
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    (!lower.is_empty()).then_some(lower)
}

/// Validates a `PublicInternational` `kind:0` `picture`/`banner`/`website` URL via
/// `validate_public_https_url` AND rejects any URL whose host collides with any known private
/// community relay or Blossom origin (`NEG-01`).
#[must_use]
fn validate_international_profile_media_url(
    raw_url: &str,
    private_hosts: &[String],
    trace_id: &str,
) -> Option<String> {
    let (host_lower, clean_url) = validate_public_https_url(raw_url, trace_id).ok()?;
    let norm_host = host_lower.trim_end_matches('.');
    if private_hosts.iter().any(|ph| ph == norm_host) {
        return None;
    }
    Some(clean_url)
}

#[must_use]
fn preferred_profile_name(display_name: &str, name: &str) -> Option<String> {
    let d = display_name.trim();
    if !d.is_empty() {
        Some(d.to_string())
    } else {
        let n = name.trim();
        if !n.is_empty() {
            Some(n.to_string())
        } else {
            None
        }
    }
}

/// Strict Townsquare feed kind allowlist: ONLY real feed kinds may enter `townsquare_feed`
/// (`kind:0` metadata, `kind:1059` gift wraps, plain `30402` listings without `["t","discount"]`,
/// reactions, zaps, governance, and draft kinds MUST NEVER pollute Townsquare).
#[must_use]
fn is_townsquare_feed_event(ev: &NostrEventEnvelope) -> bool {
    match ev.kind {
        1 | 11 | 1111 | 30023 | 31922 | 31923 => true,
        30402 => ev.tags.iter().any(|t| {
            t.len() >= 2 && t[0] == "t" && t[1].eq_ignore_ascii_case("discount")
        }),
        _ => false,
    }
}

/// Fail-closed Blossom image URL validator (`SEC-B1-02` / `BLOCKING-02`):
/// requires `https://`, optional `:443` only, exact lowercase host match against
/// the active community's verified `blossom_url` origin, zero userinfo/query/fragment/
/// whitespace/control/BiDi/backslash characters, and exact `/blossom/<sha256_hex64>` path.
fn validate_pinned_community_blossom_url(
    raw_url: &str,
    active_blossom_origin: &str,
    trace_id: &str,
) -> Option<String> {
    let trimmed_origin = active_blossom_origin.trim();
    if trimmed_origin.is_empty() {
        return None;
    }
    let expected_host = validate_blossom_origin_for_https(
        trimmed_origin,
        ErrorCode::BlossomOriginInsecure,
        trace_id,
    )
    .ok()?;

    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.contains('\\')
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || has_forbidden_control_or_bidi(trimmed, false)
    {
        return None;
    }

    let (parsed_host, clean_url) = validate_public_https_url(trimmed, trace_id).ok()?;
    if !parsed_host.eq_ignore_ascii_case(&expected_host) {
        return None;
    }

    let without_scheme = clean_url
        .strip_prefix("https://")
        .or_else(|| clean_url.strip_prefix("HTTPS://"))?;
    let slash_idx = without_scheme.find('/')?;
    let authority = &without_scheme[..slash_idx];
    let path = &without_scheme[slash_idx..];

    let authority_host = if let Some((h, port)) = authority.split_once(':') {
        if port != "443" {
            return None;
        }
        h
    } else {
        authority
    };
    if !authority_host.eq_ignore_ascii_case(&expected_host) {
        return None;
    }

    let digest = path.strip_prefix("/blossom/")?;
    if !is_canonical_hex64(digest) {
        return None;
    }

    Some(format!("https://{expected_host}/blossom/{digest}"))
}

/// Strips ASCII control characters and Unicode BiDi/zero-width overrides from untrusted
/// synced `kind:0` text fields, rejects raw HTML/script fail-closed, and caps length.
#[must_use]
fn sanitize_inbound_profile_text(
    raw: &str,
    max_chars: usize,
    allow_newline: bool,
    trace_id: &str,
) -> String {
    let stripped: String = raw
        .chars()
        .filter(|&ch| {
            let cp = ch as u32;
            if cp <= 0x1F {
                allow_newline && ch == '\n'
            } else {
                cp != 0x7F
                    && !matches!(
                        ch,
                        '\u{202A}'..='\u{202E}'
                            | '\u{2066}'..='\u{2069}'
                            | '\u{200B}'..='\u{200F}'
                            | '\u{FEFF}'
                    )
            }
        })
        .take(max_chars)
        .collect();
    let trimmed = stripped.trim().to_string();
    if trimmed.is_empty() || reject_raw_html_or_script(&trimmed, trace_id).is_err() {
        return String::new();
    }
    trimmed
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedCommunitiesState {
    active_community_id: String,
    joined: Vec<CommunityStateDto>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedProfilesState {
    by_slot: BTreeMap<ProfileSlot, (NostrProfileMetadata, Option<NostrEventEnvelope>)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedFollowedPubkeys {
    #[serde(default)]
    community_id: String,
    #[serde(default)]
    pubkeys: Vec<String>,
    #[serde(default)]
    updated_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedWalletContacts {
    #[serde(default)]
    contacts: Vec<WalletContactDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedSyncedLocalEvents {
    #[serde(default)]
    community_id: String,
    #[serde(default)]
    events: Vec<NostrEventEnvelope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedPrivateDms {
    #[serde(default)]
    community_id: String,
    #[serde(default)]
    dms: Vec<PrivateDmRecordDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedClassroomCompletedLesson {
    course_id: String,
    lesson_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedClassroomQuizScore {
    course_id: String,
    lesson_id: String,
    score_pct: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedClassroomState {
    #[serde(default)]
    community_id: String,
    #[serde(default)]
    syllabi: BTreeMap<String, NostrEventEnvelope>,
    #[serde(default)]
    lessons: BTreeMap<String, NostrEventEnvelope>,
    #[serde(default)]
    completed_lessons: Vec<PersistedClassroomCompletedLesson>,
    #[serde(default)]
    last_quiz_scores: Vec<PersistedClassroomQuizScore>,
    #[serde(default)]
    saved_offline_courses: Vec<String>,
    #[serde(default)]
    certificates: Vec<ClassroomCertificateDto>,
    #[serde(default)]
    certificate_profile_visibility: BTreeMap<String, bool>,
    #[serde(default)]
    educator_progress_receipts_queued: u32,
    #[serde(default)]
    allowlisted_educators_by_course: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    paid_courses: Vec<String>,
    #[serde(default)]
    drip_clock_floor_unix: i64,
}

struct SyncRuntimeTracker {
    connectivity: SyncConnectivity,
    last_sync_unix: Option<i64>,
    revoked_or_closed: bool,
    last_error_code: Option<String>,
}

#[derive(Default)]
struct ClassroomRuntimeState {
    syllabi_by_community: BTreeMap<String, BTreeMap<String, NostrEventEnvelope>>,
    lessons_by_community: BTreeMap<String, BTreeMap<String, NostrEventEnvelope>>,
    completed_lessons: BTreeSet<(String, String, String)>,
    last_quiz_scores: BTreeMap<(String, String, String), u8>,
    saved_offline_courses: BTreeSet<(String, String)>,
    certificates: BTreeMap<String, (String, ClassroomCertificateDto)>,
    certificate_profile_visibility: BTreeMap<(String, String), bool>,
    educator_progress_receipts_queued_by_community: BTreeMap<String, u32>,
    allowlisted_educators_by_course: BTreeMap<(String, String), Vec<String>>,
    paid_courses: BTreeSet<(String, String)>,
    drip_clock_floor: DripClockFloor,
}

impl ClassroomRuntimeState {
    fn zeroize_and_clear(&mut self) {
        for courses in self.syllabi_by_community.values_mut() {
            for ev in courses.values_mut() {
                zeroize_envelope(ev);
            }
        }
        self.syllabi_by_community.clear();
        for lessons in self.lessons_by_community.values_mut() {
            for ev in lessons.values_mut() {
                zeroize_envelope(ev);
            }
        }
        self.lessons_by_community.clear();
        self.completed_lessons.clear();
        self.last_quiz_scores.clear();
        self.saved_offline_courses.clear();
        self.certificates.clear();
        self.certificate_profile_visibility.clear();
        self.educator_progress_receipts_queued_by_community.clear();
        self.allowlisted_educators_by_course.clear();
        self.paid_courses.clear();
        self.drip_clock_floor = DripClockFloor::default();
    }

    fn clear_community(&mut self, community_id: &str) {
        if let Some(mut courses) = self.syllabi_by_community.remove(community_id) {
            for ev in courses.values_mut() {
                zeroize_envelope(ev);
            }
        }
        if let Some(mut lessons) = self.lessons_by_community.remove(community_id) {
            for ev in lessons.values_mut() {
                zeroize_envelope(ev);
            }
        }
        self.completed_lessons.retain(|(cid, _, _)| cid != community_id);
        self.last_quiz_scores.retain(|(cid, _, _), _| cid != community_id);
        self.saved_offline_courses.retain(|(cid, _)| cid != community_id);
        self.certificates.retain(|_, (cid, _)| cid != community_id);
        self.certificate_profile_visibility
            .retain(|(cid, _), _| cid != community_id);
        self.educator_progress_receipts_queued_by_community
            .remove(community_id);
        self.allowlisted_educators_by_course
            .retain(|(cid, _), _| cid != community_id);
        self.paid_courses.retain(|(cid, _)| cid != community_id);
    }
}

impl Default for SyncRuntimeTracker {
    fn default() -> Self {
        Self {
            connectivity: SyncConnectivity::Offline,
            last_sync_unix: None,
            revoked_or_closed: false,
            last_error_code: None,
        }
    }
}

fn build_network_tokio_runtime() -> tokio::runtime::Runtime {
    match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("pca-net-worker")
        .build()
    {
        Ok(rt) => rt,
        Err(_) => std::process::abort(),
    }
}

fn default_live_network_transport() -> Arc<dyn LiveNetworkTransport> {
    #[cfg(feature = "live-network")]
    {
        match RustlsLiveNetworkTransport::new() {
            Ok(t) => Arc::new(t),
            Err(_) => Arc::new(DisabledLiveNetworkTransport),
        }
    }
    #[cfg(not(feature = "live-network"))]
    {
        Arc::new(DisabledLiveNetworkTransport)
    }
}

/// Single runtime entrypoint instantiated by Flutter (Mobile/Desktop/Web) and headless parity tests.
pub struct AppRuntime {
    security: Arc<RuntimeSecurityBoundary>,
    wallet: SparkWalletAdapter,
    shop_wallet: SparkWalletAdapter,
    #[cfg(feature = "live-spark-sdk")]
    live_personal_spark: RwLock<Option<Arc<LiveSparkWalletAdapter>>>,
    #[cfg(feature = "live-spark-sdk")]
    live_shop_spark: RwLock<Option<Arc<LiveSparkWalletAdapter>>>,
    #[cfg(feature = "live-spark-sdk")]
    live_spark_connected: AtomicBool,
    /// Opt-in runtime-configured Breez Spark API key strictly in RAM (`Zeroizing<String>`, never
    /// persisted to disk, never logged, zeroized on lock/wipe/reset/drop — `H1`).
    runtime_spark_api_key: Mutex<Option<Zeroizing<String>>>,
    admission: AdmissionAdapter,
    merchant_delegation: MerchantDelegationAdapter,
    persistence: RwLock<Arc<dyn LocalPersistencePort>>,
    vault_store: RwLock<Option<Arc<SqlitePersistenceStore>>>,
    storage_root_dir: RwLock<Option<PathBuf>>,
    storage_configured: AtomicBool,
    storage_op_lock: Mutex<()>,
    session_epoch: AtomicU64,
    cancel_tx: tokio::sync::watch::Sender<u64>,
    async_rt: Option<tokio::runtime::Runtime>,
    network: Arc<dyn LiveNetworkTransport>,
    outbox: Mutex<OutboxStore>,
    sync_cursors: Mutex<PersistedSyncCursors>,
    /// Volatile session-only set of relay URLs already hydrated in RAM during the current session (`C1`).
    /// Cleared on cold restart, `wipe_all_volatile_state`, and (for private relays) on community switch/leave/CLOSED!
    hydrated_relays_this_session: Mutex<HashSet<String>>,
    public_relays: Mutex<PersistedPublicRelays>,
    sync_tracker: Mutex<SyncRuntimeTracker>,
    lnurl_client: Arc<dyn LnurlHttpClientPort>,
    pending_payout_confirmations: Mutex<BTreeMap<(Option<String>, String), i64>>,
    recent_zap_attempts: Mutex<Vec<RecentZapAttempt>>,
    zap_attempt_seq: AtomicU64,
    townsquare_feed: Mutex<Vec<(RelayScope, NostrEventEnvelope)>>,
    market_listings: Mutex<Vec<MarketListingDto>>,
    communities: Mutex<CommunityRegistryState>,
    profiles: Mutex<VolatileProfileStore>,
    private_dms: Mutex<Vec<PrivateDmRecordDto>>,
    received_confidential_reports: Mutex<Vec<ReceivedConfidentialReportDto>>,
    map_merchants_cache: Mutex<Option<MapMerchantsWireResponse>>,
    followed_pubkeys: Mutex<PersistedFollowedPubkeys>,
    wallet_contacts: Mutex<Vec<WalletContactDto>>,
    cached_local_events: Mutex<Vec<NostrEventEnvelope>>,
    wallet_prefs: Mutex<PersistedWalletPrefsDto>,
    fiat_rates_cache: Mutex<BTreeMap<String, ExchangeRateSnapshot>>,
    rate_history: Mutex<BTreeMap<String, Vec<RateHistoryPointDto>>>,
    classroom: Mutex<ClassroomRuntimeState>,
    townsquare_chat: Mutex<TownsquareAndChatState>,
    workshop: Mutex<WorkshopRuntimeState>,
    settings_prefs: Mutex<SettingsPreferencesDto>,
    entropy: Arc<dyn EntropyPort>,
    rate_fetched_at_unix: i64,
}

impl Drop for AppRuntime {
    fn drop(&mut self) {
        self.wipe_all_volatile_state();
        if let Some(rt) = self.async_rt.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                rt.shutdown_background();
            } else {
                drop(rt);
            }
        }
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
        let lnurl_client: Arc<dyn LnurlHttpClientPort> = {
            #[cfg(feature = "live-network")]
            {
                match PinnedLnurlHttpsClient::new_live_tls() {
                    Ok(client) => Arc::new(client),
                    Err(_) => Arc::new(PinnedLnurlHttpsClient::new_fail_closed_default()),
                }
            }
            #[cfg(not(feature = "live-network"))]
            {
                Arc::new(PinnedLnurlHttpsClient::new_fail_closed_default())
            }
        };
        Self::new_with_ports(
            is_web_surface,
            clock,
            entropy,
            Arc::new(VolatilePersistenceStore::default()),
            lnurl_client,
        )
    }

    /// Full hexagonal constructor injecting non-secret [`LocalPersistencePort`] (durable on native,
    /// forced strictly RAM-only on Web `DAG-04`) and SSRF-pinned [`LnurlHttpClientPort`] (`SEC-P4S6-SPEC-04`).
    #[must_use]
    pub fn new_with_ports(
        is_web_surface: bool,
        clock: Arc<dyn ClockPort>,
        entropy: Arc<dyn EntropyPort>,
        persistence: Arc<dyn LocalPersistencePort>,
        lnurl_client: Arc<dyn LnurlHttpClientPort>,
    ) -> Self {
        let effective_persistence: Arc<dyn LocalPersistencePort> = if is_web_surface {
            Arc::new(VolatilePersistenceStore::default())
        } else {
            persistence
        };
        let rate_fetched_at_unix = clock.now_unix();
        let admission = AdmissionAdapter::new(entropy.clone());
        let _ = admission.register_community_metadata(
            DEFAULT_COMMUNITY_RELAY_URL,
            vec![],
            vec!["general".to_string(), "announcements".to_string()],
            "seed-kijiji",
        );
        let _ = admission.register_community_metadata(
            KILIFI_COMMUNITY_RELAY_URL,
            vec![],
            vec!["general".to_string(), "announcements".to_string()],
            "seed-kilifi",
        );
        let _ = admission.register_seeded_invite_code(
            KILIFI_COMMUNITY_RELAY_URL,
            DEFAULT_KILIFI_INVITE_CODE,
            CommunityRole::Neighbor,
            100,
            1,
            i64::MAX / 2,
            "seed-kilifi-inv",
        );
        let _ = admission.register_seeded_invite_code(
            KILIFI_COMMUNITY_RELAY_URL,
            DEMO_KILIFI_INVITE_CODE,
            CommunityRole::Neighbor,
            100,
            1,
            i64::MAX / 2,
            "seed-kilifi-demo-inv",
        );

        let network = default_live_network_transport();
        let initial_communities = if network.is_live_enabled() {
            CommunityRegistryState::empty()
        } else {
            CommunityRegistryState::seeded()
        };

        let (cancel_tx, _cancel_rx) = tokio::sync::watch::channel(1u64);
        Self {
            security: Arc::new(RuntimeSecurityBoundary::new(is_web_surface, clock)),
            wallet: SparkWalletAdapter::new(0),
            shop_wallet: SparkWalletAdapter::new(0),
            #[cfg(feature = "live-spark-sdk")]
            live_personal_spark: RwLock::new(None),
            #[cfg(feature = "live-spark-sdk")]
            live_shop_spark: RwLock::new(None),
            #[cfg(feature = "live-spark-sdk")]
            live_spark_connected: AtomicBool::new(false),
            runtime_spark_api_key: Mutex::new(None),
            admission,
            merchant_delegation: MerchantDelegationAdapter::new(entropy.clone()),
            persistence: RwLock::new(effective_persistence),
            vault_store: RwLock::new(None),
            storage_root_dir: RwLock::new(None),
            storage_configured: AtomicBool::new(false),
            storage_op_lock: Mutex::new(()),
            session_epoch: AtomicU64::new(1),
            cancel_tx,
            async_rt: Some(build_network_tokio_runtime()),
            network,
            outbox: Mutex::new(OutboxStore::new()),
            sync_cursors: Mutex::new(PersistedSyncCursors::default()),
            hydrated_relays_this_session: Mutex::new(HashSet::new()),
            public_relays: Mutex::new(PersistedPublicRelays::default()),
            sync_tracker: Mutex::new(SyncRuntimeTracker::default()),
            lnurl_client,
            pending_payout_confirmations: Mutex::new(BTreeMap::new()),
            recent_zap_attempts: Mutex::new(Vec::new()),
            zap_attempt_seq: AtomicU64::new(0),
            townsquare_feed: Mutex::new(Vec::new()),
            market_listings: Mutex::new(Vec::new()),
            communities: Mutex::new(initial_communities),
            profiles: Mutex::new(VolatileProfileStore::default()),
            private_dms: Mutex::new(Vec::new()),
            received_confidential_reports: Mutex::new(Vec::new()),
            map_merchants_cache: Mutex::new(None),
            followed_pubkeys: Mutex::new(PersistedFollowedPubkeys::default()),
            wallet_contacts: Mutex::new(Vec::new()),
            cached_local_events: Mutex::new(Vec::new()),
            wallet_prefs: Mutex::new(PersistedWalletPrefsDto::default()),
            fiat_rates_cache: Mutex::new(BTreeMap::new()),
            rate_history: Mutex::new(BTreeMap::new()),
            classroom: Mutex::new(ClassroomRuntimeState::default()),
            townsquare_chat: Mutex::new(TownsquareAndChatState::default()),
            workshop: Mutex::new(WorkshopRuntimeState::default()),
            settings_prefs: Mutex::new(SettingsPreferencesDto::default()),
            entropy,
            rate_fetched_at_unix,
        }
    }

    /// Returns whether live network transport is enabled on this runtime instance.
    #[must_use]
    pub fn is_live_network_enabled(&self) -> bool {
        self.network.is_live_enabled()
    }

    fn default_communities_state(&self) -> CommunityRegistryState {
        if self.network.is_live_enabled() {
            CommunityRegistryState::empty()
        } else {
            CommunityRegistryState::seeded()
        }
    }

    /// Replaces the hexagonal [`LiveNetworkTransport`] seam (used by offline loopback integration tests).
    #[must_use]
    pub fn with_network_transport(mut self, transport: Arc<dyn LiveNetworkTransport>) -> Self {
        let initial_communities = if transport.is_live_enabled() {
            CommunityRegistryState::empty()
        } else {
            CommunityRegistryState::seeded()
        };
        self.network = transport;
        self.communities = Mutex::new(initial_communities);
        self
    }

    /// Returns the monotonic session epoch incremented on every `LockAndWipeSession` (`SEC-M22-SPEC-04`).
    #[must_use]
    pub fn session_epoch(&self) -> u64 {
        self.session_epoch.load(Ordering::SeqCst)
    }

    /// Returns a copy of persisted/active clamped sync cursors (`relay_url -> since_unix`).
    #[must_use]
    pub fn query_sync_cursors(&self) -> BTreeMap<String, i64> {
        self.sync_cursors
            .lock()
            .map(|g| g.cursors_by_relay.clone())
            .unwrap_or_default()
    }

    /// Returns configured International `NIP-65` public relay URLs.
    #[must_use]
    pub fn query_public_relays(&self) -> Vec<String> {
        self.public_relays
            .lock()
            .map(|g| g.relay_urls.clone())
            .unwrap_or_default()
    }

    /// Returns a read-only snapshot of queued offline outbox entries.
    #[must_use]
    pub fn query_outbox_snapshot(&self) -> PersistedOutboxQueue {
        self.outbox
            .lock()
            .map(|g| g.snapshot())
            .unwrap_or_default()
    }

    /// Validates that the runtime currently holds an authenticated active session (`SEC-S24-DELTA-01`):
    /// - Native: requires an unlocked/loaded personal vault (`loaded_vault_pubkey`).
    /// - Web Companion: rejects `RuntimeWebAuthMode::UnauthenticatedGate`.
    fn ensure_authenticated_session(&self, trace_id: &str) -> Result<(), DomainError> {
        if self.security.is_web_surface() {
            if self.security.web_auth_mode() == RuntimeWebAuthMode::UnauthenticatedGate {
                return Err(DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("operation requires an authenticated session"));
            }
            Ok(())
        } else {
            let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
            Ok(())
        }
    }

    /// Auto-prunes any configured International `public_relays` entry whose host collides with a
    /// newly joined community's `relay_url` or `blossom_url` (persisting if modified) so joining a
    /// community never triggers cold-boot `public_relays_v1` self-DoS while strictly enforcing
    /// `NEG-01` (`SEC-S24-DELTA-03`).
    fn prune_colliding_public_relays_for_origins(
        &self,
        private_origins: &[&str],
        trace_id: &str,
    ) -> Result<bool, DomainError> {
        let colliding_hosts: Vec<String> = private_origins
            .iter()
            .filter_map(|u| {
                let lower = u.trim().to_ascii_lowercase();
                if lower.starts_with("wss://") {
                    adapter_relay_sync::extract_canonical_wss_host_port(&lower, trace_id)
                        .ok()
                        .map(|(h, _)| h)
                } else if let Some(rest) = lower.strip_prefix("https://") {
                    rest.split('/')
                        .next()
                        .map(|h| h.split(':').next().unwrap_or(h).to_string())
                } else {
                    None
                }
            })
            .collect();
        if colliding_hosts.is_empty() {
            return Ok(false);
        }

        let modified = {
            let mut g = self.public_relays.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let before = g.relay_urls.len();
            g.relay_urls.retain(|raw| {
                let Ok((_, host, _)) = adapter_relay_sync::validate_public_wss_url(raw, trace_id)
                else {
                    return false;
                };
                !colliding_hosts.iter().any(|ch| ch == &host)
            });
            g.relay_urls.len() != before
        };

        if modified {
            self.persist_public_relays_if_configured(trace_id)?;
        }
        Ok(modified)
    }

    /// Validates and configures International `NIP-65` public relay URLs (persisted encrypted in `"public_relays_v1"`).
    pub fn configure_public_relays(
        &self,
        relays: Vec<String>,
        trace_id: &str,
    ) -> Result<Vec<String>, DomainError> {
        self.ensure_authenticated_session(trace_id)?;
        let known_private = self.known_private_origins_snapshot();
        let priv_refs: Vec<&str> = known_private.iter().map(String::as_str).collect();
        let validated = validate_public_relay_list(&relays, &priv_refs, trace_id)?;
        {
            let mut g = self.public_relays.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            g.relay_urls = validated.clone();
            g.configured = true;
        }
        self.persist_public_relays_if_configured(trace_id)?;
        Ok(validated)
    }

    /// Validates and enqueues an already-signed event into the partitioned encrypted offline outbox (`SEC-M22-05`).
    pub fn enqueue_signed_event_to_outbox(
        &self,
        origin_scope: RelayScope,
        origin_relay_url: &str,
        event: NostrEventEnvelope,
        trace_id: &str,
    ) -> Result<bool, DomainError> {
        let known_private = self.known_private_origins_snapshot();
        let priv_refs: Vec<&str> = known_private.iter().map(String::as_str).collect();
        let entry = OutboxEntry {
            origin_scope,
            origin_relay_url: origin_relay_url.to_string(),
            event,
            enqueued_at_unix: self.security.now_unix(),
        };
        let inserted = {
            let mut ob = self.outbox.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            ob.enqueue(entry, &priv_refs, trace_id)?
        };
        if inserted {
            self.persist_outbox_state_if_configured(trace_id)?;
        }
        Ok(inserted)
    }

    /// Fans out a signed `RelayScope::PublicInternational` event into the encrypted offline outbox
    /// across ALL configured International `NIP-65` public relays (up to `MAX_PUBLIC_RELAYS = 8`, `M2`).
    pub(crate) fn enqueue_public_international_fanout(
        &self,
        event: &NostrEventEnvelope,
        trace_id: &str,
    ) -> Result<usize, DomainError> {
        let pub_relays = self.query_public_relays();
        let mut enqueued = 0usize;
        for pub_url in pub_relays.iter().take(outbox::MAX_PUBLIC_RELAYS) {
            if self.enqueue_signed_event_to_outbox(
                RelayScope::PublicInternational,
                pub_url,
                event.clone(),
                trace_id,
            )? {
                enqueued = enqueued.saturating_add(1);
            }
        }
        Ok(enqueued)
    }

    fn known_private_origins_snapshot(&self) -> Vec<String> {
        self.communities
            .lock()
            .map(|g| g.known_private_origins())
            .unwrap_or_default()
    }

    fn known_private_hosts_snapshot(&self) -> Vec<String> {
        let mut hosts = Vec::new();
        for origin in self.known_private_origins_snapshot() {
            if let Some(h) = extract_origin_host_lower(&origin) {
                if !hosts.iter().any(|existing| existing == &h) {
                    hosts.push(h);
                }
            }
        }
        hosts
    }

    fn storage_root_dir_opt(&self) -> Option<PathBuf> {
        let guard = self
            .storage_root_dir
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clone()
    }

    fn clear_synced_profiles_in_ram(&self) {
        let mut guard = self
            .profiles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for rec in guard.synced_by_pubkey.values_mut() {
            rec.zeroize_fields();
        }
        guard.synced_by_pubkey.clear();
    }

    /// Zeroizes and removes ONLY `RelayScope::LocalCommunity` entries from `self.townsquare_feed`,
    /// preserving `RelayScope::PublicInternational` posts across community switches (`SEC-T4-01`).
    fn wipe_local_townsquare_feed(&self) {
        let mut guard = self
            .townsquare_feed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut idx = 0;
        while idx < guard.len() {
            if guard[idx].0 == RelayScope::LocalCommunity {
                let (_, mut ev) = guard.remove(idx);
                zeroize_envelope(&mut ev);
            } else {
                idx += 1;
            }
        }
    }

    /// Zeroizes and clears volatile in-memory private DMs (poisoned-lock safe, `SEC-T4-01`).
    fn wipe_private_dms_only(&self) {
        let mut dm_guard = self
            .private_dms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for dm in dm_guard.iter_mut() {
            dm.id.zeroize();
            dm.sender_pubkey.zeroize();
            dm.recipient_pubkey.zeroize();
            dm.peer_pubkey.zeroize();
            dm.is_outgoing = false;
            dm.content.zeroize();
            dm.protocol.zeroize();
            zeroize_envelope(&mut dm.gift_wrap_event);
        }
        dm_guard.clear();
    }

    fn wipe_map_merchants_cache(&self) {
        let mut guard = self
            .map_merchants_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ref mut cached) = *guard {
            for pin in &mut cached.merchants {
                pin.id.zeroize();
                pin.name.zeroize();
                pin.category.zeroize();
                pin.landmark_label.zeroize();
                pin.source.zeroize();
                if let Some(ref mut pk) = pin.merchant_pubkey {
                    pk.zeroize();
                }
            }
            cached.merchants.clear();
        }
        *guard = None;
    }

    fn wipe_received_confidential_reports(&self) {
        let mut guard = self
            .received_confidential_reports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for rep in guard.iter_mut() {
            rep.report_id.zeroize();
            rep.report_nonce.zeroize();
            rep.target_ref.zeroize();
            rep.category.zeroize();
            rep.gift_wrap_event_id.zeroize();
            rep.received_at_unix = 0;
        }
        guard.clear();
    }

    fn wipe_cached_local_events(&self) {
        let mut guard = self
            .cached_local_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for ev in guard.iter_mut() {
            zeroize_envelope(ev);
        }
        guard.clear();
    }

    fn wipe_followed_pubkeys(&self) {
        let mut guard = self
            .followed_pubkeys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.community_id.zeroize();
        for pk in &mut guard.pubkeys {
            pk.zeroize();
        }
        guard.pubkeys.clear();
        guard.updated_at_unix = 0;
    }

    fn wipe_wallet_contacts(&self) {
        let mut guard = self
            .wallet_contacts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for c in guard.iter_mut() {
            c.id.zeroize();
            c.display_name.zeroize();
            c.lud16.zeroize();
            if let Some(ref mut rb) = c.role_badge {
                rb.zeroize();
            }
            if let Some(ref mut pk) = c.pubkey {
                pk.zeroize();
            }
            c.created_at_unix = 0;
        }
        guard.clear();
    }

    /// Unconditionally deletes community-scoped encrypted SQLite caches (`synced_local_events_v1`,
    /// `private_dms_v1`, `followed_pubkeys_v1`, and `classroom_state_v1`) on community switch,
    /// join, leave, or `CLOSED` revocation — NEVER called on `LockAndWipeSession` so cold restarts
    /// retain offline projections safely (`H4`, `H5`, `C1`, `SEC-SB-03`).
    pub(crate) fn purge_persisted_community_caches_if_configured(&self) {
        if !self.is_native_storage_configured() {
            return;
        }
        let port = self.persistence_port();
        let _ = port.delete(NS_APP_STATE, APP_STATE_KEY_SYNCED_LOCAL_EVENTS);
        let _ = port.delete(NS_APP_STATE, APP_STATE_KEY_PRIVATE_DMS);
        let _ = port.delete(NS_APP_STATE, APP_STATE_KEY_FOLLOWED_PUBKEYS);
        let _ = port.delete(NS_APP_STATE, APP_STATE_KEY_CLASSROOM_STATE);
    }

    /// Prunes locally deleted target events (and replaceable `30402` coordinates) from
    /// `cached_local_events` AND records+persists the signed `kind:5` deletion event into
    /// `synced_local_events_v1` so deleted posts, listings, and unliked/un-reposted interactions
    /// NEVER resurrect on offline cold restart (`CR-SB-03`).
    pub(crate) fn record_local_deletion_and_prune_cache(
        &self,
        del_ev: &NostrEventEnvelope,
        target_event_ids: &[&str],
        target_a_coords: &[&str],
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if let Ok(mut cache) = self.cached_local_events.lock() {
            let mut idx = 0;
            while idx < cache.len() {
                let matches_id = target_event_ids.contains(&cache[idx].id.as_str());
                let matches_coord = !target_a_coords.is_empty()
                    && cache[idx].kind == 30402
                    && cache[idx].first_tag_value("d").is_some_and(|d| {
                        let coord = format!("30402:{}:{d}", cache[idx].pubkey);
                        target_a_coords.contains(&coord.as_str())
                    });
                if matches_id || matches_coord {
                    let mut removed = cache.remove(idx);
                    zeroize_envelope(&mut removed);
                } else {
                    idx += 1;
                }
            }
        }
        self.record_and_persist_local_event_cache(del_ev, trace_id)
    }

    fn record_local_event_in_ram_cache(&self, ev: &NostrEventEnvelope) {
        if ev.kind == KIND_GIFT_WRAP {
            return;
        }
        let Ok(mut cache) = self.cached_local_events.lock() else {
            return;
        };
        if cache.iter().any(|existing| existing.id == ev.id) {
            return;
        }
        cache.push(ev.clone());
        if cache.len() > MAX_PERSISTED_LOCAL_EVENTS {
            cache.sort_by(|a, b| {
                a.created_at
                    .cmp(&b.created_at)
                    .then_with(|| a.id.cmp(&b.id))
            });
            while cache.len() > MAX_PERSISTED_LOCAL_EVENTS {
                let mut evicted = cache.remove(0);
                zeroize_envelope(&mut evicted);
            }
        }
    }

    pub(crate) fn record_and_persist_local_event_cache(
        &self,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        self.record_local_event_in_ram_cache(ev);
        self.persist_synced_local_events_if_configured(trace_id)
    }

    fn persist_synced_local_events_if_configured(&self, trace_id: &str) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let active_comm_id = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active()
            .community_id;
        if active_comm_id.is_empty() {
            return Ok(());
        }
        let events = {
            let guard = self.cached_local_events.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let skip = guard.len().saturating_sub(MAX_PERSISTED_LOCAL_EVENTS);
            guard[skip..].to_vec()
        };
        let payload = PersistedSyncedLocalEvents {
            community_id: active_comm_id,
            events,
        };
        let bytes = serde_json::to_vec(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode synced_local_events_v1")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_SYNCED_LOCAL_EVENTS, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn persist_private_dms_if_configured(&self, trace_id: &str) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let active_comm_id = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active()
            .community_id;
        if active_comm_id.is_empty() {
            return Ok(());
        }
        let dms = {
            let guard = self.private_dms.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let skip = guard.len().saturating_sub(MAX_PERSISTED_PRIVATE_DMS);
            guard[skip..].to_vec()
        };
        let payload = PersistedPrivateDms {
            community_id: active_comm_id,
            dms,
        };
        let bytes = serde_json::to_vec(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode private_dms_v1")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_PRIVATE_DMS, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn persist_followed_pubkeys_if_configured(&self, trace_id: &str) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let active_comm_id = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active()
            .community_id;
        if active_comm_id.is_empty() {
            return Ok(());
        }
        let payload = {
            let mut guard = self.followed_pubkeys.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            guard.community_id = active_comm_id;
            guard.clone()
        };
        let bytes = serde_json::to_vec(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode followed_pubkeys_v1")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_FOLLOWED_PUBKEYS, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn persist_wallet_contacts_if_configured(&self, trace_id: &str) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let contacts = {
            let guard = self.wallet_contacts.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            guard.clone()
        };
        let payload = PersistedWalletContacts { contacts };
        let bytes = serde_json::to_vec(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode wallet_contacts_v1")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_WALLET_CONTACTS, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn purge_private_media_if_configured(&self) {
        if let Some(root) = self.storage_root_dir_opt() {
            purge_private_media_b1_and_staging(&root);
        }
        // SEC-T4-01 / COND-01: Never retain prior community's synced neighbor profiles, local
        // Townsquare feed, private DMs, market listings, cached local events, map pins, confidential
        // reports, or community-scoped pins/hides/groups across switch/join/revocation/wipe!
        // (PublicInternational Townsquare feed is preserved.)
        self.clear_synced_profiles_in_ram();
        self.wipe_local_townsquare_feed();
        self.wipe_private_dms_only();
        self.wipe_market_listings();
        self.wipe_map_merchants_cache();
        self.wipe_received_confidential_reports();
        self.wipe_cached_local_events();
        self.wipe_followed_pubkeys();
        self.wipe_classroom_state();
        self.reset_community_scoped_townsquare_and_chat_state();
        self.reset_workshop_state();
        // C1: Force full history hydration on next community sync whenever private RAM feed was purged!
        let public_urls = self.query_public_relays();
        if let Ok(mut hyd) = self.hydrated_relays_this_session.lock() {
            hyd.retain(|url| public_urls.iter().any(|p| p == url));
        }
    }

    fn persist_outbox_state_if_configured(&self, trace_id: &str) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let persisted = {
            let g = self.outbox.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            g.snapshot()
        };
        let bytes = serde_json::to_vec(&persisted).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode persisted outbox_queue_v1")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_OUTBOX_QUEUE, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn persist_sync_cursors_if_configured(&self, trace_id: &str) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let persisted = {
            let g = self.sync_cursors.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            g.clone()
        };
        let bytes = serde_json::to_vec(&persisted).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode persisted sync_cursors_v1")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_SYNC_CURSORS, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn persist_public_relays_if_configured(&self, trace_id: &str) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let persisted = {
            let g = self.public_relays.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            g.clone()
        };
        let bytes = serde_json::to_vec(&persisted).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode persisted public_relays_v1")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_PUBLIC_RELAYS, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn run_async<F, T>(&self, trace_id: &str, fut: F) -> Result<T, DomainError>
    where
        F: std::future::Future<Output = Result<T, DomainError>> + Send + 'static,
        T: Send + 'static,
    {
        let Some(ref rt) = self.async_rt else {
            return Err(
                DomainError::new(ErrorCode::RelayUnreachable, "app-runtime::network", trace_id)
                    .with_detail("network runtime is shut down"),
            );
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        rt.spawn(async move {
            let res = fut.await;
            let _ = tx.send(res);
        });
        rx.recv().map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, "app-runtime::network", trace_id)
                .with_detail("network worker closed before returning response")
        })?
    }

    fn push_feed_event_bounded(
        &self,
        scope: RelayScope,
        mut envelope: NostrEventEnvelope,
        trace_id: &str,
    ) -> Result<bool, DomainError> {
        if !is_townsquare_feed_event(&envelope) {
            zeroize_envelope(&mut envelope);
            return Ok(false);
        }
        if scope == RelayScope::PublicInternational
            && envelope.kind == 1
            && !is_readable_public_international_note(&envelope)
        {
            zeroize_envelope(&mut envelope);
            return Ok(false);
        }
        let mut feed = self.townsquare_feed.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;
        if feed
            .iter()
            .any(|(sc, ev)| *sc == scope && ev.id == envelope.id)
        {
            zeroize_envelope(&mut envelope);
            return Ok(false);
        }
        feed.push((scope, envelope));
        while feed.len() > MAX_FEED_EVENTS_IN_RAM {
            let (_, mut evicted) = feed.remove(0);
            zeroize_envelope(&mut evicted);
        }
        Ok(true)
    }

    fn ingest_synced_profile_metadata_kind0(
        &self,
        scope: RelayScope,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> Result<bool, DomainError> {
        if !is_canonical_hex64(&ev.pubkey)
            || ev.content.is_empty()
            || ev.content.len() > MAX_SYNCED_PROFILE_JSON_BYTES
        {
            return Ok(false);
        }
        let Ok(parsed_val) = serde_json::from_str::<serde_json::Value>(&ev.content) else {
            return Ok(false);
        };
        let Some(obj) = parsed_val.as_object() else {
            return Ok(false);
        };
        let raw_str = |key: &str| -> Option<&str> { obj.get(key).and_then(|v| v.as_str()) };

        // SEC-B1-02 & NEG-01: Strictly isolate `PublicInternational` `kind:0` into
        // `self.profiles.international_profiles` ONLY! NEVER write into `LocalCommunity`
        // `synced_by_pubkey` or overwrite own `by_slot`!
        if scope == RelayScope::PublicInternational {
            let private_hosts = self.known_private_hosts_snapshot();
            let name = raw_str("name")
                .map(|s| sanitize_inbound_profile_text(s, 64, false, trace_id))
                .unwrap_or_default();
            let display_name_raw = raw_str("display_name")
                .map(|s| sanitize_inbound_profile_text(s, 64, false, trace_id))
                .unwrap_or_default();
            let display_name = if display_name_raw.is_empty() {
                name.clone()
            } else {
                display_name_raw
            };
            let about = raw_str("about")
                .map(|s| sanitize_inbound_profile_text(s, 500, true, trace_id))
                .unwrap_or_default();
            let picture = raw_str("picture")
                .and_then(|s| validate_international_profile_media_url(s, &private_hosts, trace_id));
            let banner = raw_str("banner")
                .and_then(|s| validate_international_profile_media_url(s, &private_hosts, trace_id));
            let lud16 = raw_str("lud16").and_then(|s| validate_lud16_format(s, trace_id).ok());
            let nip05 = raw_str("nip05").and_then(|s| validate_lud16_format(s, trace_id).ok());
            let website = raw_str("website")
                .and_then(|s| validate_international_profile_media_url(s, &private_hosts, trace_id));

            let mut p_guard = self.profiles.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let should_upsert = match p_guard.international_profiles.get(&ev.pubkey) {
                Some(existing) => {
                    ev.created_at > existing.updated_at_unix
                        || (ev.created_at == existing.updated_at_unix
                            && ev.id > existing.event_id)
                }
                None => true,
            };
            if !should_upsert {
                return Ok(false);
            }
            if !p_guard.international_profiles.contains_key(&ev.pubkey)
                && p_guard.international_profiles.len() >= MAX_INTERNATIONAL_PROFILES_IN_RAM
            {
                if let Some(oldest_key) = p_guard
                    .international_profiles
                    .iter()
                    .min_by(|(ka, ra), (kb, rb)| {
                        ra.updated_at_unix
                            .cmp(&rb.updated_at_unix)
                            .then_with(|| ka.cmp(kb))
                    })
                    .map(|(k, _)| k.clone())
                {
                    if let Some(mut evicted) = p_guard.international_profiles.remove(&oldest_key) {
                        evicted.zeroize_fields();
                    }
                }
            }
            p_guard.international_profiles.insert(
                ev.pubkey.clone(),
                SyncedProfileRecord {
                    name,
                    display_name,
                    about,
                    picture,
                    banner,
                    lud16,
                    nip05,
                    website,
                    is_shop_profile: false,
                    role_badge: None,
                    neighborhood_label: None,
                    linked_owner_pubkey: None,
                    event_id: ev.id.clone(),
                    updated_at_unix: ev.created_at,
                },
            );
            return Ok(true);
        }

        let active_blossom_origin = {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            c_guard.active().blossom_url
        };

        let name = raw_str("name")
            .map(|s| sanitize_inbound_profile_text(s, 64, false, trace_id))
            .unwrap_or_default();
        let display_name_raw = raw_str("display_name")
            .map(|s| sanitize_inbound_profile_text(s, 64, false, trace_id))
            .unwrap_or_default();
        let display_name = if display_name_raw.is_empty() {
            name.clone()
        } else {
            display_name_raw
        };
        let about = raw_str("about")
            .map(|s| sanitize_inbound_profile_text(s, 500, true, trace_id))
            .unwrap_or_default();
        let picture = raw_str("picture").and_then(|s| {
            validate_pinned_community_blossom_url(s, &active_blossom_origin, trace_id)
        });
        let banner = raw_str("banner").and_then(|s| {
            validate_pinned_community_blossom_url(s, &active_blossom_origin, trace_id)
        });
        let lud16 = raw_str("lud16").and_then(|s| validate_lud16_format(s, trace_id).ok());
        let nip05 = raw_str("nip05").and_then(|s| validate_lud16_format(s, trace_id).ok());
        let website = raw_str("website")
            .and_then(|s| validate_public_https_url(s, trace_id).ok())
            .map(|(_, clean)| clean);
        let neighborhood_label = if scope == RelayScope::LocalCommunity {
            raw_str("neighborhood_label")
                .or_else(|| raw_str("neighborhood"))
                .and_then(|raw| {
                    let trimmed = raw.trim();
                    if trimmed.is_empty()
                        || trimmed.chars().count() > 80
                        || has_forbidden_control_or_bidi(trimmed, false)
                        || reject_raw_html_or_script(trimmed, trace_id).is_err()
                        || contains_gps_pattern(&trimmed.to_ascii_lowercase())
                    {
                        None
                    } else {
                        Some(trimmed.to_string())
                    }
                })
        } else {
            None
        };
        // SEC-SB-01 / CR-SB-01: Display-only role_badge on LocalCommunity kind:0 — strip any
        // reserved trust titles (owner/board admin/moderator/steward/verified merchant/shop profile/etc.)
        // fail-closed so untrusted remote kind:0 metadata can NEVER spoof official community badges!
        let role_badge = if scope == RelayScope::LocalCommunity {
            raw_str("role_badge").and_then(|raw| {
                let trimmed = raw.trim();
                if trimmed.is_empty()
                    || trimmed.chars().count() > 40
                    || has_forbidden_control_or_bidi(trimmed, false)
                    || reject_raw_html_or_script(trimmed, trace_id).is_err()
                    || contains_gps_pattern(&trimmed.to_ascii_lowercase())
                    || is_reserved_trust_role_badge(trimmed)
                {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            })
        } else {
            None
        };
        let linked_shop_pubkey = raw_str("linked_shop_pubkey")
            .map(str::trim)
            .filter(|s| is_canonical_hex64(s))
            .map(ToString::to_string);
        let linked_owner_pubkey = if scope == RelayScope::LocalCommunity {
            raw_str("linked_owner_pubkey")
                .map(str::trim)
                .filter(|s| is_canonical_hex64(s))
                .map(ToString::to_string)
        } else {
            None
        };
        let is_shop_profile = scope == RelayScope::LocalCommunity
            && (raw_str("kijiji_slot")
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("shop"))
                || obj
                    .get("is_shop_profile")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                || linked_owner_pubkey.is_some()
                || ev.tags.iter().any(|t| {
                    t.len() >= 2
                        && t[0] == "kijiji_slot"
                        && t[1].trim().eq_ignore_ascii_case("shop")
                }));

        let own_personal_pk = self.security.loaded_vault_pubkey(trace_id).ok();
        let own_shop_pk = self.security.loaded_shop_vault_pubkey();
        let matched_own_slot = if own_personal_pk.as_deref() == Some(ev.pubkey.as_str()) {
            Some(ProfileSlot::Personal)
        } else if own_shop_pk.as_deref() == Some(ev.pubkey.as_str()) {
            Some(ProfileSlot::Shop)
        } else {
            None
        };

        let mut accepted = false;
        let mut own_slot_updated = false;
        {
            let mut p_guard = self.profiles.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;

            // 1. Upsert into bounded synced neighbor profiles map with NIP-01 latest-created_at anti-replay
            let should_upsert_synced = match p_guard.synced_by_pubkey.get(&ev.pubkey) {
                Some(existing) => ev.created_at > existing.updated_at_unix,
                None => true,
            };
            if should_upsert_synced {
                if !p_guard.synced_by_pubkey.contains_key(&ev.pubkey)
                    && p_guard.synced_by_pubkey.len() >= MAX_SYNCED_PROFILES_IN_RAM
                {
                    if let Some(oldest_key) = p_guard
                        .synced_by_pubkey
                        .iter()
                        .min_by_key(|(_, rec)| rec.updated_at_unix)
                        .map(|(k, _)| k.clone())
                    {
                        if let Some(mut evicted) = p_guard.synced_by_pubkey.remove(&oldest_key) {
                            evicted.zeroize_fields();
                        }
                    }
                }
                p_guard.synced_by_pubkey.insert(
                    ev.pubkey.clone(),
                    SyncedProfileRecord {
                        name: name.clone(),
                        display_name: display_name.clone(),
                        about: about.clone(),
                        picture: picture.clone(),
                        banner: banner.clone(),
                        lud16: lud16.clone(),
                        nip05: nip05.clone(),
                        website: website.clone(),
                        is_shop_profile,
                        role_badge: role_badge.clone(),
                        neighborhood_label: neighborhood_label.clone(),
                        linked_owner_pubkey: linked_owner_pubkey.clone(),
                        event_id: ev.id.clone(),
                        updated_at_unix: ev.created_at,
                    },
                );
                accepted = true;
            }

            // 2. If event pubkey matches own Personal or Shop slot, apply NIP-01 latest-created_at anti-replay
            if let Some(slot) = matched_own_slot {
                let existing_entry = p_guard.by_slot.get(&slot).cloned();
                let allow_own_update = match existing_entry
                    .as_ref()
                    .and_then(|(_, existing_ev)| existing_ev.as_ref())
                {
                    Some(existing_ev) => ev.created_at > existing_ev.created_at,
                    None => true,
                };
                if allow_own_update {
                    let prev_meta = existing_entry.map(|(m, _)| m).unwrap_or_default();
                    let next_meta = NostrProfileMetadata {
                        name: if name.is_empty() {
                            if prev_meta.name.is_empty() {
                                format!("member_{}", &ev.pubkey[..8])
                            } else {
                                prev_meta.name
                            }
                        } else {
                            name
                        },
                        display_name: if display_name.is_empty() {
                            prev_meta.display_name
                        } else {
                            display_name
                        },
                        about,
                        picture,
                        banner,
                        lud16: lud16.or(prev_meta.lud16),
                        nip05: nip05.or(prev_meta.nip05),
                        website: website.or(prev_meta.website),
                        neighborhood_label: neighborhood_label.or(prev_meta.neighborhood_label),
                        linked_shop_pubkey: if slot == ProfileSlot::Personal {
                            linked_shop_pubkey.or(prev_meta.linked_shop_pubkey)
                        } else {
                            None
                        },
                        linked_owner_pubkey: if slot == ProfileSlot::Shop {
                            linked_owner_pubkey.or(prev_meta.linked_owner_pubkey)
                        } else {
                            None
                        },
                    };
                    p_guard
                        .by_slot
                        .insert(slot, (next_meta, Some(ev.clone())));
                    accepted = true;
                    own_slot_updated = true;
                }
            }
        }

        if own_slot_updated {
            self.persist_profiles_state_if_configured(trace_id)?;
        }
        Ok(accepted)
    }

    /// Ingests a validated local-community `kind: 30402` catalog listing into `self.market_listings`
    /// using parameterized replaceable ordering `(created_at DESC, id ASC)` per `(community_id, author_pubkey, listing_id)`.
    fn ingest_synced_market_listing_30402(
        &self,
        scope: RelayScope,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> bool {
        if scope != RelayScope::LocalCommunity || ev.kind != 30402 {
            return false;
        }
        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| self.default_communities_state().active());
        if active_comm.community_id.is_empty() {
            return false;
        }
        let custom_cats = active_community_custom_categories(&active_comm);
        let Ok(parsed) = parse_market_listing_30402_event_with_categories(
            ev,
            Some(&active_comm.blossom_url),
            custom_cats,
            trace_id,
        ) else {
            return false;
        };
        let author_slot = match parsed.listing_type {
            ListingType::VerifiedMerchant | ListingType::VerifiedMerchantDiscount => {
                ProfileSlot::Shop
            }
            ListingType::MemberP2p => ProfileSlot::Personal,
        };
        let dto = MarketListingDto {
            id: ev.id.clone(),
            listing_id: parsed.listing_id,
            author_pubkey: ev.pubkey.clone(),
            author_slot,
            community_id: active_comm.community_id,
            listing_type: parsed.listing_type,
            title: parsed.title,
            description: parsed.description,
            price_sats: parsed.price_sats,
            price_amount_str: parsed.price_amount_str,
            currency: parsed.currency,
            category: parsed.category,
            discount_label: parsed.discount_label,
            image_ref: parsed.image_ref,
            image_refs: parsed.image_refs,
            tags: parsed.tags,
            stock_mode: parsed.stock_mode,
            fulfillment_mode: parsed.fulfillment_mode,
            payment_preference: parsed.payment_preference,
            status: parsed.status,
            pickup_area: parsed.pickup_area,
            expires_at_unix: parsed.expires_at_unix,
            created_at_unix: ev.created_at,
            event: ev.clone(),
        };
        let Ok(mut guard) = self.market_listings.lock() else {
            return false;
        };
        if let Some(pos) = guard.iter().position(|existing| {
            existing.community_id == dto.community_id
                && existing.author_pubkey == dto.author_pubkey
                && existing.listing_id == dto.listing_id
        }) {
            let existing = &guard[pos];
            let is_newer = dto.created_at_unix > existing.created_at_unix
                || (dto.created_at_unix == existing.created_at_unix && dto.id < existing.id);
            if !is_newer {
                return false;
            }
            let mut old = guard.remove(pos);
            zeroize_market_listing(&mut old);
        }
        while guard.len() >= MAX_MARKET_LISTINGS_CACHE {
            let mut evicted = guard.remove(0);
            zeroize_market_listing(&mut evicted);
        }
        guard.push(dto);
        true
    }

    /// Processes an author-scoped NIP-09 `kind: 5` deletion event targeting `kind: 30402` market listings.
    fn ingest_synced_market_deletion_kind5(
        &self,
        scope: RelayScope,
        ev: &NostrEventEnvelope,
    ) -> bool {
        if scope != RelayScope::LocalCommunity || ev.kind != 5 {
            return false;
        }
        let active_comm_id = self
            .communities
            .lock()
            .map(|g| g.active().community_id)
            .unwrap_or_else(|_| self.default_communities_state().active().community_id);
        let e_targets: Vec<&str> = ev.tag_values("e");
        let a_targets: Vec<&str> = ev.tag_values("a");
        if e_targets.is_empty() && a_targets.is_empty() {
            return false;
        }
        let Ok(mut guard) = self.market_listings.lock() else {
            return false;
        };
        let mut removed = false;
        let mut idx = 0;
        while idx < guard.len() {
            let same_author_comm = guard[idx].community_id == active_comm_id
                && guard[idx].author_pubkey == ev.pubkey;
            let coord = format!("30402:{}:{}", guard[idx].author_pubkey, guard[idx].listing_id);
            let matches_target = same_author_comm
                && (e_targets.contains(&guard[idx].id.as_str())
                    || a_targets.contains(&coord.as_str()));
            if matches_target {
                let mut old = guard.remove(idx);
                zeroize_market_listing(&mut old);
                removed = true;
            } else {
                idx += 1;
            }
        }
        removed
    }

    /// Hydrates own `LocalCommunity` `kind:3` NIP-02 follow list when authored by `self_pk` with newer timestamp (`H5`).
    fn ingest_synced_follow_list_kind3(
        &self,
        scope: RelayScope,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> Result<bool, DomainError> {
        if scope != RelayScope::LocalCommunity
            || ev.kind != KIND_FOLLOW_LIST
            || !ev.has_nip70_protected_tag()
            || !is_canonical_hex64(&ev.pubkey)
        {
            return Ok(false);
        }
        let Ok(own_pk) = self.security.loaded_vault_pubkey(trace_id) else {
            return Ok(false);
        };
        if ev.pubkey != own_pk {
            return Ok(false);
        }
        let active_comm_id = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active()
            .community_id;
        if active_comm_id.is_empty() {
            return Ok(false);
        }
        let mut unique = BTreeSet::new();
        for p in ev.tag_values("p") {
            let clean = p.trim();
            if is_canonical_hex64(clean) && clean != own_pk {
                unique.insert(clean.to_string());
                if unique.len() >= MAX_FOLLOWED_PUBKEYS {
                    break;
                }
            }
        }
        let updated = {
            let mut guard = self.followed_pubkeys.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if guard.community_id == active_comm_id && ev.created_at <= guard.updated_at_unix {
                false
            } else {
                guard.community_id = active_comm_id;
                guard.pubkeys = unique.into_iter().collect();
                guard.updated_at_unix = ev.created_at;
                true
            }
        };
        if updated {
            self.persist_followed_pubkeys_if_configured(trace_id)?;
        }
        Ok(updated)
    }

    /// Unwraps and dispatches an authenticated `LocalCommunity` `kind:1059` NIP-59 Gift Wrap (`CRIT-02`):
    /// - Strictly requires single `p`-tag equal to `self_pk` (otherwise dropped silently).
    /// - Unwraps via `self.security.unwrap_nip59_gift_wrap` (verifying outer wrap sig, NIP-44 v2 MAC,
    ///   inner `kind:13` seal sig + empty tags, and `rumor.pubkey == seal.pubkey` anti-impersonation).
    /// - Enforces Zero-GPS + raw HTML/script & control/BiDi hygiene on inner rumor.
    /// - Dispatches `kind:14` (Private E2EE group when `h`-tag present; otherwise 1-on-1 DM persisted!)
    ///   and `kind:1984` (double-ephemeral confidential abuse report into Steward queue).
    fn ingest_synced_gift_wrap_1059(
        &self,
        ev: &NostrEventEnvelope,
        trace_id: &str,
    ) -> Result<bool, DomainError> {
        if ev.kind != KIND_GIFT_WRAP || !ev.has_nip70_protected_tag() {
            return Ok(false);
        }
        let Ok(self_pk) = self.security.loaded_vault_pubkey(trace_id) else {
            return Ok(false);
        };
        let p_tags = ev.tag_values("p");
        if p_tags.len() != 1 || p_tags[0] != self_pk.as_str() {
            return Ok(false);
        }

        // Fail softly on decryption/signature/impersonation errors so sync loop never crashes
        let Ok(mut unwrapped) = self.security.unwrap_nip59_gift_wrap(ev, trace_id) else {
            return Ok(false);
        };

        // SEC-SB-04: Reject inner NIP-59 rumors with non-positive or far-future `created_at`
        // (`> now + 600s`) so a malicious peer cannot pin `chat_last_read_unix` or distort ordering.
        let now_unix = self.security.now_unix();
        if unwrapped.rumor.created_at <= 0
            || unwrapped.rumor.created_at
                > now_unix.saturating_add(outbox::MAX_SYNC_WATERMARK_FUTURE_SKEW_SECS)
        {
            zeroize_envelope(&mut unwrapped.rumor);
            return Ok(false);
        }

        if enforce_zero_gps_on_event(&unwrapped.rumor, trace_id).is_err() {
            zeroize_envelope(&mut unwrapped.rumor);
            return Ok(false);
        }
        let norm_body = unwrapped.rumor.content.replace(['\r', '\t'], " ");
        if reject_raw_html_or_script(&norm_body, trace_id).is_err()
            || has_forbidden_control_or_bidi(&norm_body, true)
        {
            zeroize_envelope(&mut unwrapped.rumor);
            return Ok(false);
        }

        let res = match unwrapped.rumor.kind {
            14 => {
                if let Some(raw_h) = unwrapped.rumor.first_tag_value("h") {
                    self.ingest_unwrapped_e2ee_group_rumor_14(
                        ev,
                        &unwrapped.rumor,
                        &self_pk,
                        raw_h,
                        trace_id,
                    )
                } else {
                    let trimmed = unwrapped.rumor.content.trim();
                    if trimmed.is_empty() || trimmed.len() > MAX_PRIVATE_DM_BYTES {
                        Ok(false)
                    } else {
                        let is_outgoing = unwrapped.rumor.pubkey == self_pk;
                        let peer_and_rcpt = if is_outgoing {
                            unwrapped
                                .rumor
                                .first_tag_value("p")
                                .map(str::trim)
                                .filter(|pk| is_canonical_hex64(pk))
                                .map(|pk| (pk.to_string(), pk.to_string()))
                        } else if is_canonical_hex64(&unwrapped.rumor.pubkey) {
                            Some((unwrapped.rumor.pubkey.clone(), self_pk.clone()))
                        } else {
                            None
                        };
                        if let Some((peer_pubkey, recipient_pubkey)) = peer_and_rcpt {
                            let record = PrivateDmRecordDto {
                                id: ev.id.clone(),
                                sender_pubkey: unwrapped.rumor.pubkey.clone(),
                                recipient_pubkey,
                                peer_pubkey: peer_pubkey.clone(),
                                is_outgoing,
                                content: trimmed.to_string(),
                                created_at_unix: unwrapped.rumor.created_at,
                                timestamp_unix: unwrapped.rumor.created_at,
                                protocol: "nip17".to_string(),
                                inner_kind: 14,
                                wrap_kind: KIND_GIFT_WRAP,
                                gift_wrap_event: ev.clone(),
                            };
                            let inserted = {
                                let mut dm_guard = self.private_dms.lock().map_err(|_| {
                                    DomainError::new(
                                        ErrorCode::KeystoreUnavailable,
                                        "app-runtime",
                                        trace_id,
                                    )
                                })?;
                                let is_dup = dm_guard.iter().any(|existing| {
                                    existing.id == record.id
                                        || (existing.sender_pubkey == record.sender_pubkey
                                            && existing.peer_pubkey == peer_pubkey
                                            && existing.created_at_unix == record.created_at_unix
                                            && existing.content == record.content)
                                });
                                if is_dup {
                                    false
                                } else {
                                    dm_guard.push(record);
                                    while dm_guard.len() > MAX_PRIVATE_DMS_IN_RAM {
                                        let mut evicted = dm_guard.remove(0);
                                        evicted.id.zeroize();
                                        evicted.sender_pubkey.zeroize();
                                        evicted.recipient_pubkey.zeroize();
                                        evicted.peer_pubkey.zeroize();
                                        evicted.content.zeroize();
                                        evicted.protocol.zeroize();
                                        zeroize_envelope(&mut evicted.gift_wrap_event);
                                    }
                                    true
                                }
                            };
                            if inserted {
                                self.persist_private_dms_if_configured(trace_id)?;
                            }
                            Ok(inserted)
                        } else {
                            Ok(false)
                        }
                    }
                }
            }
            KIND_CONFIDENTIAL_REPORT_RUMOR => {
                let nonce = unwrapped
                    .rumor
                    .first_tag_value("report_nonce")
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && s.len() <= 128 && !has_forbidden_control_or_bidi(s, false));
                let target = unwrapped
                    .rumor
                    .first_tag_value("target")
                    .map(str::trim)
                    .filter(|s| {
                        !s.is_empty()
                            && s.len() <= 256
                            && !has_forbidden_control_or_bidi(s, false)
                            && reject_raw_html_or_script(s, trace_id).is_ok()
                            && !contains_gps_pattern(&s.to_ascii_lowercase())
                    });
                let category_raw = unwrapped
                    .rumor
                    .first_tag_value("category")
                    .map(str::trim)
                    .filter(|s| {
                        !s.is_empty()
                            && s.len() <= 64
                            && !has_forbidden_control_or_bidi(s, false)
                            && reject_raw_html_or_script(s, trace_id).is_ok()
                    });
                if let (Some(report_nonce), Some(target_ref), Some(category_str)) =
                    (nonce, target, category_raw)
                {
                    let is_p0_urgent = matches!(
                        category_str.to_ascii_lowercase().as_str(),
                        "scam_or_phishing"
                            | "scam_payment"
                            | "csam_or_illegal"
                            | "illegal_csam"
                            | "physical_safety"
                            | "doxxing_pii"
                    );
                    let dto = ReceivedConfidentialReportDto {
                        report_id: report_nonce.to_string(),
                        report_nonce: report_nonce.to_string(),
                        target_ref: target_ref.to_string(),
                        category: category_str.to_string(),
                        is_p0_urgent,
                        received_at_unix: unwrapped.rumor.created_at,
                        gift_wrap_event_id: ev.id.clone(),
                    };
                    let mut guard = self.received_confidential_reports.lock().map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                    })?;
                    if guard.iter().any(|r| {
                        r.report_nonce == dto.report_nonce
                            || r.gift_wrap_event_id == dto.gift_wrap_event_id
                    }) {
                        Ok(false)
                    } else {
                        guard.push(dto);
                        while guard.len() > MAX_RECEIVED_CONFIDENTIAL_REPORTS {
                            let mut evicted = guard.remove(0);
                            evicted.report_id.zeroize();
                            evicted.report_nonce.zeroize();
                            evicted.target_ref.zeroize();
                            evicted.category.zeroize();
                            evicted.gift_wrap_event_id.zeroize();
                        }
                        Ok(true)
                    }
                } else {
                    Ok(false)
                }
            }
            _ => Ok(false),
        };
        zeroize_envelope(&mut unwrapped.rumor);
        res
    }

    /// Kind-router for inbound validated relay events (`join_community_live_inner` & `sync_active_community_inner`):
    /// - `kind == 0`: sanitizes and upserts into `self.profiles` (own slot + neighbor map), NEVER Townsquare.
    /// - `kind == 3`: hydrates own `LocalCommunity` NIP-02 follow list (`followed_pubkeys_v1`).
    /// - `kind == 5`: removes matching author-owned `kind: 30402` market listings & Townsquare posts/reactions/reposts locally.
    /// - `kind == 30078`: routes by `d`-tag (`kijiji-workshop-tools`, `kijiji/group/<slug>`, `kijiji/townsquare-moderation`).
    /// - `kind == 30402`: ingests valid catalog listings into `self.market_listings`; ONLY `["t","discount"]`
    ///   events also enter Townsquare.
    /// - `kind == 1059`: unwraps authenticated `NIP-44 v2 / NIP-59` wraps addressed to `self_pk` (`kind:14` DMs/groups & `kind:1984` reports), NEVER leaks into Townsquare.
    /// - Townsquare allowlist (`1`, `11`, `1111`, `30023`, `31922`, `31923`, or `30402` with `["t","discount"]`):
    ///   admitted into bounded `self.townsquare_feed`.
    #[cfg(test)]
    fn ingest_synced_event_bounded(
        &self,
        scope: RelayScope,
        ev: NostrEventEnvelope,
        trace_id: &str,
    ) -> Result<bool, DomainError> {
        let should_persist_cache =
            scope == RelayScope::LocalCommunity && ev.kind != KIND_GIFT_WRAP;
        let accepted = self.ingest_synced_event_bounded_internal(scope, ev, true, trace_id)?;
        if accepted && should_persist_cache {
            self.persist_synced_local_events_if_configured(trace_id)?;
        }
        Ok(accepted)
    }

    fn ingest_synced_event_bounded_internal(
        &self,
        scope: RelayScope,
        mut ev: NostrEventEnvelope,
        record_in_local_cache: bool,
        trace_id: &str,
    ) -> Result<bool, DomainError> {
        let raw_for_cache = if record_in_local_cache
            && scope == RelayScope::LocalCommunity
            && ev.kind != KIND_GIFT_WRAP
        {
            Some(ev.clone())
        } else {
            None
        };
        let accepted = match ev.kind {
            KIND_METADATA => {
                let res = self.ingest_synced_profile_metadata_kind0(scope, &ev, trace_id);
                zeroize_envelope(&mut ev);
                res?
            }
            KIND_FOLLOW_LIST => {
                let res = self.ingest_synced_follow_list_kind3(scope, &ev, trace_id);
                zeroize_envelope(&mut ev);
                res?
            }
            5 => {
                let removed_market = self.ingest_synced_market_deletion_kind5(scope, &ev);
                let removed_ts = self.ingest_synced_townsquare_deletion_kind5(scope, &ev, trace_id);
                zeroize_envelope(&mut ev);
                removed_market || removed_ts
            }
            6 => {
                let ingested = self.ingest_synced_repost_kind6(scope, &ev, trace_id);
                zeroize_envelope(&mut ev);
                ingested
            }
            7 => {
                let ingested = self.ingest_synced_reaction_kind7(scope, &ev, trace_id);
                zeroize_envelope(&mut ev);
                ingested
            }
            9 => {
                let ingested = if scope == RelayScope::LocalCommunity {
                    self.ingest_synced_group_chat_kind9(&ev, trace_id)
                } else {
                    false
                };
                zeroize_envelope(&mut ev);
                ingested
            }
            31925 => {
                let ingested = if scope == RelayScope::LocalCommunity {
                    self.ingest_synced_rsvp_kind31925(&ev, trace_id)
                } else {
                    false
                };
                zeroize_envelope(&mut ev);
                ingested
            }
            30402 => {
                let ingested_market = self.ingest_synced_market_listing_30402(scope, &ev, trace_id);
                if is_townsquare_feed_event(&ev) {
                    let pushed = self.push_feed_event_bounded(scope, ev, trace_id)?;
                    ingested_market || pushed
                } else {
                    zeroize_envelope(&mut ev);
                    ingested_market
                }
            }
            KIND_CLASSROOM_SYLLABUS => {
                let ingested = if scope == RelayScope::LocalCommunity {
                    self.ingest_classroom_syllabus_30004(&ev, trace_id)
                } else {
                    false
                };
                zeroize_envelope(&mut ev);
                ingested
            }
            core_protocol_engine::workshop::KIND_WORKSHOP_MANIFEST => {
                let ingested = if scope == RelayScope::LocalCommunity {
                    match ev.first_tag_value("d") {
                        Some(d) if d == core_protocol_engine::workshop::WORKSHOP_MANIFEST_D_TAG => {
                            self.ingest_synced_workshop_manifest_30078(&ev, trace_id)
                        }
                        Some(d) if d.starts_with(townsquare_chat::GROUP_METADATA_D_TAG_PREFIX) => {
                            self.ingest_synced_nip29_group_metadata_30078(&ev, trace_id)
                        }
                        Some(d) if d == townsquare_chat::TOWNSQUARE_MODERATION_D_TAG => {
                            self.ingest_synced_townsquare_moderation_30078(&ev, trace_id)
                        }
                        _ => false,
                    }
                } else {
                    false
                };
                zeroize_envelope(&mut ev);
                ingested
            }
            KIND_GIFT_WRAP => {
                let ingested = if scope == RelayScope::LocalCommunity {
                    self.ingest_synced_gift_wrap_1059(&ev, trace_id)?
                } else {
                    false
                };
                zeroize_envelope(&mut ev);
                ingested
            }
            1 if ev.first_tag_value("e").is_some() => {
                let ingested = if scope == RelayScope::PublicInternational
                    && !is_readable_public_international_note(&ev)
                {
                    false
                } else {
                    self.ingest_synced_reply_kind1(scope, &ev, trace_id)
                };
                zeroize_envelope(&mut ev);
                ingested
            }
            _ if is_townsquare_feed_event(&ev) => {
                if scope == RelayScope::LocalCommunity && ev.kind == KIND_CLASSROOM_LESSON {
                    let _ = self.ingest_classroom_lesson_30023(&ev, trace_id);
                }
                self.push_feed_event_bounded(scope, ev, trace_id)?
            }
            _ => {
                zeroize_envelope(&mut ev);
                false
            }
        };
        if accepted {
            if let Some(cached_ev) = raw_for_cache {
                self.record_local_event_in_ram_cache(&cached_ev);
            }
        }
        Ok(accepted)
    }

    fn persistence_port(&self) -> Arc<dyn LocalPersistencePort> {
        let guard = self
            .persistence
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(&*guard)
    }

    fn vault_store_opt(&self) -> Option<Arc<SqlitePersistenceStore>> {
        let guard = self
            .vault_store
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.as_ref().map(Arc::clone)
    }

    /// Atomically wipes all 4 encrypted SQLite namespaces (or volatile `NS_APP_STATE`), swaps
    /// `self.persistence` back to `VolatilePersistenceStore`, drops the `SqlitePersistenceStore`
    /// handle (synchronously joining its SQLite worker thread and closing all DB file descriptors),
    /// clears `storage_configured` + `storage_root_dir`, and returns the detached `storage_root_dir`
    /// for recursive subdirectory purge (`SEC-SA-01`, `HIGH-04`).
    pub(crate) fn wipe_and_release_storage_for_device_reset(
        &self,
        trace_id: &str,
    ) -> Result<Option<PathBuf>, DomainError> {
        let _op_guard = self.storage_op_lock.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;

        let detached_store = {
            let mut v_write = self
                .vault_store
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            v_write.take()
        };
        let prev_persistence = {
            let mut p_write = self
                .persistence
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::replace(
                &mut *p_write,
                Arc::new(VolatilePersistenceStore::default()) as Arc<dyn LocalPersistencePort>,
            )
        };
        let detached_root = {
            let mut r_write = self
                .storage_root_dir
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            r_write.take()
        };
        self.storage_configured.store(false, Ordering::SeqCst);

        let wipe_res = if let Some(store) = detached_store {
            let res = store.wipe_all_namespaces_for_device_reset(trace_id);
            // Drop both `prev_persistence` (which holds an Arc clone to `store`) and `store`
            // synchronously before returning so `SqlitePersistenceStore::drop` joins the worker
            // thread and releases every file descriptor on `kijiji_vault.db` + `-wal`/`-shm`!
            drop(prev_persistence);
            drop(store);
            res
        } else {
            let _ = prev_persistence.wipe_namespace(NS_APP_STATE);
            drop(prev_persistence);
            Ok(())
        };

        wipe_res?;
        Ok(detached_root)
    }

    /// Returns `true` if `ConfigureNativeStorage` has installed an encrypted local SQLite store.
    #[must_use]
    pub fn is_native_storage_configured(&self) -> bool {
        self.storage_configured.load(Ordering::SeqCst)
    }

    /// Executes `PRAGMA wal_checkpoint(FULL)` on the configured encrypted SQLite store (no-op if volatile).
    pub fn wal_checkpoint_full_if_configured(&self, trace_id: &str) -> Result<(), DomainError> {
        if let Some(store) = self.vault_store_opt() {
            store.wal_checkpoint_full(trace_id)?;
        }
        Ok(())
    }

    fn persist_vault_slot_if_configured(
        &self,
        slot: ProfileSlot,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let Some(store) = self.vault_store_opt() else {
            return Ok(());
        };
        let Some(record) = self.security.export_persisted_vault_record(slot, trace_id)? else {
            return Ok(());
        };
        let encoded = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode persisted vault record")
        })?);
        let namespace = match slot {
            ProfileSlot::Personal => NS_VAULT_PERSONAL,
            ProfileSlot::Shop => NS_VAULT_SHOP,
        };
        store.seal_vault(namespace, &encoded, trace_id)
    }

    fn persist_communities_state_if_configured(&self, trace_id: &str) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let persisted = {
            let guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            PersistedCommunitiesState {
                active_community_id: guard.active_community_id.clone(),
                joined: guard.joined.clone(),
            }
        };
        let bytes = serde_json::to_vec(&persisted).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode persisted communities state")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_COMMUNITIES, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn persist_profiles_state_if_configured(&self, trace_id: &str) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let persisted = {
            let guard = self.profiles.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            PersistedProfilesState {
                by_slot: guard.by_slot.clone(),
            }
        };
        let bytes = serde_json::to_vec(&persisted).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode persisted profiles state")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_PROFILES, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn configure_native_storage_inner(
        &self,
        storage_root_dir: &str,
        db_path: &str,
        master_storage_key_hex: &RedactedMskHex,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        if self.security.is_web_surface() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Web Companion forbids native persistent storage"));
        }

        let _op_guard = self.storage_op_lock.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;

        if self.storage_configured.load(Ordering::SeqCst) {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("native storage already configured for this runtime handle"));
        }
        if self.security.has_loaded_vault() || self.security.has_loaded_shop_vault() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("cannot configure native storage after a vault is already provisioned"));
        }

        let msk_hex = master_storage_key_hex.as_str();
        if !is_canonical_lower_hex(msk_hex, 64) {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Master Storage Key must be canonical 64-char lowercase hex"));
        }
        let decoded = Zeroizing::new(hex::decode(msk_hex).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("invalid Master Storage Key hex")
        })?);
        if decoded.len() != 32 {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Master Storage Key must decode to exactly 32 bytes"));
        }
        let mut msk = Zeroizing::new([0u8; 32]);
        msk.copy_from_slice(&decoded);
        drop(decoded);

        let store = Arc::new(SqlitePersistenceStore::open(
            storage_root_dir,
            db_path,
            msk,
            self.security.clock(),
            Arc::clone(&self.entropy),
            trace_id,
        )?);

        // Hydrate Personal & Shop vaults BEFORE installing store (fail closed on wrong MSK or corrupt record!)
        let personal_vault = match store.unseal_vault(NS_VAULT_PERSONAL, trace_id)? {
            Some(plaintext) => {
                let record: PersistedVaultRecord = serde_json::from_slice(plaintext.as_slice())
                    .map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted Personal vault record")
                    })?;
                Some(SeparatedKeyVault::from_persisted_record(record, trace_id)?)
            }
            None => None,
        };
        let shop_vault = match store.unseal_vault(NS_VAULT_SHOP, trace_id)? {
            Some(plaintext) => {
                let record: PersistedVaultRecord = serde_json::from_slice(plaintext.as_slice())
                    .map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted Shop vault record")
                    })?;
                Some(SeparatedKeyVault::from_persisted_record(record, trace_id)?)
            }
            None => None,
        };

        if let (Some(ref pv), Some(ref sv)) = (&personal_vault, &shop_vault) {
            if pv.nostr_pubkey_hex64() == sv.nostr_pubkey_hex64() {
                return Err(DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("hydrated Shop vault pubkey must differ from Personal vault pubkey"));
            }
        }

        // Hydrate non-custody durable app_state (communities & profiles) and verify merchant_payout_pins AEAD
        let hydrated_communities = match store
            .get(NS_APP_STATE, APP_STATE_KEY_COMMUNITIES)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let mut parsed: PersistedCommunitiesState =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted communities state")
                    })?;
                for comm in &mut parsed.joined {
                    if comm.market_categories.is_empty() {
                        comm.market_categories = default_market_listing_categories();
                    }
                }
                let valid_invariants = (parsed.joined.is_empty()
                    && parsed.active_community_id.is_empty())
                    || (!parsed.joined.is_empty()
                        && parsed
                            .joined
                            .iter()
                            .any(|c| c.community_id == parsed.active_community_id));
                if !valid_invariants {
                    return Err(DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("invalid persisted communities state invariants"));
                }
                Some(parsed)
            }
            None => None,
        };

        let hydrated_profiles = match store
            .get(NS_APP_STATE, APP_STATE_KEY_PROFILES)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let parsed: PersistedProfilesState =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted profiles state")
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let hydrated_outbox = match store
            .get(NS_APP_STATE, APP_STATE_KEY_OUTBOX_QUEUE)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let parsed: PersistedOutboxQueue =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted outbox_queue_v1")
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let hydrated_cursors = match store
            .get(NS_APP_STATE, APP_STATE_KEY_SYNC_CURSORS)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let parsed: PersistedSyncCursors =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted sync_cursors_v1")
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let hydrated_public_relays = match store
            .get(NS_APP_STATE, APP_STATE_KEY_PUBLIC_RELAYS)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let parsed: PersistedPublicRelays =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted public_relays_v1")
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let hydrated_wallet_prefs = match store
            .get(NS_APP_STATE, APP_STATE_KEY_WALLET_PREFS)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let parsed: PersistedWalletPrefsDto =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted wallet_prefs_v1")
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let hydrated_rate_history = match store
            .get(NS_APP_STATE, APP_STATE_KEY_RATE_HISTORY)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let parsed: BTreeMap<String, Vec<RateHistoryPointDto>> =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted rate_history_v1")
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let hydrated_fiat_rates = match store
            .get(NS_APP_STATE, APP_STATE_KEY_FIAT_RATES_CACHE)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let parsed: BTreeMap<String, ExchangeRateSnapshot> =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted fiat_rates_cache_v1")
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let hydrated_townsquare_chat = match store
            .get(NS_APP_STATE, APP_STATE_KEY_TOWNSQUARE_CHAT)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let parsed: PersistedTownsquareChatState =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted townsquare_chat_v1")
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let hydrated_settings_prefs = match store
            .get(NS_APP_STATE, APP_STATE_KEY_SETTINGS_PREFS)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let parsed: SettingsPreferencesDto =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted settings_prefs_v1")
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let hydrated_followed_pubkeys = match store
            .get(NS_APP_STATE, APP_STATE_KEY_FOLLOWED_PUBKEYS)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let parsed: PersistedFollowedPubkeys =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted followed_pubkeys_v1")
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let hydrated_wallet_contacts = match store
            .get(NS_APP_STATE, APP_STATE_KEY_WALLET_CONTACTS)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let parsed: PersistedWalletContacts =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted wallet_contacts_v1")
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let hydrated_synced_local_events = match store
            .get(NS_APP_STATE, APP_STATE_KEY_SYNCED_LOCAL_EVENTS)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let parsed: PersistedSyncedLocalEvents =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted synced_local_events_v1")
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let hydrated_private_dms = match store
            .get(NS_APP_STATE, APP_STATE_KEY_PRIVATE_DMS)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let parsed: PersistedPrivateDms =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted private_dms_v1")
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let hydrated_classroom_state = match store
            .get(NS_APP_STATE, APP_STATE_KEY_CLASSROOM_STATE)
            .map_err(|err| stamp_trace(err, trace_id))?
        {
            Some(bytes) => {
                let parsed: PersistedClassroomState =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                            .with_detail("corrupt persisted classroom_state_v1")
                    })?;
                Some(parsed)
            }
            None => None,
        };

        let canon_root = std::fs::canonicalize(storage_root_dir).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to canonicalize storage root directory")
        })?;

        // Authenticate every persisted merchant_payout_pins AEAD envelope on boot (wrong MSK fails closed!)
        let pin_keys = store
            .list_keys(NS_MERCHANT_PAYOUT_PINS)
            .map_err(|err| stamp_trace(err, trace_id))?;
        for pin_key in &pin_keys {
            let _ = store
                .get(NS_MERCHANT_PAYOUT_PINS, pin_key)
                .map_err(|err| stamp_trace(err, trace_id))?;
        }

        let status = ConfigureNativeStorageStatusDto {
            storage_configured: true,
            has_personal_vault: personal_vault.is_some(),
            has_shop_vault: shop_vault.is_some(),
            personal_backup_state: personal_vault
                .as_ref()
                .map(SignerAndKeyCustodyPort::wallet_backup_state),
            shop_backup_state: shop_vault
                .as_ref()
                .map(SignerAndKeyCustodyPort::wallet_backup_state),
            personal_nostr_backup_confirmed: personal_vault
                .as_ref()
                .is_some_and(SeparatedKeyVault::nostr_backup_confirmed),
        };

        let prepared_communities = if self.network.is_live_enabled() {
            match hydrated_communities {
                Some(comm_state) => {
                    let mut state = CommunityRegistryState::empty();
                    state.active_community_id = comm_state.active_community_id;
                    state.joined = comm_state.joined;
                    for comm in state.joined.clone() {
                        state
                            .catalog_by_relay
                            .insert(comm.relay_url.clone(), comm);
                    }
                    if state.prune_example_demo_communities() {
                        let cleaned = PersistedCommunitiesState {
                            active_community_id: state.active_community_id.clone(),
                            joined: state.joined.clone(),
                        };
                        let bytes = serde_json::to_vec(&cleaned).map_err(|_| {
                            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                                .with_detail("failed to encode pruned communities state")
                        })?;
                        store
                            .put(NS_APP_STATE, APP_STATE_KEY_COMMUNITIES, bytes)
                            .map_err(|err| stamp_trace(err, trace_id))?;
                    }
                    Some(state)
                }
                None => Some(CommunityRegistryState::empty()),
            }
        } else {
            hydrated_communities.map(|comm_state| {
                let mut state = CommunityRegistryState::seeded();
                state.active_community_id = comm_state.active_community_id;
                state.joined = comm_state.joined;
                for comm in state.joined.clone() {
                    state
                        .catalog_by_relay
                        .insert(comm.relay_url.clone(), comm);
                }
                state
            })
        };

        self.security
            .hydrate_persisted_vaults(personal_vault, shop_vault, trace_id)?;

        if let Some(comm_state) = prepared_communities {
            let mut c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            *c_guard = comm_state;
        }

        if let Some(prof_state) = hydrated_profiles {
            let mut p_guard = self.profiles.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            p_guard.by_slot = prof_state.by_slot;
        }

        if let Some(ob_state) = hydrated_outbox {
            let mut ob_guard = self.outbox.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            ob_guard.hydrate(ob_state, trace_id)?;
        }

        if let Some(cur_state) = hydrated_cursors {
            let mut cur_guard = self.sync_cursors.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            *cur_guard = cur_state;
        }

        if let Some(pub_state) = hydrated_public_relays {
            let known_priv = self.known_private_origins_snapshot();
            let priv_refs: Vec<&str> = known_priv.iter().map(String::as_str).collect();
            let clean_relays =
                validate_public_relay_list(&pub_state.relay_urls, &priv_refs, trace_id)?;
            let mut pub_guard = self.public_relays.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            pub_guard.relay_urls = clean_relays;
            pub_guard.configured = pub_state.configured || !pub_guard.relay_urls.is_empty();
        }

        if let Some(prefs) = hydrated_wallet_prefs {
            let mut prefs_guard = self.wallet_prefs.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            *prefs_guard = prefs;
        }

        if let Some(history) = hydrated_rate_history {
            let mut hist_guard = self.rate_history.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            *hist_guard = history;
        }

        // SEC-SC-04 #2: Bound (`<= 32` entries) & strictly validate hydrated `fiat_rates_cache_v1` entries
        // (canonical 3-char uppercase ASCII currency code + `sats_per_major_unit_x100` in `1..=100_000_000_000`).
        if let Some(rates) = hydrated_fiat_rates {
            let mut clean_rates = BTreeMap::new();
            for (raw_ccy, mut snap) in rates.into_iter().take(MAX_PERSISTED_FIAT_RATES_ENTRIES) {
                let is_valid_ccy = raw_ccy.len() == 3
                    && raw_ccy.bytes().all(|b| b.is_ascii_uppercase())
                    && snap.currency_code == raw_ccy;
                let is_valid_rate =
                    (1..=MAX_FIAT_RATE_SATS_PER_MAJOR_X100).contains(&snap.sats_per_major_unit_x100);
                if is_valid_ccy && is_valid_rate {
                    snap.divergence_guard_active = false;
                    clean_rates.insert(raw_ccy, snap);
                }
            }
            let mut rates_guard = self.fiat_rates_cache.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            *rates_guard = clean_rates;
        }

        if let Some(ts_state) = hydrated_townsquare_chat {
            let active_comm_id = self
                .communities
                .lock()
                .map(|g| g.active().community_id)
                .unwrap_or_default();
            self.hydrate_townsquare_chat_state(ts_state, &active_comm_id, trace_id)?;
        }

        if let Some(settings) = hydrated_settings_prefs {
            self.hydrate_settings_prefs(settings, trace_id)?;
        }

        let active_comm_id_for_cache = self
            .communities
            .lock()
            .map(|g| g.active().community_id)
            .unwrap_or_default();

        // SEC-SB-03: Only hydrate `followed_pubkeys_v1` when `community_id` strictly matches active community!
        if let Some(followed) = hydrated_followed_pubkeys {
            if !active_comm_id_for_cache.is_empty()
                && !followed.community_id.is_empty()
                && followed.community_id == active_comm_id_for_cache
            {
                let mut clean_pks = Vec::new();
                for pk in followed.pubkeys {
                    let norm = pk.trim().to_ascii_lowercase();
                    if is_canonical_hex64(&norm) && !clean_pks.contains(&norm) {
                        clean_pks.push(norm);
                        if clean_pks.len() >= MAX_FOLLOWED_PUBKEYS {
                            break;
                        }
                    }
                }
                let mut guard = self.followed_pubkeys.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                })?;
                guard.community_id = followed.community_id;
                guard.pubkeys = clean_pks;
                guard.updated_at_unix = followed.updated_at_unix;
            }
        }

        if let Some(contacts_state) = hydrated_wallet_contacts {
            let mut guard = self.wallet_contacts.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            guard.clear();
            for contact in contacts_state.contacts.into_iter().take(MAX_WALLET_CONTACTS) {
                if !contact.id.trim().is_empty()
                    && !contact.display_name.trim().is_empty()
                    && validate_lud16_format(&contact.lud16, trace_id).is_ok()
                {
                    guard.push(contact);
                }
            }
        }

        // H4: Hydrate `classroom_state_v1` strictly when `stored.community_id == active_comm_id`
        // with bounded caps (`<= 64` syllabi, `<= 256` lessons, `<= 512` completed lessons, `<= 64` certificates).
        if let Some(cls_stored) = hydrated_classroom_state {
            if !active_comm_id_for_cache.is_empty()
                && !cls_stored.community_id.is_empty()
                && cls_stored.community_id == active_comm_id_for_cache
            {
                let cid = cls_stored.community_id;
                let mut guard = self.classroom.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                })?;
                guard.zeroize_and_clear();
                let mut clean_syllabi = BTreeMap::new();
                for (course_id, ev) in cls_stored
                    .syllabi
                    .into_iter()
                    .take(MAX_CLASSROOM_COURSES_PER_COMMUNITY)
                {
                    if ev.kind == KIND_CLASSROOM_SYLLABUS
                        && !course_id.trim().is_empty()
                        && course_id.len() <= MAX_CLASSROOM_ID_LEN
                        && reject_raw_html_or_script(&ev.content, trace_id).is_ok()
                    {
                        clean_syllabi.insert(course_id, ev);
                    }
                }
                if !clean_syllabi.is_empty() {
                    guard.syllabi_by_community.insert(cid.clone(), clean_syllabi);
                }
                let mut clean_lessons = BTreeMap::new();
                for (lesson_id, ev) in cls_stored
                    .lessons
                    .into_iter()
                    .take(MAX_CLASSROOM_LESSONS_PER_COMMUNITY)
                {
                    if ev.kind == KIND_CLASSROOM_LESSON
                        && !lesson_id.trim().is_empty()
                        && lesson_id.len() <= MAX_CLASSROOM_ID_LEN
                        && reject_raw_html_or_script(&ev.content, trace_id).is_ok()
                    {
                        clean_lessons.insert(lesson_id, ev);
                    }
                }
                if !clean_lessons.is_empty() {
                    guard.lessons_by_community.insert(cid.clone(), clean_lessons);
                }
                for item in cls_stored
                    .completed_lessons
                    .into_iter()
                    .take(MAX_PERSISTED_CLASSROOM_COMPLETED_LESSONS)
                {
                    if !item.course_id.trim().is_empty()
                        && item.course_id.len() <= MAX_CLASSROOM_ID_LEN
                        && !item.lesson_id.trim().is_empty()
                        && item.lesson_id.len() <= MAX_CLASSROOM_ID_LEN
                    {
                        guard
                            .completed_lessons
                            .insert((cid.clone(), item.course_id, item.lesson_id));
                    }
                }
                for score in cls_stored
                    .last_quiz_scores
                    .into_iter()
                    .take(MAX_PERSISTED_CLASSROOM_COMPLETED_LESSONS)
                {
                    if score.score_pct <= 100
                        && !score.course_id.trim().is_empty()
                        && score.course_id.len() <= MAX_CLASSROOM_ID_LEN
                        && !score.lesson_id.trim().is_empty()
                        && score.lesson_id.len() <= MAX_CLASSROOM_ID_LEN
                    {
                        guard.last_quiz_scores.insert(
                            (cid.clone(), score.course_id, score.lesson_id),
                            score.score_pct,
                        );
                    }
                }
                for course_id in cls_stored
                    .saved_offline_courses
                    .into_iter()
                    .take(MAX_CLASSROOM_COURSES_PER_COMMUNITY)
                {
                    if !course_id.trim().is_empty() && course_id.len() <= MAX_CLASSROOM_ID_LEN {
                        guard.saved_offline_courses.insert((cid.clone(), course_id));
                    }
                }
                for cert in cls_stored
                    .certificates
                    .into_iter()
                    .take(MAX_PERSISTED_CLASSROOM_CERTIFICATES)
                {
                    if !cert.certificate_id.trim().is_empty()
                        && cert.certificate_id.len() <= MAX_CLASSROOM_ID_LEN
                    {
                        guard
                            .certificates
                            .insert(cert.certificate_id.clone(), (cid.clone(), cert));
                    }
                }
                for (cert_id, vis) in cls_stored
                    .certificate_profile_visibility
                    .into_iter()
                    .take(MAX_PERSISTED_CLASSROOM_CERTIFICATES)
                {
                    if !cert_id.trim().is_empty() && cert_id.len() <= MAX_CLASSROOM_ID_LEN {
                        guard
                            .certificate_profile_visibility
                            .insert((cid.clone(), cert_id), vis);
                    }
                }
                if cls_stored.educator_progress_receipts_queued > 0 {
                    guard
                        .educator_progress_receipts_queued_by_community
                        .insert(cid.clone(), cls_stored.educator_progress_receipts_queued);
                }
                for (course_id, pks) in cls_stored
                    .allowlisted_educators_by_course
                    .into_iter()
                    .take(MAX_CLASSROOM_COURSES_PER_COMMUNITY)
                {
                    let clean_pks: Vec<String> = pks
                        .into_iter()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| is_canonical_hex64(s))
                        .take(MAX_COURSE_EDUCATORS_FANOUT)
                        .collect();
                    if !course_id.trim().is_empty()
                        && course_id.len() <= MAX_CLASSROOM_ID_LEN
                        && !clean_pks.is_empty()
                    {
                        guard
                            .allowlisted_educators_by_course
                            .insert((cid.clone(), course_id), clean_pks);
                    }
                }
                for course_id in cls_stored
                    .paid_courses
                    .into_iter()
                    .take(MAX_CLASSROOM_COURSES_PER_COMMUNITY)
                {
                    if !course_id.trim().is_empty() && course_id.len() <= MAX_CLASSROOM_ID_LEN {
                        guard.paid_courses.insert((cid.clone(), course_id));
                    }
                }
                if cls_stored.drip_clock_floor_unix > 0 {
                    guard.drip_clock_floor = DripClockFloor::new(cls_stored.drip_clock_floor_unix);
                }
            }
        }

        if let Some(cached_events) = hydrated_synced_local_events {
            if !active_comm_id_for_cache.is_empty()
                && cached_events.community_id == active_comm_id_for_cache
            {
                let mut verified_cached: Vec<NostrEventEnvelope> = cached_events
                    .events
                    .into_iter()
                    .filter(|ev| {
                        ev.kind != KIND_GIFT_WRAP
                            && outbox::is_allowed_sync_or_outbox_kind(
                                RelayScope::LocalCommunity,
                                ev.kind,
                            )
                            && (ev.kind == 9735 || ev.has_nip70_protected_tag())
                            && enforce_zero_gps_on_event(ev, trace_id).is_ok()
                            && verify_nostr_event_signature(ev, trace_id).is_ok()
                    })
                    .take(MAX_PERSISTED_LOCAL_EVENTS)
                    .collect();
                // Deterministic replay order (`SEC-SB-02`): kind:0 -> kind:30078 -> normal -> kind:5,
                // tie-breaking `(created_at ASC, id ASC)`.
                sort_local_community_events_deterministic(&mut verified_cached);
                {
                    let mut c_guard = self.cached_local_events.lock().map_err(|_| {
                        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                    })?;
                    *c_guard = verified_cached.clone();
                }
                for ev in verified_cached {
                    let _ = self.ingest_synced_event_bounded_internal(
                        RelayScope::LocalCommunity,
                        ev,
                        false,
                        trace_id,
                    );
                }
            }
        }

        if let Some(cached_dms) = hydrated_private_dms {
            if !active_comm_id_for_cache.is_empty()
                && cached_dms.community_id == active_comm_id_for_cache
            {
                let mut dm_guard = self.private_dms.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                })?;
                dm_guard.clear();
                for dm in cached_dms.dms.into_iter().take(MAX_PERSISTED_PRIVATE_DMS) {
                    if is_canonical_hex64(&dm.sender_pubkey)
                        && is_canonical_hex64(&dm.recipient_pubkey)
                        && !dm.content.trim().is_empty()
                    {
                        dm_guard.push(dm);
                    }
                }
            }
        }

        // SEC-M22-SPEC-03: Unconditionally purge Class B-1 private cache & staging leftovers on cold start!
        purge_private_media_b1_and_staging(&canon_root);
        {
            let mut r_write = self.storage_root_dir.write().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            *r_write = Some(canon_root);
        }

        {
            let mut p_write = self.persistence.write().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            *p_write = Arc::clone(&store) as Arc<dyn LocalPersistencePort>;
        }
        {
            let mut v_write = self.vault_store.write().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            *v_write = Some(store);
        }
        self.storage_configured.store(true, Ordering::SeqCst);

        serde_json::to_string(&status).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode ConfigureNativeStorageStatusDto JSON")
        })
    }

    /// Zeroizes and wipes ALL volatile vaults, wallets, admission caches, delegations, feeds,
    /// profiles, private DMs, pending payout confirmations, and recent zap attempts
    /// (poisoned-lock safe — `SEC-P4S5-05`, `SEC-P4S6-SPEC-04`).
    ///
    /// **Durability Boundary (`SEC-P4S6-SPEC-04`):** Explicitly PRESERVES durable native
    /// zero-PII `merchant_payout_pins` in `self.persistence` so locking/wiping a session can
    /// NEVER erase customer-side merchant anti-swap pins!
    pub fn wipe_all_volatile_state(&self) {
        // SEC-M22-SPEC-04: Bump session_epoch & broadcast cooperative cancellation immediately (< 100 ms socket abort!)
        let next_epoch = self
            .session_epoch
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        let _ = self.cancel_tx.send(next_epoch);

        // SEC-M22-SPEC-03: Unconditionally purge `<root>/media_cache/b1/` & `<root>/media_staging/` on lock/wipe!
        self.purge_private_media_if_configured();

        self.security.lock_and_wipe_session();
        self.wallet.wipe_session_state();
        self.shop_wallet.wipe_session_state();
        #[cfg(feature = "live-spark-sdk")]
        self.wipe_live_spark_slots();
        self.wipe_runtime_spark_api_key();
        self.admission.wipe_session_state();
        self.merchant_delegation.wipe_session_state();
        self.wipe_pending_payout_confirmations();
        self.wipe_recent_zap_attempts();
        self.wipe_townsquare_feed();
        self.wipe_market_listings();
        self.wipe_profiles_and_dms();
        self.wipe_classroom_state();
        self.wipe_townsquare_and_chat_state();
        self.wipe_workshop_and_settings_state();
        self.wipe_map_merchants_cache();
        self.wipe_received_confidential_reports();
        self.wipe_cached_local_events();
        self.wipe_followed_pubkeys();
        self.wipe_wallet_contacts();

        {
            let mut prefs = self
                .wallet_prefs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *prefs = PersistedWalletPrefsDto::default();
        }
        {
            let mut rates = self
                .fiat_rates_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rates.clear();
        }
        {
            let mut hist = self
                .rate_history
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            hist.clear();
        }

        // Wipe volatile RAM outbox/cursors/public_relays/sync status while keeping encrypted SQLite rows safe on disk!
        {
            let mut ob = self
                .outbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ob.zeroize_and_clear();
        }
        {
            let mut cur = self
                .sync_cursors
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cur.cursors_by_relay.clear();
        }
        {
            let mut hyd = self
                .hydrated_relays_this_session
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            hyd.clear();
        }
        {
            let mut pub_r = self
                .public_relays
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pub_r.relay_urls.clear();
            pub_r.configured = false;
        }
        {
            let mut tr = self
                .sync_tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *tr = SyncRuntimeTracker::default();
        }
    }

    fn wipe_runtime_spark_api_key(&self) {
        let mut guard = self
            .runtime_spark_api_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(mut key) = guard.take() {
            key.zeroize();
        }
    }

    fn configure_spark_api_key_inner(
        &self,
        api_key: &RedactedSecretString,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.security.guard_native_loaded_vault(trace_id)?;
        let trimmed = api_key.as_str().trim();
        let configured = if trimmed.is_empty() {
            self.wipe_runtime_spark_api_key();
            false
        } else {
            if trimmed.len() > 256 || !trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
                return Err(DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("Spark API key must be 1..=256 printable non-whitespace ASCII bytes"));
            }
            let mut guard = self.runtime_spark_api_key.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if let Some(mut prev) = guard.take() {
                prev.zeroize();
            }
            *guard = Some(Zeroizing::new(trimmed.to_string()));
            true
        };
        // SEC-SC-03: Disconnect & wipe any already-connected live Spark adapter instances so they
        // can never continue operating with a cleared or rotated API key!
        #[cfg(feature = "live-spark-sdk")]
        self.wipe_live_spark_slots();
        Ok(serde_json::json!({ "configured": configured }).to_string())
    }

    fn wipe_pending_payout_confirmations(&self) {
        let mut guard = self
            .pending_payout_confirmations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for ((mut pk_opt, mut hash), _) in std::mem::take(&mut *guard) {
            if let Some(ref mut pk) = pk_opt {
                pk.zeroize();
            }
            hash.zeroize();
        }
    }

    fn wipe_recent_zap_attempts(&self) {
        let mut guard = self
            .recent_zap_attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in guard.iter_mut() {
            entry.zeroize_fields();
        }
        guard.clear();
    }

    /// Zeroizes and clears volatile in-memory profiles and private DMs (poisoned-lock safe).
    pub fn wipe_profiles_and_dms(&self) {
        let mut p_guard = self
            .profiles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (_, (mut meta, mut ev_opt)) in std::mem::take(&mut p_guard.by_slot) {
            meta.name.zeroize();
            meta.display_name.zeroize();
            meta.about.zeroize();
            if let Some(ref mut v) = meta.picture {
                v.zeroize();
            }
            if let Some(ref mut v) = meta.banner {
                v.zeroize();
            }
            if let Some(ref mut v) = meta.lud16 {
                v.zeroize();
            }
            if let Some(ref mut v) = meta.nip05 {
                v.zeroize();
            }
            if let Some(ref mut v) = meta.website {
                v.zeroize();
            }
            if let Some(ref mut v) = meta.neighborhood_label {
                v.zeroize();
            }
            if let Some(ref mut ev) = ev_opt {
                zeroize_envelope(ev);
            }
        }
        for (mut pk, mut rec) in std::mem::take(&mut p_guard.synced_by_pubkey) {
            pk.zeroize();
            rec.zeroize_fields();
        }
        for (mut pk, mut rec) in std::mem::take(&mut p_guard.international_profiles) {
            pk.zeroize();
            rec.zeroize_fields();
        }
        self.wipe_private_dms_only();
        let mut comm_guard = self
            .communities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *comm_guard = self.default_communities_state();
    }

    #[must_use]
    pub fn security(&self) -> &RuntimeSecurityBoundary {
        self.security.as_ref()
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

    /// Returns signed Townsquare events strictly isolated to `scope` and allowlisted
    /// Townsquare feed kinds in chronological order (also filtering any unreadable/machine-JSON
    /// `PublicInternational` `kind:1` notes while NEVER altering `LocalCommunity` posts).
    #[must_use]
    pub fn query_townsquare_feed(&self, scope: RelayScope) -> Vec<NostrEventEnvelope> {
        self.townsquare_feed
            .lock()
            .map(|guard| {
                guard
                    .iter()
                    .filter(|(ev_scope, ev)| {
                        *ev_scope == scope
                            && is_townsquare_feed_event(ev)
                            && (scope != RelayScope::PublicInternational
                                || ev.kind != 1
                                || is_readable_public_international_note(ev))
                    })
                    .map(|(_, ev)| ev.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Queries a scope-isolated Townsquare feed enriched with scope-isolated author metadata
    /// (`author_name`, `author_picture_url`, `author_banner_url`).
    /// - `PublicInternational`: resolves strictly from isolated `international_profiles`
    ///   (NEVER touches `LocalCommunity` `synced_by_pubkey` or `by_slot`, and re-enforces `NEG-01`!).
    /// - `LocalCommunity`: resolves strictly from `by_slot` + `synced_by_pubkey`
    ///   (NEVER touches `international_profiles`!).
    fn query_townsquare_feed_inner(
        &self,
        scope: RelayScope,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.ensure_authenticated_session(trace_id)?;
        let events = self.query_townsquare_feed(scope);
        let private_hosts = if scope == RelayScope::PublicInternational {
            self.known_private_hosts_snapshot()
        } else {
            Vec::new()
        };
        let own_personal_pk = if scope == RelayScope::LocalCommunity {
            self.security.loaded_vault_pubkey(trace_id).ok()
        } else {
            None
        };
        let own_shop_pk = if scope == RelayScope::LocalCommunity {
            self.security.loaded_shop_vault_pubkey()
        } else {
            None
        };

        let entries: Vec<TownsquareFeedEntryDto> = {
            let p_guard = self.profiles.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            events
                .into_iter()
                .map(|event| match scope {
                    RelayScope::PublicInternational => {
                        let rec = p_guard.international_profiles.get(&event.pubkey);
                        let author_name =
                            rec.and_then(|r| preferred_profile_name(&r.display_name, &r.name));
                        let author_picture_url = rec
                            .and_then(|r| r.picture.as_deref())
                            .and_then(|u| {
                                validate_international_profile_media_url(u, &private_hosts, trace_id)
                            });
                        let author_banner_url = rec
                            .and_then(|r| r.banner.as_deref())
                            .and_then(|u| {
                                validate_international_profile_media_url(u, &private_hosts, trace_id)
                            });
                        TownsquareFeedEntryDto {
                            event,
                            author_name,
                            author_picture_url,
                            author_banner_url,
                        }
                    }
                    RelayScope::LocalCommunity => {
                        let (author_name, author_picture_url, author_banner_url) =
                            if own_shop_pk.as_deref() == Some(event.pubkey.as_str()) {
                                p_guard
                                    .by_slot
                                    .get(&ProfileSlot::Shop)
                                    .map(|(m, _)| {
                                        (
                                            preferred_profile_name(&m.display_name, &m.name),
                                            m.picture.clone(),
                                            m.banner.clone(),
                                        )
                                    })
                                    .unwrap_or((None, None, None))
                            } else if own_personal_pk.as_deref() == Some(event.pubkey.as_str()) {
                                p_guard
                                    .by_slot
                                    .get(&ProfileSlot::Personal)
                                    .map(|(m, _)| {
                                        (
                                            preferred_profile_name(&m.display_name, &m.name),
                                            m.picture.clone(),
                                            m.banner.clone(),
                                        )
                                    })
                                    .unwrap_or((None, None, None))
                            } else {
                                p_guard
                                    .synced_by_pubkey
                                    .get(&event.pubkey)
                                    .map(|r| {
                                        (
                                            preferred_profile_name(&r.display_name, &r.name),
                                            r.picture.clone(),
                                            r.banner.clone(),
                                        )
                                    })
                                    .unwrap_or((None, None, None))
                            };
                        TownsquareFeedEntryDto {
                            event,
                            author_name,
                            author_picture_url,
                            author_banner_url,
                        }
                    }
                })
                .collect()
        };

        serde_json::to_string(&QueryTownsquareFeedResponseDto {
            scope,
            events: entries,
        })
        .map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode QueryTownsquareFeedResponseDto JSON")
        })
    }

    /// Resolves a single profile by canonical 64-hex pubkey:
    /// - Checks `LocalCommunity` own `by_slot` & `synced_by_pubkey` first (`is_international: false`)
    ///   unless `scope_filter == Some(RelayScope::PublicInternational)`.
    /// - Falls back to isolated `international_profiles` (`is_international: true`, re-checking
    ///   `NEG-01` private hosts) unless `scope_filter == Some(RelayScope::LocalCommunity)`.
    fn query_profile_by_pubkey_inner(
        &self,
        pubkey_raw: &str,
        scope_filter: Option<RelayScope>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.ensure_authenticated_session(trace_id)?;
        let pubkey = pubkey_raw.trim().to_ascii_lowercase();
        if !is_canonical_hex64(&pubkey) {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("pubkey must be canonical 64-char hex"));
        }

        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| self.default_communities_state().active());
        let private_hosts = self.known_private_hosts_snapshot();
        let own_personal_pk = self.security.loaded_vault_pubkey(trace_id).ok();
        let own_shop_pk = self.security.loaded_shop_vault_pubkey();
        let (verified_merchants, community_stewards) = self.collect_authoritative_trust_sets(
            &active_comm,
            own_personal_pk.as_deref(),
            own_shop_pk.as_deref(),
        );
        let auth_is_merchant = verified_merchants.contains(&pubkey);
        let auth_is_steward = community_stewards.contains(&pubkey);

        let resolved: Option<ProfileByPubkeyDto> = {
            let p_guard = self.profiles.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;

            let mut local_match: Option<ProfileByPubkeyDto> = None;
            if scope_filter != Some(RelayScope::PublicInternational) {
                let matched_slot = if own_personal_pk.as_deref() == Some(pubkey.as_str()) {
                    Some(ProfileSlot::Personal)
                } else if own_shop_pk.as_deref() == Some(pubkey.as_str()) {
                    Some(ProfileSlot::Shop)
                } else {
                    None
                };
                if let Some(slot) = matched_slot {
                    if let Some((meta, ev_opt)) = p_guard.by_slot.get(&slot) {
                        let has_local_content = ev_opt.is_some()
                            || !meta.name.trim().is_empty()
                            || !meta.display_name.trim().is_empty()
                            || !meta.about.trim().is_empty()
                            || meta.picture.is_some()
                            || meta.banner.is_some()
                            || meta.lud16.is_some()
                            || meta.nip05.is_some()
                            || meta.website.is_some();
                        if has_local_content {
                            let display_name = if meta.display_name.trim().is_empty() {
                                meta.name.clone()
                            } else {
                                meta.display_name.clone()
                            };
                            local_match = Some(ProfileByPubkeyDto {
                                pubkey: pubkey.clone(),
                                name: meta.name.clone(),
                                display_name,
                                about: meta.about.clone(),
                                picture_url: meta.picture.clone(),
                                banner_url: meta.banner.clone(),
                                lud16: meta.lud16.clone(),
                                nip05: meta.nip05.clone(),
                                website: meta.website.clone(),
                                updated_at_unix: ev_opt.as_ref().map_or(0, |e| e.created_at),
                                is_international: false,
                                is_verified_merchant: auth_is_merchant,
                                is_community_steward: auth_is_steward,
                            });
                        }
                    }
                }
                if local_match.is_none() {
                    if let Some(rec) = p_guard.synced_by_pubkey.get(&pubkey) {
                        local_match = Some(ProfileByPubkeyDto {
                            pubkey: pubkey.clone(),
                            name: rec.name.clone(),
                            display_name: rec.display_name.clone(),
                            about: rec.about.clone(),
                            picture_url: rec.picture.clone(),
                            banner_url: rec.banner.clone(),
                            lud16: rec.lud16.clone(),
                            nip05: rec.nip05.clone(),
                            website: rec.website.clone(),
                            updated_at_unix: rec.updated_at_unix,
                            is_international: false,
                            is_verified_merchant: auth_is_merchant,
                            is_community_steward: auth_is_steward,
                        });
                    }
                }
            }

            if local_match.is_some() {
                local_match
            } else if scope_filter != Some(RelayScope::LocalCommunity) {
                p_guard.international_profiles.get(&pubkey).map(|rec| {
                    let picture_url = rec.picture.as_deref().and_then(|u| {
                        validate_international_profile_media_url(u, &private_hosts, trace_id)
                    });
                    let banner_url = rec.banner.as_deref().and_then(|u| {
                        validate_international_profile_media_url(u, &private_hosts, trace_id)
                    });
                    let website = rec.website.as_deref().and_then(|u| {
                        validate_international_profile_media_url(u, &private_hosts, trace_id)
                    });
                    ProfileByPubkeyDto {
                        pubkey: pubkey.clone(),
                        name: rec.name.clone(),
                        display_name: rec.display_name.clone(),
                        about: rec.about.clone(),
                        picture_url,
                        banner_url,
                        lud16: rec.lud16.clone(),
                        nip05: rec.nip05.clone(),
                        website,
                        updated_at_unix: rec.updated_at_unix,
                        is_international: true,
                        is_verified_merchant: false,
                        is_community_steward: false,
                    }
                })
            } else {
                None
            }
        };

        serde_json::to_string(&QueryProfileByPubkeyResponseDto {
            found: resolved.is_some(),
            profile: resolved,
        })
        .map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode QueryProfileByPubkeyResponseDto JSON")
        })
    }

    /// Imports an existing sovereign Nostr identity (`ncryptsec1...` + passphrase, OR `nsec1...`)
    /// with optional 12-word BIP-39 Bitcoin wallet restore, mirroring `provision_native_account`'s
    /// fail-closed overwrite guards, encrypted SQLite vault sealing, and `ProfileSlot::Personal` setup.
    fn import_sovereign_account_inner(
        &self,
        spend_pin: &str,
        nostr_key: &str,
        nostr_passphrase: Option<&str>,
        wallet_mnemonic: Option<&str>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        if self.security.is_web_surface() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Web Companion cannot import or store wallet seeds (zero IndexedDB custody)"));
        }

        let _op_guard = self.storage_op_lock.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;
        if self.security.has_loaded_vault() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Personal vault is already provisioned; refusing overwrite"));
        }
        if self.security.has_loaded_shop_vault() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("cannot import Personal vault after a Shop vault is already loaded"));
        }
        if let Some(store) = self.vault_store_opt() {
            if store.has_vault(NS_VAULT_PERSONAL, trace_id)?
                || store.has_vault(NS_VAULT_SHOP, trace_id)?
            {
                return Err(DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("existing vault already present on disk; refusing overwrite"));
            }
        }

        let mnemonic_words_opt: Option<Vec<&str>> = wallet_mnemonic.and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.split_whitespace().collect())
            }
        });

        let vault = SeparatedKeyVault::from_imported_keys(
            self.entropy.as_ref(),
            spend_pin,
            nostr_key,
            nostr_passphrase,
            mnemonic_words_opt.as_deref(),
            trace_id,
        )?;
        let pubkey_hex = vault.nostr_pubkey_hex64().to_string();
        let wallet_backup_state = vault.wallet_backup_state();
        let npub = encode_nostr_npub_bech32(&pubkey_hex, trace_id)?;

        self.security
            .hydrate_persisted_vaults(Some(vault), None, trace_id)?;
        if let Err(err) = self.persist_vault_slot_if_configured(ProfileSlot::Personal, trace_id) {
            self.security
                .rollback_unpersisted_vault(ProfileSlot::Personal);
            return Err(err);
        }

        {
            let mut p_guard = self.profiles.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            p_guard.by_slot.entry(ProfileSlot::Personal).or_default();
        }
        self.persist_profiles_state_if_configured(trace_id)?;

        serde_json::to_string(&ImportSovereignAccountResponseDto {
            pubkey_hex,
            npub,
            wallet_backup_state,
            has_personal_vault: true,
        })
        .map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode ImportSovereignAccountResponseDto JSON")
        })
    }

    /// Returns active-community NIP-99 (`kind: 30402`) Market Listings ordered newest-first
    /// (`created_at_unix DESC, id ASC`).
    /// Always includes the caller's own Personal/Shop listings (including `Reserved`/`Sold`/expired
    /// so `My Listings` can display `Renew`/`Relist`), while hiding other users' `Sold` or expired items.
    #[must_use]
    pub fn query_market_listings(&self) -> Vec<MarketListingDto> {
        let active_community_id = self
            .communities
            .lock()
            .map(|g| g.active().community_id)
            .unwrap_or_else(|_| self.default_communities_state().active().community_id);
        let now_unix = self.security.now_unix();
        let personal_pk = self
            .security
            .loaded_slot_vault_pubkey(ProfileSlot::Personal, "query-market")
            .ok();
        let shop_pk = self
            .security
            .loaded_slot_vault_pubkey(ProfileSlot::Shop, "query-market")
            .ok();
        let mut out: Vec<MarketListingDto> = self
            .market_listings
            .lock()
            .map(|guard| {
                guard
                    .iter()
                    .filter(|item| {
                        if item.community_id != active_community_id {
                            return false;
                        }
                        let is_mine = personal_pk.as_deref() == Some(item.author_pubkey.as_str())
                            || shop_pk.as_deref() == Some(item.author_pubkey.as_str());
                        if is_mine {
                            return true;
                        }
                        let is_expired = item.expires_at_unix.is_some_and(|exp| exp <= now_unix);
                        !is_expired && item.status != MarketListingStatus::Sold
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by(|a, b| {
            b.created_at_unix
                .cmp(&a.created_at_unix)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    /// Zeroizes and clears all volatile in-memory `kind: 30402` market listings (poisoned-lock safe).
    pub fn wipe_market_listings(&self) {
        let mut guard = self
            .market_listings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for item in guard.iter_mut() {
            zeroize_market_listing(item);
        }
        guard.clear();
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
    pub fn is_web_surface(&self) -> bool {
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
        let _op_guard = self.storage_op_lock.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;
        if self.security.has_loaded_vault() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Personal vault is already provisioned; refusing overwrite"));
        }
        if let Some(store) = self.vault_store_opt() {
            if store.has_vault(NS_VAULT_PERSONAL, trace_id)?
                || store.has_vault(NS_VAULT_SHOP, trace_id)?
            {
                return Err(DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("existing vault already present on disk; refusing overwrite"));
            }
        }
        let pubkey = self
            .security
            .provision_native_vault(entropy, initial_spend_pin, trace_id)?;
        if let Err(err) = self.persist_vault_slot_if_configured(ProfileSlot::Personal, trace_id) {
            self.security
                .rollback_unpersisted_vault(ProfileSlot::Personal);
            return Err(err);
        }
        Ok(pubkey)
    }

    /// Provisions a dedicated Shop Treasury vault strictly independent of the Personal vault (`SEC-P4S5-05`).
    pub fn provision_shop_account(
        &self,
        entropy: &dyn EntropyPort,
        initial_spend_pin: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let _op_guard = self.storage_op_lock.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;
        if self.security.has_loaded_shop_vault() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Shop vault is already provisioned; refusing overwrite"));
        }
        if let Some(store) = self.vault_store_opt() {
            if store.has_vault(NS_VAULT_SHOP, trace_id)? {
                return Err(DomainError::new(
                    ErrorCode::KeystoreUnavailable,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("Shop vault already exists on disk; refusing overwrite"));
            }
        }
        let pubkey = self
            .security
            .provision_shop_vault(entropy, initial_spend_pin, trace_id)?;
        if let Err(err) = self.persist_vault_slot_if_configured(ProfileSlot::Shop, trace_id) {
            self.security.rollback_unpersisted_vault(ProfileSlot::Shop);
            return Err(err);
        }
        Ok(pubkey)
    }

    /// Completes the dedicated Shop vault's 3-word Decision A2 backup quiz and automatically promotes
    /// any reserved Shop Lightning handle from `ReservedPendingBackup` to `ActiveSparkBound`.
    pub fn complete_shop_backup_quiz(
        &self,
        word_indices: [usize; WALLET_BACKUP_QUIZ_WORDS],
        user_words: [&str; WALLET_BACKUP_QUIZ_WORDS],
        trace_id: &str,
    ) -> Result<WalletBackupState, DomainError> {
        let state = self
            .security
            .verify_shop_backup_quiz(word_indices, user_words, trace_id)?;
        self.persist_vault_slot_if_configured(ProfileSlot::Shop, trace_id)?;
        if state == WalletBackupState::Active {
            #[cfg(feature = "live-spark-sdk")]
            if let Some(live) = self.live_spark_for_slot(ProfileSlot::Shop) {
                live.set_backup_state(WalletBackupState::Active);
            }
            let now = self.security.now_unix();
            let promoted = self.shop_wallet.promote_reserved_handles_on_backup_active(now);
            if !promoted.is_empty() {
                self.sync_promoted_handles_to_profiles(&promoted);
                self.persist_profiles_state_if_configured(trace_id)?;
                self.promote_handles_live_best_effort(&promoted, trace_id);
            }
        }
        Ok(state)
    }

    /// Unlocks the dedicated Shop vault's independent Spend PIN session (`SEC-P4S5-05`),
    /// durably persisting updated failed-attempt counters & cooldowns strictly BEFORE returning (`SEC-M21-02`).
    pub fn unlock_shop_spend_pin(&self, pin: &str, trace_id: &str) -> Result<String, DomainError> {
        let outcome = self.security.unlock_shop_spend_pin(pin, trace_id);
        if self.security.has_loaded_shop_vault() {
            if let Err(persist_err) =
                self.persist_vault_slot_if_configured(ProfileSlot::Shop, trace_id)
            {
                if outcome.is_ok() {
                    return Err(persist_err);
                }
            }
        }
        outcome
    }

    /// Issues a CSPRNG `inv_<32hex>` invite code for `relay_url` via `AdmissionAdapter`,
    /// strictly verifying loaded native vault + `issuer_pubkey == loaded_vault_pubkey` (`SEC-P4S5-CODE-05`).
    pub fn issue_community_invite(
        &self,
        relay_url: &str,
        issuer_pubkey: &str,
        target_role: CommunityRole,
        max_uses: u32,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.security.guard_native_loaded_vault(trace_id)?;
        self.security
            .guard_vault_owner_pubkey(issuer_pubkey, trace_id)?;
        self.admission.issue_invite_code(
            relay_url,
            issuer_pubkey,
            target_role,
            max_uses,
            None,
            self.security.now_unix(),
            trace_id,
        )
    }

    pub fn complete_backup_quiz(
        &self,
        word_indices: [usize; WALLET_BACKUP_QUIZ_WORDS],
        user_words: [&str; WALLET_BACKUP_QUIZ_WORDS],
        trace_id: &str,
    ) -> Result<WalletBackupState, DomainError> {
        let state = self
            .security
            .verify_wallet_backup_quiz(word_indices, user_words, trace_id)?;
        self.persist_vault_slot_if_configured(ProfileSlot::Personal, trace_id)?;
        if state == WalletBackupState::Active {
            #[cfg(feature = "live-spark-sdk")]
            if let Some(live) = self.live_spark_for_slot(ProfileSlot::Personal) {
                live.set_backup_state(WalletBackupState::Active);
            }
            let now = self.security.now_unix();
            let promoted = self.wallet.promote_reserved_handles_on_backup_active(now);
            if !promoted.is_empty() {
                self.sync_promoted_handles_to_profiles(&promoted);
                self.persist_profiles_state_if_configured(trace_id)?;
                self.promote_handles_live_best_effort(&promoted, trace_id);
            }
        }
        Ok(state)
    }

    fn sync_promoted_handles_to_profiles(&self, promoted: &[BoundLightningAddressRecord]) {
        if promoted.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.profiles.lock() {
            for rec in promoted {
                let entry = guard.by_slot.entry(rec.slot).or_default();
                entry.0.name = rec.handle.clone();
                entry.0.lud16 = Some(rec.lud16.clone());
                entry.0.nip05 = Some(rec.lud16.clone());
            }
        }
    }

    /// Best-effort promotes locally activated reserved handles via `PUT /api/v1/handles/{slot}`
    /// and enqueues an updated signed `kind:0` profile event (`CR-SC-NB-01`), strictly enforcing
    /// `SEC-SC-01` handle/domain/active echo pinning so offline backup quiz completion never fails
    /// and a malicious relay can never hijack the promoted handle or domain.
    fn promote_handles_live_best_effort(
        &self,
        promoted: &[BoundLightningAddressRecord],
        trace_id: &str,
    ) {
        if promoted.is_empty() || !self.network.is_live_enabled() {
            return;
        }
        let Ok(active_comm) = self.communities.lock().map(|g| g.active()) else {
            return;
        };
        if active_comm.relay_url.is_empty() {
            return;
        }
        for rec in promoted {
            let Ok(norm_handle) = normalize_and_validate_handle(&rec.handle, trace_id) else {
                continue;
            };
            let put_ok = self
                .put_community_handle_if_live(
                    &active_comm,
                    rec.slot,
                    &norm_handle,
                    "active",
                    trace_id,
                )
                .ok()
                .flatten()
                .is_some_and(|wire| {
                    Self::validate_pinned_handle_put_response(
                        &wire,
                        &norm_handle,
                        &active_comm,
                        WalletBackupState::Active,
                        trace_id,
                    )
                    .is_ok_and(|(_, _, effective_state)| {
                        effective_state == WalletBackupState::Active
                    })
                });
            if put_ok {
                let _ = self.enqueue_updated_kind0_for_slot(rec.slot, &active_comm, trace_id);
            }
        }
    }

    fn wallet_for_slot(&self, slot: ProfileSlot) -> &SparkWalletAdapter {
        match slot {
            ProfileSlot::Personal => &self.wallet,
            ProfileSlot::Shop => &self.shop_wallet,
        }
    }

    /// Computes authoritative `(verified_merchant_pubkeys, community_steward_pubkeys)` strictly from
    /// trusted Rust runtime sources (`SEC-SB-01` / `CR-SB-01` — NEVER from untrusted remote `kind:0`!).
    /// Locks are acquired sequentially (never nested) so callers may safely invoke this before locking `self.profiles`.
    fn collect_authoritative_trust_sets(
        &self,
        active_comm: &CommunityStateDto,
        own_personal_pk: Option<&str>,
        own_shop_pk: Option<&str>,
    ) -> (BTreeSet<String>, BTreeSet<String>) {
        let mut merchants = BTreeSet::new();
        let mut stewards = BTreeSet::new();
        if active_comm.community_id.is_empty() {
            return (merchants, stewards);
        }

        // 1. Authoritative community-verified merchant pins from `map_merchants_cache` (`ADR-0007`)
        if let Ok(map_guard) = self.map_merchants_cache.lock() {
            if let Some(ref cached) = *map_guard {
                for pin in &cached.merchants {
                    if pin.verified_by_community {
                        if let Some(pk) = pin.merchant_pubkey.as_deref().filter(|s| is_canonical_hex64(s)) {
                            merchants.insert(pk.to_string());
                        }
                    }
                }
            }
        }

        // 2. Active-community verified merchant `kind:30402` catalog / discount listings
        if let Ok(listings) = self.market_listings.lock() {
            for item in listings.iter() {
                if item.community_id == active_comm.community_id
                    && matches!(
                        item.listing_type,
                        ListingType::VerifiedMerchant | ListingType::VerifiedMerchantDiscount
                    )
                    && is_canonical_hex64(&item.author_pubkey)
                {
                    merchants.insert(item.author_pubkey.clone());
                }
            }
        }

        // 3. Relay-enforced LocalCommunity channel posts (`#merchants`/`#discounts` -> merchant;
        //    `#board-private` strictly -> steward; `#announcements` excluded since Educators may post there)
        if let Ok(feed) = self.townsquare_feed.lock() {
            for (scope, ev) in feed.iter() {
                if *scope != RelayScope::LocalCommunity || !is_canonical_hex64(&ev.pubkey) {
                    continue;
                }
                for h in ev.tag_values("h") {
                    match h.trim_start_matches('#') {
                        "merchants" | "discounts" => {
                            merchants.insert(ev.pubkey.clone());
                        }
                        "board-private" => {
                            stewards.insert(ev.pubkey.clone());
                        }
                        _ => {}
                    }
                }
            }
        }

        // 4. Relay-enforced role group messages (`#merchants`, `#board-private`)
        if let Ok(st) = self.townsquare_chat.lock() {
            if let Some(msgs) = st.group_messages.get("merchants") {
                for m in msgs {
                    if is_canonical_hex64(&m.sender_pubkey) {
                        merchants.insert(m.sender_pubkey.clone());
                    }
                }
            }
            if let Some(msgs) = st.group_messages.get("board-private") {
                for m in msgs {
                    if is_canonical_hex64(&m.sender_pubkey) {
                        stewards.insert(m.sender_pubkey.clone());
                    }
                }
            }
        }

        // 5. Board/Owner-verified Stewards from authenticated Workshop manifest & active community relay keys
        if let Ok(ws) = self.workshop.lock() {
            for s in &ws.stewards {
                if is_canonical_hex64(&s.pubkey) {
                    stewards.insert(s.pubkey.clone());
                }
            }
        }
        if let Some(pk) = active_comm.relay_pubkey.as_deref().filter(|s| is_canonical_hex64(s)) {
            stewards.insert(pk.to_string());
        }
        if let Some(pk) = active_comm
            .authoritative_lnurl_nostr_pubkey
            .as_deref()
            .filter(|s| is_canonical_hex64(s))
        {
            stewards.insert(pk.to_string());
        }

        // 6. Own provisioned Shop vault & own authoritative community role
        if let Some(shop_pk) = own_shop_pk.filter(|s| is_canonical_hex64(s)) {
            merchants.insert(shop_pk.to_string());
        }
        if let Some(own_pk) = own_personal_pk.filter(|s| is_canonical_hex64(s)) {
            if active_comm.role == CommunityRole::VerifiedMerchant {
                merchants.insert(own_pk.to_string());
            }
            if active_comm.role.is_steward() {
                stewards.insert(own_pk.to_string());
            }
        }

        (merchants, stewards)
    }

    /// Projects a read-only Profile & Multi-Community state snapshot for `pca_runtime_query_profile_state_json`.
    #[must_use]
    pub fn query_profile_state(&self) -> ProfileStateSnapshotDto {
        let (active_community, communities) = self
            .communities
            .lock()
            .map(|g| (g.active(), g.joined.clone()))
            .unwrap_or_else(|_| {
                let fallback = self.default_communities_state();
                (fallback.active(), fallback.joined)
            });

        let now = self.security.now_unix();
        let personal_profile = self.build_profile_slot_snapshot(
            ProfileSlot::Personal,
            &active_community,
            now,
        );
        let shop_profile =
            self.build_profile_slot_snapshot(ProfileSlot::Shop, &active_community, now);
        let own_personal_pk = self.security.loaded_vault_pubkey("q-prof-trust").ok();
        let own_shop_pk = self.security.loaded_shop_vault_pubkey();
        let (verified_merchants, community_stewards) = self.collect_authoritative_trust_sets(
            &active_community,
            own_personal_pk.as_deref(),
            own_shop_pk.as_deref(),
        );
        let synced_profiles: Vec<SyncedProfileSnapshotDto> = self
            .profiles
            .lock()
            .map(|g| {
                g.synced_by_pubkey
                    .iter()
                    .map(|(pubkey, rec)| SyncedProfileSnapshotDto {
                        pubkey: pubkey.clone(),
                        name: rec.name.clone(),
                        display_name: rec.display_name.clone(),
                        about: rec.about.clone(),
                        picture: rec.picture.clone(),
                        banner: rec.banner.clone(),
                        lud16: rec.lud16.clone(),
                        nip05: rec.nip05.clone(),
                        is_shop_profile: rec.is_shop_profile,
                        is_verified_merchant: verified_merchants.contains(pubkey),
                        is_community_steward: community_stewards.contains(pubkey),
                        role_badge: rec.role_badge.clone(),
                        neighborhood_label: rec.neighborhood_label.clone(),
                        linked_owner_pubkey: rec.linked_owner_pubkey.clone(),
                        updated_at_unix: rec.updated_at_unix,
                    })
                    .collect()
            })
            .unwrap_or_default();

        let optional_community_alias_domain =
            Self::community_optional_alias_domain(&active_community);
        ProfileStateSnapshotDto {
            personal_profile,
            shop_profile,
            active_community,
            communities,
            synced_profiles,
            platform_lnurl_domain: DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
            optional_community_alias_domain,
        }
    }

    fn build_profile_slot_snapshot(
        &self,
        slot: ProfileSlot,
        _active_community: &CommunityStateDto,
        now_unix: i64,
    ) -> ProfileSlotSnapshotDto {
        let pubkey_hex64 = match slot {
            ProfileSlot::Personal => self.security.loaded_vault_pubkey("q-prof").ok(),
            ProfileSlot::Shop => self.security.loaded_shop_vault_pubkey(),
        };

        let bound = self.wallet_for_slot(slot).bound_address(slot);
        let (stored_meta, signed_event) = self
            .profiles
            .lock()
            .ok()
            .and_then(|g| g.by_slot.get(&slot).cloned())
            .unwrap_or_default();

        let (
            handle,
            domain,
            lud16,
            reserved_lud16,
            address_state,
            address_rail_mode,
            changed_at,
            permanent_lud16,
            community_alias_lud16,
            active_address_source,
            fallback_notice,
        ) = match bound {
            Some(rec) => {
                let is_active = matches!(
                    rec.state,
                    LightningAddressState::ActiveSparkBound
                        | LightningAddressState::ActiveByoOverride
                );
                (
                    if rec.handle.is_empty() {
                        None
                    } else {
                        Some(rec.handle)
                    },
                    rec.domain,
                    if is_active { Some(rec.lud16.clone()) } else { None },
                    if rec.state == LightningAddressState::ReservedPendingBackup {
                        Some(rec.lud16)
                    } else {
                        None
                    },
                    rec.state,
                    rec.address_rail_mode,
                    rec.payout_target_changed_at_unix,
                    rec.permanent_lud16,
                    rec.community_alias_lud16,
                    rec.active_address_source,
                    rec.fallback_notice,
                )
            }
            None => (
                None,
                DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
                None,
                None,
                LightningAddressState::Unclaimed,
                CommunityLnurlMode::SharedFallbackDomain,
                None,
                None,
                None,
                ActiveLightningAddressSource::PermanentKijiji,
                None,
            ),
        };

        let payout_target_changed_recently = changed_at.is_some_and(|ts| {
            let age = now_unix.saturating_sub(ts);
            age < 0 || (age as u64) <= MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS
        });

        let mut metadata = stored_meta;
        if metadata.lud16.is_none() {
            metadata.lud16 = lud16.clone();
        }
        if metadata.name.is_empty() {
            if let Some(ref h) = handle {
                metadata.name = h.clone();
            }
        }

        let display_name = if metadata.display_name.is_empty() {
            metadata.name.clone()
        } else {
            metadata.display_name.clone()
        };
        let about = metadata.about.clone();
        let picture_url = metadata.picture.clone();
        let banner_url = metadata.banner.clone();
        let website = metadata.website.clone();
        let neighborhood_label = metadata.neighborhood_label.clone();
        let nip05 = metadata.nip05.clone();
        let linked_shop_pubkey = metadata.linked_shop_pubkey.clone();
        let linked_owner_pubkey = metadata.linked_owner_pubkey.clone();

        ProfileSlotSnapshotDto {
            slot,
            is_shop_profile: slot == ProfileSlot::Shop,
            pubkey: pubkey_hex64.clone(),
            pubkey_hex64,
            handle,
            domain,
            lud16,
            reserved_lud16,
            state: address_state,
            lud16_state: address_state,
            address_state,
            address_rail_mode,
            payout_target_changed_at_unix: changed_at,
            payout_target_changed_recently,
            display_name,
            about,
            picture_url,
            banner_url,
            website,
            neighborhood_label,
            nip05,
            linked_shop_pubkey,
            linked_owner_pubkey,
            metadata,
            signed_event,
            permanent_lud16,
            community_alias_lud16,
            active_address_source,
            fallback_notice,
        }
    }

    /// Returns volatile NIP-17 private DMs in chronological order (`pca_runtime_query_private_dms_json`),
    /// explicitly populating `peer_pubkey` and `is_outgoing` against loaded Personal/Shop pubkeys
    /// (`CR Blocking #1`) and excluding muted senders/peers (`SEC-SA-05` / `LOW-02`).
    #[must_use]
    pub fn query_private_dms(&self) -> Vec<PrivateDmRecordDto> {
        let own_personal = self.security.loaded_vault_pubkey("query-dms").ok();
        let own_shop = self.security.loaded_shop_vault_pubkey();
        let muted_pubkeys = self
            .townsquare_chat
            .lock()
            .map(|g| g.muted_pubkeys.clone())
            .unwrap_or_default();
        self.private_dms
            .lock()
            .map(|g| {
                g.iter()
                    .filter_map(|raw| {
                        let mut dm = raw.clone();
                        let is_out = own_personal.as_deref() == Some(dm.sender_pubkey.as_str())
                            || own_shop.as_deref() == Some(dm.sender_pubkey.as_str());
                        dm.is_outgoing = is_out;
                        dm.peer_pubkey = if is_out {
                            dm.recipient_pubkey.clone()
                        } else {
                            dm.sender_pubkey.clone()
                        };
                        if muted_pubkeys.contains(&dm.sender_pubkey)
                            || muted_pubkeys.contains(&dm.peer_pubkey)
                        {
                            return None;
                        }
                        Some(dm)
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Credits a settled incoming payment into the embedded Bitcoin-only Spark wallet adapter
    /// for `ProfileSlot::Personal`, strictly guarded by Decision A2 + native-surface enforcement.
    pub fn credit_settled_receive(
        &self,
        idempotency_key: &str,
        label: &str,
        amount_sats: u64,
        trace_id: &str,
    ) -> Result<PaymentReceipt, DomainError> {
        self.credit_settled_receive_for_slot(
            ProfileSlot::Personal,
            idempotency_key,
            label,
            amount_sats,
            trace_id,
        )
    }

    /// Credits a settled incoming payment into `slot`'s isolated Bitcoin-only Spark wallet
    /// (`wallet` vs `shop_wallet`), strictly verifying native surface, dedicated slot vault, and
    /// slot Decision A2 `Active` backup state (`SEC-P4S6-SPEC-02`).
    pub fn credit_settled_receive_for_slot(
        &self,
        slot: ProfileSlot,
        idempotency_key: &str,
        label: &str,
        amount_sats: u64,
        trace_id: &str,
    ) -> Result<PaymentReceipt, DomainError> {
        match slot {
            ProfileSlot::Personal => self.security.guard_wallet_receive(amount_sats, trace_id)?,
            ProfileSlot::Shop => {
                let _ = self.security.loaded_slot_vault_pubkey(slot, trace_id)?;
                if amount_sats == 0 {
                    return Err(DomainError::new(
                        ErrorCode::WalletInvoiceMalformed,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("receive amount must be > 0 sats"));
                }
                if self.security.slot_backup_state(slot) != WalletBackupState::Active {
                    return Err(DomainError::new(
                        ErrorCode::WalletBackupRequired,
                        "app-runtime",
                        trace_id,
                    ));
                }
            }
        }
        self.wallet_for_slot(slot)
            .credit_incoming_payment(idempotency_key, label, amount_sats, self.security.now_unix())
            .map_err(|err| stamp_trace(err, trace_id))
    }

    /// Configures the active community's NIP-11 LNURL deployment mode, public FQDN domain, and
    /// optional authoritative `nostrPubkey` pin (used by `SendNip57Zap` Step 4 & 6a).
    pub fn configure_active_community_lnurl_profile(
        &self,
        mode: CommunityLnurlMode,
        lnurl_domain: &str,
        authoritative_lnurl_nostr_pubkey: Option<String>,
        trace_id: &str,
    ) -> Result<CommunityStateDto, DomainError> {
        let domain_lower = lnurl_domain.trim().to_ascii_lowercase();
        if !is_valid_public_fqdn(&domain_lower) {
            return Err(
                DomainError::new(ErrorCode::ProfileMetadataInvalid, "app-runtime", trace_id)
                    .with_detail("community lnurl_domain must be a valid public lowercase FQDN"),
            );
        }
        if let Some(ref pk) = authoritative_lnurl_nostr_pubkey {
            if !is_canonical_hex64(pk) {
                return Err(DomainError::new(
                    ErrorCode::ProfileMetadataInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail(
                    "authoritative_lnurl_nostr_pubkey must be canonical 64-char lowercase hex",
                ));
            }
        }
        let updated = {
            let mut c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let active_id = c_guard.active_community_id.clone();
            let mut updated_opt: Option<CommunityStateDto> = None;
            for comm in &mut c_guard.joined {
                if comm.community_id == active_id {
                    comm.address_rail_mode = mode;
                    comm.lnurl_domain = domain_lower.clone();
                    comm.authoritative_lnurl_nostr_pubkey =
                        authoritative_lnurl_nostr_pubkey.clone();
                    updated_opt = Some(comm.clone());
                    break;
                }
            }
            let updated = updated_opt.ok_or_else(|| {
                DomainError::new(ErrorCode::RelayMembershipDenied, "app-runtime", trace_id)
                    .with_detail("active community not found")
            })?;
            c_guard
                .catalog_by_relay
                .insert(updated.relay_url.clone(), updated.clone());
            updated
        };
        self.persist_communities_state_if_configured(trace_id)?;
        self.apply_automatic_safe_fallback_for_active_community(trace_id);
        Ok(updated)
    }

    /// Returns the active Bitcoin network (`Regtest` under opt-in `live-spark-sdk`, `Mainnet` otherwise).
    #[must_use]
    pub const fn active_bitcoin_network(&self) -> BitcoinNetwork {
        #[cfg(feature = "live-spark-sdk")]
        {
            BitcoinNetwork::Regtest
        }
        #[cfg(not(feature = "live-spark-sdk"))]
        {
            BitcoinNetwork::Mainnet
        }
    }

    fn community_optional_alias_domain(comm: &CommunityStateDto) -> Option<String> {
        let dom = comm.lnurl_domain.trim().to_ascii_lowercase();
        if comm.address_rail_mode != CommunityLnurlMode::SharedFallbackDomain
            && is_valid_public_fqdn(&dom)
            && !dom.eq_ignore_ascii_case(DEFAULT_PLATFORM_LNURL_DOMAIN)
        {
            Some(dom)
        } else {
            None
        }
    }

    /// Projects a read-only Wallet Snapshot DTO for `ProfileSlot::Personal` with strictly Zero-GPS
    /// city-level weather metadata and authoritative Rust `ClockPort` timestamps (`SEC-P4S3-02`).
    #[must_use]
    pub fn query_wallet_snapshot(&self) -> WalletSnapshotDto {
        self.query_wallet_snapshot_for_slot(ProfileSlot::Personal)
    }

    /// Projects a read-only Wallet Snapshot DTO for `slot` (`Personal` vs `Shop`).
    #[must_use]
    pub fn query_wallet_snapshot_for_slot(&self, slot: ProfileSlot) -> WalletSnapshotDto {
        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| self.default_communities_state().active());
        let now = self.security.now_unix();
        let prefs = self
            .wallet_prefs
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let (fiat_currency, fiat_display_suppressed_by_user) = match prefs.preferred_currency.as_deref() {
            Some("SATS_ONLY") => ("SATS_ONLY".to_string(), true),
            Some(ccy) => (ccy.to_string(), false),
            None => (active_comm.fiat_currency.clone(), false),
        };
        let (sats_per_fiat_major_x100, rate_fetched_at_unix) =
            self.resolve_cached_rate_for_currency(&fiat_currency);
        let rate_freshness = classify_rate_freshness(rate_fetched_at_unix, now);
        let history = self
            .rate_history
            .lock()
            .ok()
            .and_then(|g| g.get(&fiat_currency).cloned())
            .unwrap_or_default();
        let rate_delta_bps =
            compute_rate_delta_bps(&history, rate_freshness, fiat_display_suppressed_by_user);

        let wallet = self.wallet_for_slot(slot);
        let (balance_sats, available_balance_sats, activities, live_spark_connected) = {
            #[cfg(feature = "live-spark-sdk")]
            {
                let connected = self.live_spark_connected.load(Ordering::SeqCst);
                if let Some(live) = self.live_spark_for_slot(slot) {
                    if let Ok(live_snap) = live.sync_balance_and_payments("q-wallet-live") {
                        (
                            live_snap.balance_sats,
                            live_snap.available_balance_sats,
                            live_snap.activities,
                            true,
                        )
                    } else {
                        (
                            wallet.balance_sats(),
                            wallet.available_balance_sats(),
                            wallet.activities(),
                            connected,
                        )
                    }
                } else {
                    (
                        wallet.balance_sats(),
                        wallet.available_balance_sats(),
                        wallet.activities(),
                        connected,
                    )
                }
            }
            #[cfg(not(feature = "live-spark-sdk"))]
            {
                (
                    wallet.balance_sats(),
                    wallet.available_balance_sats(),
                    wallet.activities(),
                    false,
                )
            }
        };

        let mut dto = build_wallet_snapshot(
            self.security.slot_backup_state(slot),
            balance_sats,
            available_balance_sats,
            &fiat_currency,
            sats_per_fiat_major_x100,
            rate_fetched_at_unix,
            now,
            &active_comm.name,
            active_comm.city_weather_code,
            activities,
        );
        dto.slot = slot;
        dto.platform_lnurl_domain = DEFAULT_PLATFORM_LNURL_DOMAIN.to_string();
        dto.bitcoin_network = self.active_bitcoin_network();
        dto.live_spark_enabled = cfg!(feature = "live-spark-sdk");
        dto.live_spark_connected = live_spark_connected;
        dto.fiat_display_suppressed_by_user = fiat_display_suppressed_by_user;
        dto.preferred_currency_override = prefs.preferred_currency;
        dto.quick_zap_default_sats = prefs.quick_zap_default_sats;
        dto.rate_history = history;
        dto.rate_delta_bps = rate_delta_bps;
        dto.has_shop_vault = self.security.has_loaded_shop_vault();
        dto.active_wallet_slot = prefs.active_wallet_slot;
        dto.wallet_backend_mode = queries::resolve_wallet_backend_mode(live_spark_connected);
        dto.live_lnurl_enabled = self.network.is_live_enabled();
        dto
    }

    /// Executes a typed FFI command and returns a structured result with canonical `ErrorCode`.
    pub fn execute_command(&self, cmd: RuntimeCommand, trace_id: &str) -> RuntimeCommandResponse {
        let outcome = match cmd {
            RuntimeCommand::ConfigureNativeStorage {
                mut storage_root_dir,
                mut db_path,
                master_storage_key_hex,
            } => {
                let outcome = self.configure_native_storage_inner(
                    &storage_root_dir,
                    &db_path,
                    &master_storage_key_hex,
                    trace_id,
                );
                storage_root_dir.zeroize();
                db_path.zeroize();
                drop(master_storage_key_hex);
                outcome
            }
            RuntimeCommand::RequestReceiveInvoice { amount_sats } => self
                .security
                .guard_wallet_receive(amount_sats, trace_id)
                .map(|()| format!("receive-allowed-{amount_sats}")),
            RuntimeCommand::RequestSendPayment { amount_sats } => self
                .security
                .guard_wallet_send(amount_sats, trace_id)
                .map(|()| format!("send-allowed-{amount_sats}")),
            RuntimeCommand::CreateReceiveInvoice { amount_sats, slot } => {
                self.create_receive_invoice_for_slot_inner(slot, amount_sats, trace_id)
            }
            RuntimeCommand::ExecuteSendPayment {
                idempotency_key,
                mut target,
                amount_sats,
                mut label,
                merchant_pubkey,
                mut confirmed_target_sha256,
                relay_payout_target_updated_at_unix,
                slot,
                confirmed_shop_wallet,
            } => {
                let outcome = self.execute_send_payment_inner(
                    slot,
                    confirmed_shop_wallet,
                    &idempotency_key,
                    &target,
                    amount_sats,
                    &label,
                    merchant_pubkey.as_deref(),
                    confirmed_target_sha256.as_deref(),
                    relay_payout_target_updated_at_unix,
                    trace_id,
                );
                target.zeroize();
                label.zeroize();
                if let Some(ref mut c) = confirmed_target_sha256 {
                    c.zeroize();
                }
                outcome
            }
            RuntimeCommand::SendNip57Zap {
                idempotency_key,
                slot,
                recipient_pubkey,
                mut recipient_lud16,
                amount_sats,
                scope,
                origin_scope,
                target_event_id,
                target_address,
                mut comment,
                is_restricted_channel,
                public_relays,
                mut confirmed_target_sha256,
                relay_payout_target_updated_at_unix,
            } => {
                let outcome = self.execute_send_nip57_zap(
                    &idempotency_key,
                    slot,
                    &recipient_pubkey,
                    &recipient_lud16,
                    amount_sats,
                    scope,
                    origin_scope,
                    target_event_id.as_deref(),
                    target_address.as_deref(),
                    &comment,
                    is_restricted_channel,
                    &public_relays,
                    confirmed_target_sha256.as_deref(),
                    relay_payout_target_updated_at_unix,
                    trace_id,
                );
                recipient_lud16.zeroize();
                comment.zeroize();
                if let Some(ref mut c) = confirmed_target_sha256 {
                    c.zeroize();
                }
                outcome
            }
            RuntimeCommand::ReconcilePendingPayment {
                idempotency_key,
                slot,
            } => self.reconcile_pending_payment_for_slot_inner(slot, &idempotency_key, trace_id),
            RuntimeCommand::UnlockSpendPin { pin } => {
                let res = self.security.unlock_spend_pin(pin.as_str(), trace_id);
                // SEC-M21-02 / QA-M21-02: durably persist incremented failed_pin_attempts & pin_locked_until
                // strictly BEFORE returning Err(PinLockedCooldown) (and persist reset on Ok)!
                if self.security.has_loaded_vault() {
                    if let Err(persist_err) =
                        self.persist_vault_slot_if_configured(ProfileSlot::Personal, trace_id)
                    {
                        if res.is_ok() {
                            return RuntimeCommandResponse::Err { error: persist_err };
                        }
                    }
                }
                res
            }
            RuntimeCommand::UnlockShopSpendPin { pin } => {
                self.unlock_shop_spend_pin(pin.as_str(), trace_id)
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
                )
                .and_then(|card| {
                    self.persist_vault_slot_if_configured(ProfileSlot::Personal, trace_id)?;
                    Ok(card)
                }),
            RuntimeCommand::PublishTownsquarePost {
                scope,
                channel_h,
                mut content,
                discount_percent,
                origin_scope,
                post_kind,
                author_slot,
                mut image_refs,
                mut linked_listing_id,
                discount_expires_at_unix,
                mut event_title,
                event_start_unix,
                mut event_location_label,
                pin_announcement,
                mut reply_to_post_id,
                mut reply_to_author_pubkey,
            } => {
                let outcome = self.publish_townsquare_post_inner(
                    PublishTownsquarePostParams {
                        scope,
                        channel_h: &channel_h,
                        content: &content,
                        discount_percent,
                        origin_scope,
                        post_kind: post_kind.as_deref(),
                        author_slot,
                        image_refs: &image_refs,
                        linked_listing_id: linked_listing_id.as_deref(),
                        discount_expires_at_unix,
                        event_title: event_title.as_deref(),
                        event_start_unix,
                        event_location_label: event_location_label.as_deref(),
                        pin_announcement,
                        reply_to_post_id: reply_to_post_id.as_deref(),
                        reply_to_author_pubkey: reply_to_author_pubkey.as_deref(),
                    },
                    trace_id,
                );
                content.zeroize();
                for img in &mut image_refs {
                    img.zeroize();
                }
                image_refs.clear();
                if let Some(ref mut v) = linked_listing_id {
                    v.zeroize();
                }
                if let Some(ref mut v) = event_title {
                    v.zeroize();
                }
                if let Some(ref mut v) = event_location_label {
                    v.zeroize();
                }
                if let Some(ref mut v) = reply_to_post_id {
                    v.zeroize();
                }
                if let Some(ref mut v) = reply_to_author_pubkey {
                    v.zeroize();
                }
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
            RuntimeCommand::ReserveLightningHandle { slot, mut handle } => {
                let outcome = self.reserve_lightning_handle_inner(slot, &handle, trace_id);
                handle.zeroize();
                outcome
            }
            RuntimeCommand::SetCustomByoLightningAddress { slot, mut lud16 } => {
                let outcome = self.set_custom_byo_lightning_address_inner(slot, &lud16, trace_id);
                lud16.zeroize();
                outcome
            }
            RuntimeCommand::ResetToCommunityLightningAddress { slot } => {
                self.reset_to_community_lightning_address_inner(slot, trace_id)
            }
            RuntimeCommand::PublishMarketListing {
                mut listing_id,
                slot,
                mut title,
                mut description,
                price_sats,
                mut price_amount_str,
                mut currency,
                mut category,
                mut discount_label,
                mut image_ref,
                mut image_refs,
                mut tags,
                stock_mode,
                fulfillment_mode,
                payment_preference,
                mut pickup_area,
            } => {
                let outcome = self.publish_market_listing_inner(
                    listing_id.as_deref(),
                    slot,
                    &title,
                    &description,
                    price_sats,
                    price_amount_str.as_deref(),
                    currency.as_deref(),
                    category.as_deref(),
                    discount_label.as_deref(),
                    image_ref.as_deref(),
                    &image_refs,
                    &tags,
                    stock_mode,
                    fulfillment_mode,
                    payment_preference,
                    pickup_area.as_deref(),
                    trace_id,
                );
                if let Some(ref mut v) = listing_id {
                    v.zeroize();
                }
                title.zeroize();
                description.zeroize();
                if let Some(ref mut v) = price_amount_str {
                    v.zeroize();
                }
                if let Some(ref mut v) = currency {
                    v.zeroize();
                }
                if let Some(ref mut v) = category {
                    v.zeroize();
                }
                if let Some(ref mut v) = discount_label {
                    v.zeroize();
                }
                if let Some(ref mut v) = image_ref {
                    v.zeroize();
                }
                for v in &mut image_refs {
                    v.zeroize();
                }
                image_refs.clear();
                for v in &mut tags {
                    v.zeroize();
                }
                tags.clear();
                if let Some(ref mut v) = pickup_area {
                    v.zeroize();
                }
                outcome
            }
            RuntimeCommand::UpdateMarketListingStatus {
                mut listing_id,
                status,
            } => {
                let outcome = self.update_market_listing_status_inner(&listing_id, status, trace_id);
                listing_id.zeroize();
                outcome
            }
            RuntimeCommand::RenewMarketListing { mut listing_id } => {
                let outcome = self.renew_market_listing_inner(&listing_id, trace_id);
                listing_id.zeroize();
                outcome
            }
            RuntimeCommand::DeleteMarketListing { mut listing_id } => {
                let outcome = self.delete_market_listing_inner(&listing_id, trace_id);
                listing_id.zeroize();
                outcome
            }
            RuntimeCommand::PublishProfileMetadata {
                slot,
                mut display_name,
                mut about,
                mut picture_url,
                mut banner_url,
                clear_picture,
                clear_banner,
                mut website,
                mut neighborhood_label,
                linked_shop_pubkey,
                linked_owner_pubkey,
            } => {
                let outcome = self.publish_profile_metadata_inner(
                    slot,
                    &display_name,
                    &about,
                    picture_url.as_deref(),
                    banner_url.as_deref(),
                    clear_picture,
                    clear_banner,
                    website.as_deref(),
                    neighborhood_label.as_deref(),
                    linked_shop_pubkey.as_deref(),
                    linked_owner_pubkey.as_deref(),
                    trace_id,
                );
                display_name.zeroize();
                about.zeroize();
                if let Some(ref mut v) = picture_url {
                    v.zeroize();
                }
                if let Some(ref mut v) = banner_url {
                    v.zeroize();
                }
                if let Some(ref mut v) = website {
                    v.zeroize();
                }
                if let Some(ref mut v) = neighborhood_label {
                    v.zeroize();
                }
                outcome
            }
            RuntimeCommand::JoinCommunityWithInvite {
                relay_url,
                mut invite_code,
            } => {
                let outcome =
                    self.join_community_with_invite_inner(&relay_url, &invite_code, trace_id);
                invite_code.zeroize();
                outcome
            }
            RuntimeCommand::SwitchActiveCommunity { community_id } => {
                self.switch_active_community_inner(&community_id, trace_id)
            }
            RuntimeCommand::SendPrivateDm {
                recipient_pubkey,
                mut content,
                protocol,
            } => {
                let outcome =
                    self.send_private_dm_inner(&recipient_pubkey, &content, &protocol, trace_id);
                content.zeroize();
                outcome
            }
            RuntimeCommand::SubmitConfidentialReport {
                category,
                mut target_ref,
            } => {
                let outcome =
                    self.submit_confidential_report_inner(&category, &target_ref, trace_id);
                target_ref.zeroize();
                outcome
            }
            RuntimeCommand::FetchCommunityNip11Preview { relay_url } => {
                self.fetch_community_nip11_preview_inner(&relay_url, trace_id)
            }
            RuntimeCommand::JoinCommunityLive {
                relay_url,
                invite_code,
                expected_blossom_url,
            } => self.join_community_live_inner(
                &relay_url,
                invite_code.as_ref(),
                expected_blossom_url.as_deref(),
                trace_id,
            ),
            RuntimeCommand::SyncActiveCommunity {
                include_public_international,
                flush_outbox_first,
            } => self.sync_active_community_inner(
                include_public_international,
                flush_outbox_first,
                trace_id,
            ),
            RuntimeCommand::FlushOutbox => self.flush_outbox_inner(trace_id),
            RuntimeCommand::QuerySyncStatus => self.query_sync_status_inner(trace_id),
            RuntimeCommand::QueryPublicRelays => self.query_public_relays_inner(trace_id),
            RuntimeCommand::ConfigurePublicRelays { public_relays } => {
                self.configure_public_relays_inner(public_relays, trace_id)
            }
            RuntimeCommand::UploadBlossomImageFile {
                staged_file_path,
                mime,
                storage_class,
            } => self.upload_blossom_image_file_inner(
                &staged_file_path,
                &mime,
                storage_class,
                trace_id,
            ),
            RuntimeCommand::FetchBlossomImageFile {
                sha256,
                storage_class,
                blossom_url,
            } => self.fetch_blossom_image_file_inner(
                &sha256,
                storage_class,
                blossom_url.as_deref(),
                trace_id,
            ),
            RuntimeCommand::SetActiveWalletSlot { slot } => {
                self.set_active_wallet_slot_inner(slot, trace_id)
            }
            RuntimeCommand::QueryWalletSlotSnapshot { slot } => {
                self.query_wallet_slot_snapshot_inner(slot, trace_id)
            }
            RuntimeCommand::QueryHomeTiles => self.query_home_tiles_inner(trace_id),
            RuntimeCommand::RefreshFiatRates => self.refresh_fiat_rates_inner(trace_id),
            RuntimeCommand::ConfigureFiatPreferences { preferred_currency } => {
                self.configure_fiat_preferences_inner(preferred_currency.as_deref(), trace_id)
            }
            RuntimeCommand::ConfigureQuickZapDefault { amount_sats } => {
                self.configure_quick_zap_default_inner(amount_sats, trace_id)
            }
            RuntimeCommand::ClassifyPaymentTarget { mut target } => {
                let outcome = self.classify_payment_target_inner(&target, trace_id);
                target.zeroize();
                outcome
            }
            RuntimeCommand::CreateReceiveAddress { slot, rail } => {
                self.create_receive_address_inner(slot, &rail, trace_id)
            }
            RuntimeCommand::ClaimCommunityLnurlAlias {
                slot,
                mut handle,
                set_active,
            } => {
                let outcome =
                    self.claim_community_lnurl_alias_inner(slot, &handle, set_active, trace_id);
                handle.zeroize();
                outcome
            }
            RuntimeCommand::SelectActiveLightningAddress { slot, source } => {
                self.select_active_lightning_address_inner(slot, source, trace_id)
            }
            RuntimeCommand::FormatEscposReceipt { receipt } => {
                self.format_escpos_receipt_inner(&receipt, trace_id)
            }
            RuntimeCommand::DrainReceivedZapReceipts { slot } => {
                self.drain_received_zap_receipts_inner(slot, trace_id)
            }
            RuntimeCommand::QueryClassroomOverview { caller_roles } => {
                self.query_classroom_overview_inner(caller_roles, trace_id)
            }
            RuntimeCommand::CompleteClassroomLesson {
                course_id,
                lesson_id,
                mut quiz_answers,
                educator_pubkeys,
            } => {
                let outcome = self.complete_classroom_lesson_inner(
                    &course_id,
                    &lesson_id,
                    &quiz_answers,
                    &educator_pubkeys,
                    trace_id,
                );
                for v in quiz_answers.values_mut() {
                    v.zeroize();
                }
                quiz_answers.clear();
                outcome
            }
            RuntimeCommand::SubmitClassroomHomework {
                course_id,
                lesson_id,
                mut message_plain_text,
                mut attachment_sha256,
                educator_pubkeys,
            } => {
                let outcome = self.submit_classroom_homework_inner(
                    &course_id,
                    &lesson_id,
                    &message_plain_text,
                    attachment_sha256.as_deref(),
                    &educator_pubkeys,
                    trace_id,
                );
                message_plain_text.zeroize();
                if let Some(ref mut v) = attachment_sha256 {
                    v.zeroize();
                }
                outcome
            }
            RuntimeCommand::ToggleCourseOfflineSaved {
                course_id,
                saved_offline,
            } => self.toggle_course_offline_saved_inner(&course_id, saved_offline, trace_id),
            RuntimeCommand::ToggleCertificateOnProfile {
                certificate_id,
                show_on_profile,
            } => self.toggle_certificate_on_profile_inner(
                &certificate_id,
                show_on_profile,
                trace_id,
            ),
            RuntimeCommand::RepostTownsquarePost {
                scope,
                mut post_id,
                origin_scope,
            } => {
                let outcome =
                    self.repost_townsquare_post_inner(scope, &post_id, origin_scope, trace_id);
                post_id.zeroize();
                outcome
            }
            RuntimeCommand::ToggleLikeTownsquarePost { scope, mut post_id } => {
                let outcome = self.toggle_like_townsquare_post_inner(scope, &post_id, trace_id);
                post_id.zeroize();
                outcome
            }
            RuntimeCommand::ConfigureInternationalMedia {
                mut public_blossom_server_url,
                show_international_images,
            } => {
                let outcome = self.configure_international_media_inner(
                    public_blossom_server_url.as_deref(),
                    show_international_images,
                    trace_id,
                );
                if let Some(ref mut u) = public_blossom_server_url {
                    u.zeroize();
                }
                outcome
            }
            RuntimeCommand::UploadPublicBlossomImageFile {
                mut staged_file_path,
                mime,
            } => {
                let outcome =
                    self.upload_public_blossom_image_file_inner(&staged_file_path, &mime, trace_id);
                staged_file_path.zeroize();
                outcome
            }
            RuntimeCommand::RsvpTownsquareEvent {
                mut event_post_id,
                status,
            } => {
                let outcome = self.rsvp_townsquare_event_inner(&event_post_id, &status, trace_id);
                event_post_id.zeroize();
                outcome
            }
            RuntimeCommand::ToggleSaveTownsquarePost { mut post_id, saved } => {
                let outcome = self.toggle_save_townsquare_post_inner(&post_id, saved, trace_id);
                post_id.zeroize();
                outcome
            }
            RuntimeCommand::DeleteTownsquarePost { mut post_id, scope } => {
                let outcome = self.delete_townsquare_post_inner(&post_id, scope, trace_id);
                post_id.zeroize();
                outcome
            }
            RuntimeCommand::ModerateTownsquarePost {
                mut post_id,
                action,
                mut reason,
            } => {
                let outcome = self.moderate_townsquare_post_inner(
                    &post_id,
                    &action,
                    reason.as_deref(),
                    trace_id,
                );
                post_id.zeroize();
                if let Some(ref mut r) = reason {
                    r.zeroize();
                }
                outcome
            }
            RuntimeCommand::ToggleMutePubkey { mut pubkey, muted } => {
                let outcome = self.toggle_mute_pubkey_inner(&pubkey, muted, trace_id);
                pubkey.zeroize();
                outcome
            }
            RuntimeCommand::LoadTownsquareState => self.load_townsquare_state_inner(trace_id),
            RuntimeCommand::LoadChatGroups => self.load_chat_groups_inner(trace_id),
            RuntimeCommand::CreateChatGroup {
                mut name,
                kind,
                visibility,
                mut description,
                mut member_pubkeys,
                mut slug,
            } => {
                let outcome = self.create_chat_group_inner(
                    &name,
                    &kind,
                    visibility.as_deref(),
                    description.as_deref(),
                    &member_pubkeys,
                    slug.as_deref(),
                    trace_id,
                );
                name.zeroize();
                if let Some(ref mut d) = description {
                    d.zeroize();
                }
                for pk in &mut member_pubkeys {
                    pk.zeroize();
                }
                member_pubkeys.clear();
                if let Some(ref mut s) = slug {
                    s.zeroize();
                }
                outcome
            }
            RuntimeCommand::JoinOrLeaveChatGroup { mut group_id, join } => {
                let outcome = self.join_or_leave_chat_group_inner(&group_id, join, trace_id);
                group_id.zeroize();
                outcome
            }
            RuntimeCommand::SendGroupChatMessage {
                mut group_id,
                mut content,
            } => {
                let outcome = self.send_group_chat_message_inner(&group_id, &content, trace_id);
                group_id.zeroize();
                content.zeroize();
                outcome
            }
            RuntimeCommand::LoadGroupChatMessages { mut group_id } => {
                let outcome = self.load_group_chat_messages_inner(&group_id, trace_id);
                group_id.zeroize();
                outcome
            }
            RuntimeCommand::ArchiveChatGroup {
                mut group_id,
                mut reason,
            } => {
                let outcome = self.archive_chat_group_inner(&group_id, &reason, trace_id);
                group_id.zeroize();
                reason.zeroize();
                outcome
            }
            RuntimeCommand::MarkChatRead {
                mut thread_id,
                read_at_unix,
            } => {
                let outcome = self.mark_chat_read_inner(&thread_id, read_at_unix, trace_id);
                thread_id.zeroize();
                outcome
            }
            RuntimeCommand::LoadWorkshopTools => self.load_workshop_tools_inner(trace_id),
            RuntimeCommand::IssuePhysicalQrInvite => self.issue_physical_qr_invite_inner(trace_id),
            RuntimeCommand::AskLocalAiHelper { mut prompt } => {
                let outcome = self.ask_local_ai_helper_inner(&prompt, trace_id);
                prompt.zeroize();
                outcome
            }
            RuntimeCommand::LoadSettingsPreferences => {
                self.load_settings_preferences_inner(trace_id)
            }
            RuntimeCommand::UpdateSettingsPreferences {
                notifications_enabled,
                notify_chats,
                notify_payments,
                notify_announcements,
                notify_market,
                notify_classroom,
                hide_lockscreen_preview,
                quiet_hours_enabled,
                quiet_start_hour,
                quiet_end_hour,
                auto_lock_seconds,
                language_code,
                show_dock_labels,
            } => self.update_settings_preferences_inner(
                UpdateSettingsPreferencesParams {
                    notifications_enabled,
                    notify_chats,
                    notify_payments,
                    notify_announcements,
                    notify_market,
                    notify_classroom,
                    hide_lockscreen_preview,
                    quiet_hours_enabled,
                    quiet_start_hour,
                    quiet_end_hour,
                    auto_lock_seconds,
                    language_code,
                    show_dock_labels,
                },
                trace_id,
            ),
            RuntimeCommand::ChangeSpendPin {
                current_pin,
                new_pin,
                slot,
            } => self.change_spend_pin_inner(
                current_pin.as_str(),
                new_pin.as_str(),
                slot,
                trace_id,
            ),
            RuntimeCommand::LeaveActiveCommunity => self.leave_active_community_inner(trace_id),
            RuntimeCommand::ResetDeviceToOnboarding {
                confirm_backup_acknowledged,
                mut confirm_wipe_phrase,
                mut spend_pin,
            } => {
                let outcome = self.reset_device_to_onboarding_inner(
                    confirm_backup_acknowledged,
                    &confirm_wipe_phrase,
                    spend_pin.as_ref().map(RedactedPin::as_str),
                    trace_id,
                );
                confirm_wipe_phrase.zeroize();
                if let Some(ref mut pin) = spend_pin {
                    pin.zeroize();
                }
                outcome
            }
            RuntimeCommand::BuildSafeDiagnostics {
                app_version,
                platform,
                last_trace_id,
            } => self.build_safe_diagnostics_inner(
                app_version.as_deref(),
                platform.as_deref(),
                last_trace_id.as_deref(),
                trace_id,
            ),
            RuntimeCommand::ImportSovereignAccount {
                mut spend_pin,
                mut nostr_key,
                mut nostr_passphrase,
                mut wallet_mnemonic,
            } => {
                let outcome = self.import_sovereign_account_inner(
                    spend_pin.as_str(),
                    nostr_key.as_str(),
                    nostr_passphrase.as_ref().map(RedactedSecretString::as_str),
                    wallet_mnemonic.as_ref().map(RedactedSecretString::as_str),
                    trace_id,
                );
                spend_pin.zeroize();
                nostr_key.zeroize();
                if let Some(ref mut p) = nostr_passphrase {
                    p.zeroize();
                }
                if let Some(ref mut m) = wallet_mnemonic {
                    m.zeroize();
                }
                outcome
            }
            RuntimeCommand::QueryTownsquareFeed { scope } => {
                self.query_townsquare_feed_inner(scope, trace_id)
            }
            RuntimeCommand::QueryProfileByPubkey { mut pubkey, scope } => {
                let outcome = self.query_profile_by_pubkey_inner(&pubkey, scope, trace_id);
                pubkey.zeroize();
                outcome
            }
            RuntimeCommand::QueryReceivedConfidentialReports => {
                self.query_received_confidential_reports_inner(trace_id)
            }
            RuntimeCommand::FetchMapMerchants => self.fetch_map_merchants_inner(trace_id),
            RuntimeCommand::QueryCachedMapMerchants => {
                self.query_cached_map_merchants_inner(trace_id)
            }
            RuntimeCommand::ToggleFollowPubkey { mut pubkey } => {
                let outcome = self.toggle_follow_pubkey_inner(&pubkey, trace_id);
                pubkey.zeroize();
                outcome
            }
            RuntimeCommand::QueryFollowedPubkeys => self.query_followed_pubkeys_inner(trace_id),
            RuntimeCommand::AddWalletContact {
                mut display_name,
                mut lud16,
                mut role_badge,
                mut pubkey,
            } => {
                let outcome = self.add_wallet_contact_inner(
                    &display_name,
                    &lud16,
                    role_badge.as_deref(),
                    pubkey.as_deref(),
                    trace_id,
                );
                display_name.zeroize();
                lud16.zeroize();
                if let Some(ref mut rb) = role_badge {
                    rb.zeroize();
                }
                if let Some(ref mut pk) = pubkey {
                    pk.zeroize();
                }
                outcome
            }
            RuntimeCommand::RemoveWalletContact { mut contact_id } => {
                let outcome = self.remove_wallet_contact_inner(&contact_id, trace_id);
                contact_id.zeroize();
                outcome
            }
            RuntimeCommand::QueryWalletContacts => self.query_wallet_contacts_inner(trace_id),
            RuntimeCommand::ConfigureSparkApiKey { api_key } => {
                self.configure_spark_api_key_inner(&api_key, trace_id)
            }
            RuntimeCommand::LockAndWipeSession => {
                self.wipe_all_volatile_state();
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

    fn put_community_handle_if_live(
        &self,
        active_comm: &CommunityStateDto,
        slot: ProfileSlot,
        norm_handle: &str,
        target_status: &str,
        trace_id: &str,
    ) -> Result<Option<HandlePutWireResponse>, DomainError> {
        if !self.network.is_live_enabled() || active_comm.relay_url.is_empty() {
            return Ok(None);
        }
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let (canonical_wss, relay_host) =
            validate_relay_origin_for_https(&active_comm.relay_url, trace_id)?;
        let slot_str = match slot {
            ProfileSlot::Personal => "personal",
            ProfileSlot::Shop => "shop",
        };
        let body = build_handle_put_request_body(norm_handle, target_status);
        let body_sha = sha256_hex(body.as_bytes());
        let handle_url = format!("https://{relay_host}/api/v1/handles/{slot_str}");
        let auth_json =
            self.sign_nip98_http_auth_json("PUT", &handle_url, Some(&body_sha), false, trace_id)?;

        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let wss_owned = canonical_wss;
        let slot_owned = slot_str.to_string();
        let handle_owned = norm_handle.to_string();
        let status_owned = target_status.to_string();
        let tid = trace_id.to_string();
        let wire_resp = self.run_async(trace_id, async move {
            net.put_community_handle(
                &wss_owned,
                &slot_owned,
                &handle_owned,
                &status_owned,
                &auth_json,
                cancel_rx,
                &tid,
            )
            .await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;
        Ok(Some(wire_resp))
    }

    /// Enqueues an updated signed `kind:0` profile metadata event carrying the newly active `lud16` /
    /// `nip05` so peers on the active community relay immediately see the new Lightning Address.
    fn enqueue_updated_kind0_for_slot(
        &self,
        slot: ProfileSlot,
        active_comm: &CommunityStateDto,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if active_comm.relay_url.is_empty() {
            return Ok(());
        }
        let caller_pk = self.security.loaded_slot_vault_pubkey(slot, trace_id)?;
        let mut meta = self
            .profiles
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .by_slot
            .get(&slot)
            .map(|(m, _)| m.clone())
            .unwrap_or_default();

        if meta.name.trim().is_empty() {
            meta.name = format!("member_{}", &caller_pk[..8]);
        }
        if meta.display_name.trim().is_empty() {
            meta.display_name = meta.name.clone();
        }
        let active_blossom_host = (!active_comm.blossom_url.is_empty())
            .then(|| {
                validate_public_https_url(&active_comm.blossom_url, trace_id)
                    .ok()
                    .map(|(h, _)| h)
            })
            .flatten();
        let keep_compatible = |existing: Option<String>| -> Option<String> {
            let url = existing?;
            match active_blossom_host.as_deref() {
                Some(blossom_host) => validate_public_https_url(&url, trace_id)
                    .ok()
                    .filter(|(h, _)| h == blossom_host)
                    .map(|_| url),
                None => Some(url),
            }
        };
        meta.picture = keep_compatible(meta.picture);
        meta.banner = keep_compatible(meta.banner);
        if slot == ProfileSlot::Personal {
            meta.linked_owner_pubkey = None;
        } else {
            meta.linked_shop_pubkey = None;
        }

        validate_profile_metadata(
            &meta,
            RelayScope::LocalCommunity,
            (!active_comm.blossom_url.is_empty()).then_some(active_comm.blossom_url.as_str()),
            trace_id,
        )?;

        let mut content_val = serde_json::to_value(&meta).map_err(|_| {
            DomainError::new(ErrorCode::ProfileMetadataInvalid, "app-runtime", trace_id)
        })?;
        let mut tags = vec![vec!["-".to_string()]];
        if slot == ProfileSlot::Shop {
            tags.push(vec!["kijiji_slot".to_string(), "shop".to_string()]);
            if let Some(obj) = content_val.as_object_mut() {
                obj.insert(
                    "kijiji_slot".to_string(),
                    serde_json::Value::String("shop".to_string()),
                );
                obj.insert("is_shop_profile".to_string(), serde_json::Value::Bool(true));
                if !obj.contains_key("linked_owner_pubkey") {
                    if let Ok(owner_pk) = self.security.loaded_vault_pubkey(trace_id) {
                        if owner_pk != caller_pk {
                            obj.insert(
                                "linked_owner_pubkey".to_string(),
                                serde_json::Value::String(owner_pk),
                            );
                        }
                    }
                }
            }
        }
        let content_json = serde_json::to_string(&content_val).map_err(|_| {
            DomainError::new(ErrorCode::ProfileMetadataInvalid, "app-runtime", trace_id)
        })?;
        let envelope = self.security.sign_and_validate_egress_event_for_slot(
            slot,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &[],
            0,
            tags,
            content_json,
            self.entropy.as_ref(),
            trace_id,
        )?;

        {
            let mut p_guard = self.profiles.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            p_guard
                .by_slot
                .insert(slot, (meta, Some(envelope.clone())));
        }
        let _ = self.enqueue_signed_event_to_outbox(
            RelayScope::LocalCommunity,
            &active_comm.relay_url,
            envelope.clone(),
            trace_id,
        )?;
        self.record_and_persist_local_event_cache(&envelope, trace_id)?;
        self.persist_profiles_state_if_configured(trace_id)?;
        Ok(())
    }

    /// Strictly validates a `PUT /api/v1/handles/{slot}` response against local security invariants
    /// (`SEC-SC-01`, Decision A2 / `NEG-09`):
    /// 1. `wire.handle_normalized` MUST match requested `norm_handle` (case-insensitive).
    /// 2. `wire.lnurl_domain` MUST be pinned strictly to `{active_comm.lnurl_domain (if valid public FQDN), DEFAULT_PLATFORM_LNURL_DOMAIN}`.
    /// 3. Remote relay can NEVER upgrade local `LockedUnbacked` custody state to `Active`.
    fn validate_pinned_handle_put_response(
        wire: &HandlePutWireResponse,
        norm_handle: &str,
        active_comm: &CommunityStateDto,
        local_backup_state: WalletBackupState,
        trace_id: &str,
    ) -> Result<(String, CommunityLnurlMode, WalletBackupState), DomainError> {
        if !wire.handle_normalized.eq_ignore_ascii_case(norm_handle) {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "app-runtime",
                trace_id,
            )
            .with_detail(
                "relay handle PUT response handle_normalized did not match requested handle",
            ));
        }
        let wire_dom = wire.lnurl_domain.trim().to_ascii_lowercase();
        let active_comm_dom = active_comm.lnurl_domain.trim().to_ascii_lowercase();
        let matches_platform = wire_dom.eq_ignore_ascii_case(DEFAULT_PLATFORM_LNURL_DOMAIN);
        let matches_active_comm =
            is_valid_public_fqdn(&active_comm_dom) && wire_dom == active_comm_dom;
        if !is_valid_public_fqdn(&wire_dom) || (!matches_platform && !matches_active_comm) {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "app-runtime",
                trace_id,
            )
            .with_detail("relay handle PUT response returned unpinned lnurl_domain"));
        }
        if local_backup_state != WalletBackupState::Active && wire.status == "active" {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "app-runtime",
                trace_id,
            )
            .with_detail(
                "remote relay attempted to activate handle while local wallet backup is LockedUnbacked",
            ));
        }
        let effective_mode = if matches_platform {
            CommunityLnurlMode::SharedFallbackDomain
        } else {
            active_comm.address_rail_mode
        };
        let effective_backup_state =
            if local_backup_state == WalletBackupState::Active && wire.status == "active" {
                WalletBackupState::Active
            } else {
                WalletBackupState::LockedUnbacked
            };
        Ok((wire_dom, effective_mode, effective_backup_state))
    }

    fn reserve_lightning_handle_inner(
        &self,
        slot: ProfileSlot,
        handle: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.security.guard_native_loaded_vault(trace_id)?;
        if slot == ProfileSlot::Shop && !self.security.has_loaded_shop_vault() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Shop vault must be provisioned before reserving or renaming a Shop handle"));
        }
        let backup_state = self.security.slot_backup_state(slot);
        if slot == ProfileSlot::Shop && backup_state == WalletBackupState::Active {
            self.security
                .guard_slot_spend_pin(ProfileSlot::Shop, trace_id)?;
        }
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        let norm_handle = normalize_and_validate_handle(handle, trace_id)?;
        let target_status = if backup_state == WalletBackupState::Active {
            "active"
        } else {
            "reserved_pending_backup"
        };

        // When live network transport is active and a community relay is joined, register with the
        // authoritative `PUT /api/v1/handles/{slot}` endpoint first and fail closed on rejection
        // or SEC-SC-01 handle/domain/backup-state spoofing BEFORE mutating any local state!
        let wire_resp = self.put_community_handle_if_live(
            &active_comm,
            slot,
            &norm_handle,
            target_status,
            trace_id,
        )?;

        let (effective_handle, effective_domain, effective_mode, effective_backup_state) =
            if let Some(ref wire) = wire_resp {
                let (dom, mode, b_state) = Self::validate_pinned_handle_put_response(
                    wire,
                    &norm_handle,
                    &active_comm,
                    backup_state,
                    trace_id,
                )?;
                (norm_handle, dom, mode, b_state)
            } else {
                // ADR-0006 §8 Amendment 1 (`ARCH-M2S3-001` §1.4): offline/no-community path provisions
                // the permanent Kijiji platform address (`<handle>@<DEFAULT_PLATFORM_LNURL_DOMAIN>`).
                (
                    norm_handle,
                    DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
                    CommunityLnurlMode::SharedFallbackDomain,
                    backup_state,
                )
            };

        let now = self.security.now_unix();
        let rec = self
            .wallet_for_slot(slot)
            .reserve_lightning_handle(
                slot,
                &effective_handle,
                &effective_domain,
                effective_mode,
                now,
                effective_backup_state,
                trace_id,
            )
            .map_err(|e| stamp_trace(e, trace_id))?;

        let active_lud16 = if rec.state == LightningAddressState::ActiveSparkBound {
            Some(rec.lud16.clone())
        } else {
            None
        };

        if let Ok(mut p_guard) = self.profiles.lock() {
            let entry = p_guard.by_slot.entry(slot).or_default();
            entry.0.name = rec.handle.clone();
            entry.0.lud16 = active_lud16.clone();
            entry.0.nip05 = active_lud16.clone();
        }
        self.persist_profiles_state_if_configured(trace_id)?;

        // When live transport is enabled and the handle is Active on a joined community relay,
        // enqueue an updated signed `kind:0` profile event so peers immediately see `lud16`/`nip05`.
        if self.network.is_live_enabled()
            && rec.state == LightningAddressState::ActiveSparkBound
            && !active_comm.relay_url.is_empty()
        {
            self.enqueue_updated_kind0_for_slot(slot, &active_comm, trace_id)?;
        }

        let payload = serde_json::json!({
            "slot": rec.slot,
            "handle": rec.handle,
            "domain": rec.domain,
            "lud16": rec.lud16,
            "active_lud16": active_lud16,
            "state": rec.state,
            "address_rail_mode": rec.address_rail_mode,
        });
        serde_json::to_string(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    fn set_custom_byo_lightning_address_inner(
        &self,
        slot: ProfileSlot,
        lud16: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.security.guard_native_loaded_vault(trace_id)?;
        if slot == ProfileSlot::Shop && !self.security.has_loaded_shop_vault() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Shop vault must be provisioned before mutating Shop BYO Lightning address"));
        }
        let backup_state = self.security.slot_backup_state(slot);
        if backup_state != WalletBackupState::Active {
            return Err(DomainError::new(
                ErrorCode::WalletBackupRequired,
                "app-runtime",
                trace_id,
            ));
        }
        if slot == ProfileSlot::Shop {
            self.security
                .guard_slot_spend_pin(ProfileSlot::Shop, trace_id)?;
        }
        let now = self.security.now_unix();
        let rec = self
            .wallet_for_slot(slot)
            .set_byo_lightning_address(slot, lud16, backup_state, now, trace_id)
            .map_err(|e| stamp_trace(e, trace_id))?;

        if let Ok(mut p_guard) = self.profiles.lock() {
            let entry = p_guard.by_slot.entry(slot).or_default();
            entry.0.lud16 = Some(rec.lud16.clone());
        }

        let payload = serde_json::json!({
            "slot": rec.slot,
            "handle": rec.handle,
            "domain": rec.domain,
            "lud16": rec.lud16,
            "state": rec.state,
            "address_rail_mode": rec.address_rail_mode,
            "payout_target_changed_at_unix": rec.payout_target_changed_at_unix,
            "payout_target_changed_recently": rec.payout_target_changed_at_unix.is_some(),
        });
        serde_json::to_string(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    fn reset_to_community_lightning_address_inner(
        &self,
        slot: ProfileSlot,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.security.guard_native_loaded_vault(trace_id)?;
        if slot == ProfileSlot::Shop && !self.security.has_loaded_shop_vault() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail(
                "Shop vault must be provisioned before reverting Shop Lightning address",
            ));
        }
        let backup_state = self.security.slot_backup_state(slot);
        if backup_state != WalletBackupState::Active {
            return Err(DomainError::new(
                ErrorCode::WalletBackupRequired,
                "app-runtime",
                trace_id,
            ));
        }
        if slot == ProfileSlot::Shop {
            self.security
                .guard_slot_spend_pin(ProfileSlot::Shop, trace_id)?;
        }
        let now = self.security.now_unix();
        let rec = self
            .wallet_for_slot(slot)
            .reset_to_community_lightning_address(
                slot,
                DEFAULT_PLATFORM_LNURL_DOMAIN,
                CommunityLnurlMode::SharedFallbackDomain,
                backup_state,
                now,
                trace_id,
            )
            .map_err(|e| stamp_trace(e, trace_id))?;

        let (handle_opt, lud16_opt) = if rec.state == LightningAddressState::ActiveSparkBound {
            (Some(rec.handle.clone()), Some(rec.lud16.clone()))
        } else {
            (None, None)
        };

        if let Ok(mut p_guard) = self.profiles.lock() {
            let entry = p_guard.by_slot.entry(slot).or_default();
            if let Some(ref h) = handle_opt {
                entry.0.name = h.clone();
            }
            entry.0.lud16 = lud16_opt.clone();
            entry.0.nip05 = lud16_opt.clone();
        }

        let payload = serde_json::json!({
            "slot": rec.slot,
            "handle": handle_opt,
            "domain": rec.domain,
            "lud16": lud16_opt,
            "state": rec.state,
            "address_rail_mode": rec.address_rail_mode,
            "payout_target_changed_at_unix": rec.payout_target_changed_at_unix,
            "payout_target_changed_recently": rec.payout_target_changed_at_unix.is_some(),
        });
        serde_json::to_string(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_market_listing_inner(
        &self,
        listing_id: Option<&str>,
        slot: Option<ProfileSlot>,
        title: &str,
        description: &str,
        price_sats: u64,
        price_amount_str: Option<&str>,
        currency: Option<&str>,
        category: Option<&str>,
        discount_label: Option<&str>,
        image_ref: Option<&str>,
        image_refs: &[String],
        tags: &[String],
        stock_mode: Option<MarketStockMode>,
        fulfillment_mode: Option<MarketFulfillmentMode>,
        payment_preference: Option<MarketPaymentPreference>,
        pickup_area: Option<&str>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let (effective_slot, listing_type) = match slot {
            Some(ProfileSlot::Shop) => {
                if !self.security.has_loaded_shop_vault() {
                    return Err(DomainError::new(
                        ErrorCode::KeystoreUnavailable,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail(
                        "Shop vault is not provisioned; refusing Personal nsec fallback",
                    ));
                }
                (ProfileSlot::Shop, ListingType::VerifiedMerchant)
            }
            Some(ProfileSlot::Personal) | None => (ProfileSlot::Personal, ListingType::MemberP2p),
        };
        let author_pubkey = self
            .security
            .loaded_slot_vault_pubkey(effective_slot, trace_id)?;

        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();

        let custom_categories = active_community_custom_categories(&active_comm);
        let raw_category = category.ok_or_else(|| {
            DomainError::new(
                ErrorCode::MarketplaceListingTypeInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("kind:30402 market listing requires a non-empty valid category")
        })?;
        let validated_category =
            validate_market_category_with_allowlist(raw_category, custom_categories, trace_id)?;

        let resolved_listing_id = match listing_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => raw.to_ascii_lowercase(),
            None => {
                let rand_bytes = self.entropy.random_32_bytes();
                format!("lst_{}", hex::encode(&rand_bytes[..8]))
            }
        };

        // C2 Edit Preservation: when updating an existing owned listing in the active community,
        // preserve existing photos when caller passes empty image_refs/image_ref, and preserve
        // existing status & MemberP2p expiry (only RenewMarketListing / UpdateMarketListingStatus mutate them).
        let existing_owned = self
            .market_listings
            .lock()
            .ok()
            .and_then(|guard| {
                guard
                    .iter()
                    .find(|item| {
                        item.community_id == active_comm.community_id
                            && item.author_pubkey == author_pubkey
                            && item.listing_id == resolved_listing_id
                    })
                    .cloned()
            });
        let caller_omitted_images = image_refs.iter().all(|s| s.trim().is_empty())
            && image_ref.map(str::trim).unwrap_or("").is_empty();
        let (effective_image_ref, effective_image_refs) =
            if caller_omitted_images {
                match existing_owned.as_ref() {
                    Some(prev) => (prev.image_ref.clone(), prev.image_refs.clone()),
                    None => (None, Vec::new()),
                }
            } else {
                (image_ref.map(ToString::to_string), image_refs.to_vec())
            };
        let preserved_status = existing_owned
            .as_ref()
            .map(|prev| prev.status)
            .unwrap_or(MarketListingStatus::Available);
        let preserved_expires_at = match listing_type {
            ListingType::MemberP2p => existing_owned.as_ref().and_then(|prev| prev.expires_at_unix),
            ListingType::VerifiedMerchant | ListingType::VerifiedMerchantDiscount => None,
        };

        let input = MarketListing30402Input {
            listing_id: resolved_listing_id,
            listing_type,
            title: title.to_string(),
            description: description.to_string(),
            price_sats,
            price_amount_str: price_amount_str
                .map(ToString::to_string)
                .unwrap_or_else(|| price_sats.to_string()),
            currency: currency
                .map(ToString::to_string)
                .unwrap_or_else(|| "SAT".to_string()),
            category: Some(validated_category),
            discount_label: discount_label.map(ToString::to_string),
            image_ref: effective_image_ref,
            image_refs: effective_image_refs,
            tags: tags.to_vec(),
            stock_mode: stock_mode.unwrap_or_default(),
            fulfillment_mode: fulfillment_mode.unwrap_or_default(),
            payment_preference: payment_preference.unwrap_or_default(),
            status: preserved_status,
            pickup_area: pickup_area.map(ToString::to_string),
            expires_at_unix: preserved_expires_at,
        };

        let now = self.security.now_unix();
        let (candidate, parsed) = build_market_listing_30402_event_with_categories(
            &input,
            &author_pubkey,
            now,
            Some(active_comm.p2p_listing_expiry_days),
            Some(&active_comm.blossom_url),
            custom_categories,
            trace_id,
        )?;

        let envelope = self.security.sign_and_validate_egress_event_for_slot(
            effective_slot,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &[],
            30402,
            candidate.tags,
            candidate.content,
            self.entropy.as_ref(),
            trace_id,
        )?;

        let active_relay_url = active_comm.relay_url.clone();
        let dto = MarketListingDto {
            id: envelope.id.clone(),
            listing_id: parsed.listing_id,
            author_pubkey: envelope.pubkey.clone(),
            author_slot: effective_slot,
            community_id: active_comm.community_id,
            listing_type: parsed.listing_type,
            title: parsed.title,
            description: parsed.description,
            price_sats: parsed.price_sats,
            price_amount_str: parsed.price_amount_str,
            currency: parsed.currency,
            category: parsed.category,
            discount_label: parsed.discount_label,
            image_ref: parsed.image_ref,
            image_refs: parsed.image_refs,
            tags: parsed.tags,
            stock_mode: parsed.stock_mode,
            fulfillment_mode: parsed.fulfillment_mode,
            payment_preference: parsed.payment_preference,
            status: parsed.status,
            pickup_area: parsed.pickup_area,
            expires_at_unix: parsed.expires_at_unix,
            created_at_unix: envelope.created_at,
            event: envelope.clone(),
        };

        let _ = self.enqueue_signed_event_to_outbox(
            RelayScope::LocalCommunity,
            &active_relay_url,
            envelope,
            trace_id,
        )?;

        self.upsert_local_market_listing(dto.clone(), trace_id)?;
        self.record_and_persist_local_event_cache(&dto.event, trace_id)?;

        serde_json::to_string(&dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode MarketListingDto JSON")
        })
    }

    fn upsert_local_market_listing(
        &self,
        dto: MarketListingDto,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let mut guard = self.market_listings.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;
        let mut idx = 0;
        while idx < guard.len() {
            if guard[idx].community_id == dto.community_id
                && guard[idx].author_pubkey == dto.author_pubkey
                && guard[idx].listing_id == dto.listing_id
            {
                let mut old = guard.remove(idx);
                zeroize_market_listing(&mut old);
            } else {
                idx += 1;
            }
        }
        while guard.len() >= MAX_MARKET_LISTINGS_CACHE {
            let mut evicted = guard.remove(0);
            zeroize_market_listing(&mut evicted);
        }
        guard.push(dto);
        Ok(())
    }

    fn find_owned_market_listing(
        &self,
        listing_id: &str,
        active_community_id: &str,
        trace_id: &str,
    ) -> Result<(MarketListingDto, ProfileSlot), DomainError> {
        let norm_id = listing_id.trim().to_ascii_lowercase();
        if norm_id.is_empty() {
            return Err(DomainError::new(
                ErrorCode::MarketplaceListingTypeInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("listing_id must not be empty"));
        }
        let personal_pk = self
            .security
            .loaded_slot_vault_pubkey(ProfileSlot::Personal, trace_id)
            .ok();
        let shop_pk = self
            .security
            .loaded_slot_vault_pubkey(ProfileSlot::Shop, trace_id)
            .ok();
        if personal_pk.is_none() && shop_pk.is_none() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("no vault loaded to verify market listing ownership"));
        }

        let guard = self.market_listings.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;
        let mut found_foreign = false;
        for item in guard.iter() {
            if item.community_id != active_community_id || item.listing_id != norm_id {
                continue;
            }
            if personal_pk.as_deref() == Some(item.author_pubkey.as_str()) {
                return Ok((item.clone(), ProfileSlot::Personal));
            }
            if shop_pk.as_deref() == Some(item.author_pubkey.as_str()) {
                return Ok((item.clone(), ProfileSlot::Shop));
            }
            found_foreign = true;
        }
        if found_foreign {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("only listing owner may modify or delete market listing"));
        }
        Err(DomainError::new(
            ErrorCode::MarketplaceListingTypeInvalid,
            "app-runtime",
            trace_id,
        )
        .with_detail("market listing not found in active community"))
    }

    fn update_market_listing_status_inner(
        &self,
        listing_id: &str,
        status: MarketListingStatus,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        let (existing, owner_slot) =
            self.find_owned_market_listing(listing_id, &active_comm.community_id, trace_id)?;
        let now = self.security.now_unix();
        let input = MarketListing30402Input {
            listing_id: existing.listing_id.clone(),
            listing_type: existing.listing_type,
            title: existing.title.clone(),
            description: existing.description.clone(),
            price_sats: existing.price_sats,
            price_amount_str: existing.price_amount_str.clone(),
            currency: existing.currency.clone(),
            category: existing.category.clone(),
            discount_label: existing.discount_label.clone(),
            image_ref: existing.image_ref.clone(),
            image_refs: existing.image_refs.clone(),
            tags: existing.tags.clone(),
            stock_mode: existing.stock_mode,
            fulfillment_mode: existing.fulfillment_mode,
            payment_preference: existing.payment_preference,
            status,
            pickup_area: existing.pickup_area.clone(),
            expires_at_unix: existing.expires_at_unix,
        };
        let (candidate, parsed) = build_market_listing_30402_event_with_categories(
            &input,
            &existing.author_pubkey,
            now,
            Some(active_comm.p2p_listing_expiry_days),
            Some(&active_comm.blossom_url),
            active_community_custom_categories(&active_comm),
            trace_id,
        )?;
        let envelope = self.security.sign_and_validate_egress_event_for_slot(
            owner_slot,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &[],
            30402,
            candidate.tags,
            candidate.content,
            self.entropy.as_ref(),
            trace_id,
        )?;
        let dto = MarketListingDto {
            id: envelope.id.clone(),
            listing_id: parsed.listing_id,
            author_pubkey: envelope.pubkey.clone(),
            author_slot: owner_slot,
            community_id: active_comm.community_id,
            listing_type: parsed.listing_type,
            title: parsed.title,
            description: parsed.description,
            price_sats: parsed.price_sats,
            price_amount_str: parsed.price_amount_str,
            currency: parsed.currency,
            category: parsed.category,
            discount_label: parsed.discount_label,
            image_ref: parsed.image_ref,
            image_refs: parsed.image_refs,
            tags: parsed.tags,
            stock_mode: parsed.stock_mode,
            fulfillment_mode: parsed.fulfillment_mode,
            payment_preference: parsed.payment_preference,
            status: parsed.status,
            pickup_area: parsed.pickup_area,
            expires_at_unix: parsed.expires_at_unix,
            created_at_unix: envelope.created_at,
            event: envelope.clone(),
        };
        let _ = self.enqueue_signed_event_to_outbox(
            RelayScope::LocalCommunity,
            &active_comm.relay_url,
            envelope,
            trace_id,
        )?;
        self.upsert_local_market_listing(dto.clone(), trace_id)?;
        self.record_and_persist_local_event_cache(&dto.event, trace_id)?;
        serde_json::to_string(&dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode MarketListingDto JSON")
        })
    }

    fn renew_market_listing_inner(
        &self,
        listing_id: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        let (existing, owner_slot) =
            self.find_owned_market_listing(listing_id, &active_comm.community_id, trace_id)?;
        if existing.listing_type != ListingType::MemberP2p {
            return Err(DomainError::new(
                ErrorCode::MarketplaceListingTypeInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("only member_p2p listings support expiry renewal"));
        }
        let expiry_days =
            validate_market_p2p_expiry_days(active_comm.p2p_listing_expiry_days, trace_id)?;
        let now = self.security.now_unix();
        let new_expires_at =
            now.saturating_add(i64::from(expiry_days).saturating_mul(SECONDS_PER_DAY as i64));
        let input = MarketListing30402Input {
            listing_id: existing.listing_id.clone(),
            listing_type: existing.listing_type,
            title: existing.title.clone(),
            description: existing.description.clone(),
            price_sats: existing.price_sats,
            price_amount_str: existing.price_amount_str.clone(),
            currency: existing.currency.clone(),
            category: existing.category.clone(),
            discount_label: existing.discount_label.clone(),
            image_ref: existing.image_ref.clone(),
            image_refs: existing.image_refs.clone(),
            tags: existing.tags.clone(),
            stock_mode: existing.stock_mode,
            fulfillment_mode: existing.fulfillment_mode,
            payment_preference: existing.payment_preference,
            status: existing.status,
            pickup_area: existing.pickup_area.clone(),
            expires_at_unix: Some(new_expires_at),
        };
        let (candidate, parsed) = build_market_listing_30402_event_with_categories(
            &input,
            &existing.author_pubkey,
            now,
            Some(expiry_days),
            Some(&active_comm.blossom_url),
            active_community_custom_categories(&active_comm),
            trace_id,
        )?;
        let envelope = self.security.sign_and_validate_egress_event_for_slot(
            owner_slot,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &[],
            30402,
            candidate.tags,
            candidate.content,
            self.entropy.as_ref(),
            trace_id,
        )?;
        let dto = MarketListingDto {
            id: envelope.id.clone(),
            listing_id: parsed.listing_id,
            author_pubkey: envelope.pubkey.clone(),
            author_slot: owner_slot,
            community_id: active_comm.community_id,
            listing_type: parsed.listing_type,
            title: parsed.title,
            description: parsed.description,
            price_sats: parsed.price_sats,
            price_amount_str: parsed.price_amount_str,
            currency: parsed.currency,
            category: parsed.category,
            discount_label: parsed.discount_label,
            image_ref: parsed.image_ref,
            image_refs: parsed.image_refs,
            tags: parsed.tags,
            stock_mode: parsed.stock_mode,
            fulfillment_mode: parsed.fulfillment_mode,
            payment_preference: parsed.payment_preference,
            status: parsed.status,
            pickup_area: parsed.pickup_area,
            expires_at_unix: parsed.expires_at_unix,
            created_at_unix: envelope.created_at,
            event: envelope.clone(),
        };
        let _ = self.enqueue_signed_event_to_outbox(
            RelayScope::LocalCommunity,
            &active_comm.relay_url,
            envelope,
            trace_id,
        )?;
        self.upsert_local_market_listing(dto.clone(), trace_id)?;
        self.record_and_persist_local_event_cache(&dto.event, trace_id)?;
        serde_json::to_string(&dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode MarketListingDto JSON")
        })
    }

    fn delete_market_listing_inner(
        &self,
        listing_id: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        let (existing, owner_slot) =
            self.find_owned_market_listing(listing_id, &active_comm.community_id, trace_id)?;
        let tags = vec![
            vec!["-".to_string()],
            vec!["e".to_string(), existing.id.clone()],
            vec![
                "a".to_string(),
                format!("30402:{}:{}", existing.author_pubkey, existing.listing_id),
            ],
            vec!["k".to_string(), "30402".to_string()],
        ];
        let envelope = self.security.sign_and_validate_egress_event_for_slot(
            owner_slot,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &[],
            5,
            tags,
            String::new(),
            self.entropy.as_ref(),
            trace_id,
        )?;
        let _ = self.enqueue_signed_event_to_outbox(
            RelayScope::LocalCommunity,
            &active_comm.relay_url,
            envelope.clone(),
            trace_id,
        )?;
        let listing_coord = format!("30402:{}:{}", existing.author_pubkey, existing.listing_id);
        self.record_local_deletion_and_prune_cache(
            &envelope,
            &[existing.id.as_str()],
            &[listing_coord.as_str()],
            trace_id,
        )?;
        {
            let mut guard = self.market_listings.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let mut idx = 0;
            while idx < guard.len() {
                if guard[idx].community_id == active_comm.community_id
                    && guard[idx].author_pubkey == existing.author_pubkey
                    && guard[idx].listing_id == existing.listing_id
                {
                    let mut old = guard.remove(idx);
                    zeroize_market_listing(&mut old);
                } else {
                    idx += 1;
                }
            }
        }
        let payload = serde_json::json!({
            "deleted": true,
            "listing_id": existing.listing_id,
            "deletion_event_id": envelope.id,
            "event": envelope,
        });
        serde_json::to_string(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode deletion response JSON")
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_profile_metadata_inner(
        &self,
        slot: ProfileSlot,
        display_name: &str,
        about: &str,
        picture_url: Option<&str>,
        banner_url: Option<&str>,
        clear_picture: bool,
        clear_banner: bool,
        website: Option<&str>,
        neighborhood_label: Option<&str>,
        linked_shop_pubkey: Option<&str>,
        linked_owner_pubkey: Option<&str>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let caller_pk = self.security.loaded_slot_vault_pubkey(slot, trace_id)?;
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();

        // C3 #2/#5: Preserve existing profile `picture` / `banner` on Name/Bio saves unless
        // explicitly replaced with a new URL or explicitly cleared via `clear_picture`/`clear_banner`!
        let (existing_picture, existing_banner) = self
            .profiles
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .by_slot
            .get(&slot)
            .map(|(m, _)| (m.picture.clone(), m.banner.clone()))
            .unwrap_or((None, None));
        let active_blossom_host = (!active_comm.blossom_url.is_empty())
            .then(|| validate_public_https_url(&active_comm.blossom_url, trace_id).ok().map(|(h, _)| h))
            .flatten();
        let preserve_if_compatible = |existing: Option<String>| -> Option<String> {
            let url = existing?;
            match active_blossom_host.as_deref() {
                Some(blossom_host) => validate_public_https_url(&url, trace_id)
                    .ok()
                    .filter(|(h, _)| h == blossom_host)
                    .map(|_| url),
                None => Some(url),
            }
        };
        let resolved_picture = if clear_picture {
            None
        } else {
            picture_url
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| preserve_if_compatible(existing_picture))
        };
        let resolved_banner = if clear_banner {
            None
        } else {
            banner_url
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| preserve_if_compatible(existing_banner))
        };

        let bound = self.wallet_for_slot(slot).bound_address(slot);
        let (name, lud16, nip05) = match bound {
            Some(rec) => {
                let is_active = matches!(
                    rec.state,
                    LightningAddressState::ActiveSparkBound
                        | LightningAddressState::ActiveByoOverride
                );
                let active_lud16 = if is_active { Some(rec.lud16.clone()) } else { None };
                let active_nip05 = if rec.state == LightningAddressState::ActiveSparkBound {
                    Some(rec.lud16)
                } else {
                    None
                };
                let resolved_name = if rec.handle.trim().is_empty() {
                    format!("member_{}", &caller_pk[..8])
                } else {
                    rec.handle
                };
                (resolved_name, active_lud16, active_nip05)
            }
            None => (format!("member_{}", &caller_pk[..8]), None, None),
        };

        let meta = NostrProfileMetadata {
            name,
            display_name: display_name.trim().to_string(),
            about: about.to_string(),
            picture: resolved_picture,
            banner: resolved_banner,
            lud16,
            nip05,
            website: website
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
            neighborhood_label: neighborhood_label
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
            linked_shop_pubkey: linked_shop_pubkey
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
            linked_owner_pubkey: linked_owner_pubkey
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
        };

        if (slot == ProfileSlot::Personal && meta.linked_owner_pubkey.is_some())
            || (slot == ProfileSlot::Shop && meta.linked_shop_pubkey.is_some())
        {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail(
                "cross-slot profile link misuse: Personal forbids linked_owner_pubkey and Shop forbids linked_shop_pubkey",
            ));
        }

        validate_profile_metadata(
            &meta,
            RelayScope::LocalCommunity,
            (!active_comm.blossom_url.is_empty()).then_some(active_comm.blossom_url.as_str()),
            trace_id,
        )?;

        let mut content_val = serde_json::to_value(&meta).map_err(|_| {
            DomainError::new(ErrorCode::ProfileMetadataInvalid, "app-runtime", trace_id)
        })?;
        let mut tags = vec![vec!["-".to_string()]];
        if slot == ProfileSlot::Shop {
            tags.push(vec!["kijiji_slot".to_string(), "shop".to_string()]);
            if let Some(obj) = content_val.as_object_mut() {
                obj.insert(
                    "kijiji_slot".to_string(),
                    serde_json::Value::String("shop".to_string()),
                );
                obj.insert("is_shop_profile".to_string(), serde_json::Value::Bool(true));
                if !obj.contains_key("linked_owner_pubkey") {
                    if let Ok(owner_pk) = self.security.loaded_vault_pubkey(trace_id) {
                        if owner_pk != caller_pk {
                            obj.insert(
                                "linked_owner_pubkey".to_string(),
                                serde_json::Value::String(owner_pk),
                            );
                        }
                    }
                }
            }
        }
        let content_json = serde_json::to_string(&content_val).map_err(|_| {
            DomainError::new(ErrorCode::ProfileMetadataInvalid, "app-runtime", trace_id)
        })?;
        let envelope = self.security.sign_and_validate_egress_event_for_slot(
            slot,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &[],
            0,
            tags,
            content_json,
            self.entropy.as_ref(),
            trace_id,
        )?;

        {
            let mut p_guard = self.profiles.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            p_guard
                .by_slot
                .insert(slot, (meta, Some(envelope.clone())));
        }
        if !active_comm.relay_url.is_empty() {
            let _ = self.enqueue_signed_event_to_outbox(
                RelayScope::LocalCommunity,
                &active_comm.relay_url,
                envelope.clone(),
                trace_id,
            )?;
            self.record_and_persist_local_event_cache(&envelope, trace_id)?;
        }
        self.persist_profiles_state_if_configured(trace_id)?;

        serde_json::to_string(&envelope).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    fn join_community_with_invite_inner(
        &self,
        relay_url: &str,
        invite_code: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let claimant_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let canonical_wss = canonicalize_wss_relay_url(relay_url, trace_id)?;
        let now = self.security.now_unix();

        let admission_res = self
            .admission
            .redeem_invite(&canonical_wss, &claimant_pk, invite_code, now)
            .map_err(|e| stamp_trace(e, trace_id))?;

        let dto = {
            let mut c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;

            let mut dto = c_guard
                .catalog_by_relay
                .get(&canonical_wss)
                .cloned()
                .unwrap_or_else(|| {
                    let host = canonical_wss
                        .strip_prefix("wss://")
                        .unwrap_or("community.example")
                        .split('/')
                        .next()
                        .unwrap_or("community.example");
                    let slug = host.replace('.', "-");
                    CommunityStateDto {
                        community_id: slug,
                        name: host.to_string(),
                        relay_url: canonical_wss.clone(),
                        blossom_url: format!("https://media.{host}"),
                        lnurl_domain: DEFAULT_FALLBACK_LNURL_DOMAIN.to_string(),
                        address_rail_mode: CommunityLnurlMode::SharedFallbackDomain,
                        relay_pubkey: None,
                        authoritative_lnurl_nostr_pubkey: None,
                        fiat_currency: DEFAULT_FIAT_CURRENCY.to_string(),
                        city_weather_code: CityWeatherCode::Sunny,
                        role: admission_res.role,
                        p2p_listing_expiry_days: DEFAULT_MARKET_P2P_EXPIRY_DAYS,
                        market_categories: default_market_listing_categories(),
                    }
                });
            dto.role = admission_res.role;

            if let Some(existing) = c_guard
                .joined
                .iter_mut()
                .find(|c| c.community_id == dto.community_id)
            {
                *existing = dto.clone();
            } else {
                c_guard.joined.push(dto.clone());
            }
            c_guard.active_community_id = dto.community_id.clone();
            dto
        };
        self.purge_private_media_if_configured();
        self.purge_persisted_community_caches_if_configured();
        if let Ok(mut tr) = self.sync_tracker.lock() {
            tr.revoked_or_closed = false;
            tr.last_error_code = None;
        }
        self.apply_automatic_safe_fallback_for_active_community(trace_id);
        self.prune_colliding_public_relays_for_origins(
            &[dto.relay_url.as_str(), dto.blossom_url.as_str()],
            trace_id,
        )?;
        self.persist_communities_state_if_configured(trace_id)?;
        self.persist_townsquare_chat_state_if_configured(trace_id)?;

        serde_json::to_string(&dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    fn switch_active_community_inner(
        &self,
        community_id: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let found = {
            let mut c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let Some(found) = c_guard
                .joined
                .iter()
                .find(|c| c.community_id == community_id.trim())
                .cloned()
            else {
                return Err(DomainError::new(
                    ErrorCode::RelayMembershipDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("community_id is not in joined communities"));
            };
            c_guard.active_community_id = found.community_id.clone();
            found
        };
        // SEC-M22-SPEC-03: Unconditionally purge Class B-1 private media cache & persisted community caches on community switch!
        self.purge_private_media_if_configured();
        self.purge_persisted_community_caches_if_configured();
        if let Ok(mut tr) = self.sync_tracker.lock() {
            tr.revoked_or_closed = false;
            tr.last_error_code = None;
        }
        self.apply_automatic_safe_fallback_for_active_community(trace_id);
        self.persist_communities_state_if_configured(trace_id)?;
        self.persist_townsquare_chat_state_if_configured(trace_id)?;
        serde_json::to_string(&found).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    fn send_private_dm_inner(
        &self,
        recipient_pubkey: &str,
        content: &str,
        protocol: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        if !protocol.trim().eq_ignore_ascii_case("nip17") {
            return Err(DomainError::new(
                ErrorCode::RelayNip04Forbidden,
                "app-runtime",
                trace_id,
            )
            .with_detail("only NIP-17/NIP-59 E2EE DMs are permitted; NIP-04 is forbidden"));
        }
        let sender_pk = self.security.loaded_vault_pubkey(trace_id)?;
        if !is_canonical_hex64(recipient_pubkey) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("recipient_pubkey must be canonical 64-char lowercase hex"));
        }
        let trimmed = content.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_PRIVATE_DM_BYTES {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "app-runtime",
                trace_id,
            )
            .with_detail("private DM content must be 1..=4096 bytes"));
        }

        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        if active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before sending private community DMs"));
        }
        // SEC-T4-03 / ADR-0006 §4.2 & §10.4 #4: Tourist may initiate 1-on-1 DMs strictly with
        // authoritatively verified Merchants or Stewards (fail closed on general members / unknown pubkeys).
        if active_comm.role == CommunityRole::Tourist
            && !self.is_verified_merchant_or_steward_recipient(
                recipient_pubkey,
                &active_comm.community_id,
            )
        {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("tourist role may only DM verified merchants or community stewards"));
        }

        let now = self.security.now_unix();
        // Build canonical unsigned NIP-17 kind:14 rumor & enforce Zero-GPS before wrapping (`CRIT-02`)
        let rumor = build_unsigned_nip59_rumor(
            &sender_pk,
            now,
            14,
            vec![vec!["p".to_string(), recipient_pubkey.to_string()]],
            trimmed.to_string(),
        );
        enforce_zero_gps_on_event(&rumor, trace_id)?;

        // Real NIP-44 v2 + NIP-59 kind:1059 Gift Wrap addressed strictly to recipient (`CRIT-02`)
        let gift_wrap = self.security.create_nip59_gift_wrap(
            &rumor,
            recipient_pubkey,
            now,
            self.entropy.as_ref(),
            trace_id,
        )?;
        let _ = self.enqueue_signed_event_to_outbox(
            RelayScope::LocalCommunity,
            &active_comm.relay_url,
            gift_wrap.clone(),
            trace_id,
        )?;

        // Also create and enqueue a self-copy wrap addressed to `sender_pk` when messaging a peer
        // so the user's own sent DMs sync back cleanly across cold restarts!
        if recipient_pubkey != sender_pk {
            let self_wrap = self.security.create_nip59_gift_wrap(
                &rumor,
                &sender_pk,
                now,
                self.entropy.as_ref(),
                trace_id,
            )?;
            let _ = self.enqueue_signed_event_to_outbox(
                RelayScope::LocalCommunity,
                &active_comm.relay_url,
                self_wrap,
                trace_id,
            )?;
        }

        let record = PrivateDmRecordDto {
            id: gift_wrap.id.clone(),
            sender_pubkey: sender_pk,
            recipient_pubkey: recipient_pubkey.to_string(),
            peer_pubkey: recipient_pubkey.to_string(),
            is_outgoing: true,
            content: trimmed.to_string(),
            created_at_unix: now,
            timestamp_unix: now,
            protocol: "nip17".to_string(),
            inner_kind: 14,
            wrap_kind: 1059,
            gift_wrap_event: gift_wrap,
        };

        {
            let mut dm_guard = self.private_dms.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            dm_guard.push(record.clone());
            while dm_guard.len() > MAX_PRIVATE_DMS_IN_RAM {
                let mut evicted = dm_guard.remove(0);
                evicted.id.zeroize();
                evicted.sender_pubkey.zeroize();
                evicted.recipient_pubkey.zeroize();
                evicted.peer_pubkey.zeroize();
                evicted.content.zeroize();
                evicted.protocol.zeroize();
                zeroize_envelope(&mut evicted.gift_wrap_event);
            }
        }
        self.persist_private_dms_if_configured(trace_id)?;

        serde_json::to_string(&record).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    fn derive_offline_steward_pubkey(seed_label: &str, trace_id: &str) -> Result<String, DomainError> {
        let mut digest: [u8; 32] =
            Sha256::digest(format!("kijiji:offline-steward:v1:{seed_label}").as_bytes()).into();
        if let Ok(sk) = SigningKey::from_bytes(&digest) {
            let pk = hex::encode(sk.verifying_key().to_bytes());
            digest.zeroize();
            return Ok(pk);
        }
        digest.zeroize();
        let mut one = [0u8; 32];
        one[31] = 1;
        let sk = SigningKey::from_bytes(&one).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;
        Ok(hex::encode(sk.verifying_key().to_bytes()))
    }

    fn submit_confidential_report_inner(
        &self,
        category_raw: &str,
        target_ref: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let reporter_real_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let (category, category_tag) = match category_raw.trim().to_ascii_lowercase().as_str() {
            "spam" => (ReportCategory::Spam, "spam"),
            "scam_or_phishing" | "scam_payment" => (ReportCategory::ScamPayment, "scam_payment"),
            "harassment" => (ReportCategory::Harassment, "harassment"),
            "csam_or_illegal" | "illegal_csam" => (ReportCategory::IllegalCsam, "illegal_csam"),
            "impersonation" => (ReportCategory::Impersonation, "impersonation"),
            "physical_safety" => (ReportCategory::PhysicalSafety, "physical_safety"),
            "doxxing_pii" => (ReportCategory::DoxxingPii, "doxxing_pii"),
            "misleading_offer" => (ReportCategory::MisleadingOffer, "misleading_offer"),
            _ => {
                return Err(DomainError::new(
                    ErrorCode::ProfileMetadataInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("unknown confidential report category"));
            }
        };

        let clean_target = target_ref.trim();
        if clean_target.is_empty()
            || clean_target.len() > 256
            || clean_target.bytes().any(|b| b <= 0x1F || b == 0x7F)
        {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("invalid report target_ref"));
        }
        // SEC-P4S5-CODE-07 #4: Strictly enforce Zero-GPS on confidential report target_ref BEFORE wrapping!
        if contains_gps_pattern(&clean_target.to_ascii_lowercase()) {
            return Err(DomainError::new(
                ErrorCode::ZeroGpsViolation,
                "app-runtime",
                trace_id,
            )
            .with_detail("confidential report target_ref violates Zero-GPS policy"));
        }

        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        let workshop_steward_pk = self
            .workshop
            .lock()
            .ok()
            .and_then(|ws| {
                ws.stewards
                    .iter()
                    .find(|s| is_canonical_hex64(&s.pubkey))
                    .map(|s| s.pubkey.clone())
            });

        let (steward_pk, should_enqueue_outbox) = if let Some(pk) = active_comm
            .relay_pubkey
            .as_deref()
            .filter(|p| is_canonical_hex64(p))
        {
            (pk.to_string(), !active_comm.relay_url.is_empty())
        } else if let Some(pk) = active_comm
            .authoritative_lnurl_nostr_pubkey
            .as_deref()
            .filter(|p| is_canonical_hex64(p))
        {
            (pk.to_string(), !active_comm.relay_url.is_empty())
        } else if let Some(pk) = workshop_steward_pk {
            (pk, !active_comm.relay_url.is_empty())
        } else if active_comm.relay_url.is_empty() || is_example_demo_relay(&active_comm.relay_url)
        {
            (
                Self::derive_offline_steward_pubkey(&active_comm.community_id, trace_id)?,
                false,
            )
        } else {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "app-runtime",
                trace_id,
            )
            .with_detail(
                "joined community relay lacks verified relay_pubkey/steward pubkey for confidential report encryption",
            ));
        };

        let now = self.security.now_unix();
        let report_nonce = hex::encode(self.entropy.random_32_bytes());
        // Real NIP-44 v2 + double-ephemeral NIP-59 (kind:1059 -> kind:13 -> kind:1984): ZERO reporter_real_pk!
        let (gift_wrap, ephemeral_outer_pk, ephemeral_seal_pk) =
            create_double_ephemeral_confidential_report_gift_wrap(
                category_tag,
                &report_nonce,
                clean_target,
                &steward_pk,
                &reporter_real_pk,
                now,
                self.entropy.as_ref(),
                trace_id,
            )?;

        let gift_wrap_json = serde_json::to_string(&gift_wrap).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;
        // SEC-P2-002 Vector A + SEC-SB-06 invariant: NEITHER hex pubkey NOR Bech32 `npub1...` of
        // `reporter_real_pk` may ever appear in `gift_wrap` OR `wire_json`!
        let reporter_real_npub =
            core_custody::encode_pubkey_hex_to_npub(&reporter_real_pk).ok_or_else(|| {
                DomainError::new(
                    ErrorCode::TelemetryRedactionBreach,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("failed to derive reporter npub for blindness assertion")
            })?;
        assert_reporter_blind_wire_json(&gift_wrap_json, &reporter_real_pk, trace_id)?;
        assert_reporter_blind_wire_json(&gift_wrap_json, &reporter_real_npub, trace_id)?;

        let payload = serde_json::json!({
            "report_id": report_nonce,
            "report_nonce": report_nonce,
            "category": category,
            "is_p0_urgent": category.is_p0_urgent(),
            "target_ref": clean_target,
            "outer_kind": gift_wrap.kind,
            "inner_kind": KIND_CONFIDENTIAL_REPORT_RUMOR,
            "ephemeral_outer_pubkey": ephemeral_outer_pk,
            "ephemeral_seal_pubkey": ephemeral_seal_pk,
            "created_at_unix": now,
        });
        let wire_json = serde_json::to_string(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;
        assert_reporter_blind_wire_json(&wire_json, &reporter_real_pk, trace_id)?;
        assert_reporter_blind_wire_json(&wire_json, &reporter_real_npub, trace_id)?;

        if should_enqueue_outbox {
            let _ = self.enqueue_signed_event_to_outbox(
                RelayScope::LocalCommunity,
                &active_comm.relay_url,
                gift_wrap,
                trace_id,
            )?;
        }

        Ok(wire_json)
    }

    fn query_received_confidential_reports_inner(
        &self,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        if active_comm.community_id.is_empty() || !active_comm.role.is_steward() {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("confidential abuse report queue is restricted strictly to Stewards"));
        }
        let reports = self
            .received_confidential_reports
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .clone();
        serde_json::to_string(&serde_json::json!({ "reports": reports })).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    /// Fetches `GET https://<relay_host>/api/v1/map/merchants` authenticated with NIP-98 (`kind:27235`),
    /// caches the verified `MapMerchantsWireResponse` (ZERO `tile_url_template`, `SEC-ADR07-01`),
    /// and returns its JSON (`C7b`, `ADR-0007`).
    fn fetch_map_merchants_inner(&self, trace_id: &str) -> Result<String, DomainError> {
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        if active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before fetching community map merchants"));
        }
        let (canonical_wss, relay_host) =
            validate_relay_origin_for_https(&active_comm.relay_url, trace_id)?;
        let map_url = format!("https://{relay_host}/api/v1/map/merchants");
        let auth_json = self.sign_nip98_http_auth_json("GET", &map_url, None, false, trace_id)?;

        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let wss_owned = canonical_wss.clone();
        let tid = trace_id.to_string();
        let response = self.run_async(trace_id, async move {
            net.fetch_map_merchants(&wss_owned, &auth_json, cancel_rx, &tid)
                .await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        // Ensure active community didn't switch while request was in flight
        let still_same_comm = self
            .communities
            .lock()
            .map(|g| g.active().relay_url == active_comm.relay_url)
            .unwrap_or(false);
        if still_same_comm {
            let mut cache = self.map_merchants_cache.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            *cache = Some(response.clone());
        }
        serde_json::to_string(&response).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode MapMerchantsWireResponse JSON")
        })
    }

    fn query_cached_map_merchants_inner(&self, trace_id: &str) -> Result<String, DomainError> {
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let cached = self
            .map_merchants_cache
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .clone();
        serde_json::to_string(&cached).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    fn refresh_map_merchants_best_effort(&self, active_relay_url: &str, epoch: u64, trace_id: &str) {
        if !self.network.is_live_enabled() || active_relay_url.is_empty() {
            return;
        }
        let Ok((canonical_wss, relay_host)) =
            validate_relay_origin_for_https(active_relay_url, trace_id)
        else {
            return;
        };
        let map_url = format!("https://{relay_host}/api/v1/map/merchants");
        let Ok(auth_json) = self.sign_nip98_http_auth_json("GET", &map_url, None, false, trace_id)
        else {
            return;
        };
        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let wss_owned = canonical_wss;
        let tid = trace_id.to_string();
        if let Ok(response) = self.run_async(trace_id, async move {
            net.fetch_map_merchants(&wss_owned, &auth_json, cancel_rx, &tid)
                .await
        }) {
            if self.session_epoch.load(Ordering::SeqCst) == epoch {
                let still_same_comm = self
                    .communities
                    .lock()
                    .map(|g| g.active().relay_url == active_relay_url)
                    .unwrap_or(false);
                if still_same_comm {
                    if let Ok(mut cache) = self.map_merchants_cache.lock() {
                        *cache = Some(response);
                    }
                }
            }
        }
    }

    fn toggle_follow_pubkey_inner(
        &self,
        pubkey_raw: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let own_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let clean_pk = pubkey_raw.trim().to_ascii_lowercase();
        if !is_canonical_hex64(&clean_pk) {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("followed pubkey must be canonical 64-char lowercase hex"));
        }
        if clean_pk == own_pk {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("cannot follow own pubkey"));
        }

        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        let now = self.security.now_unix();
        let (following, followed_pubkeys) = {
            let mut guard = self.followed_pubkeys.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if guard.community_id != active_comm.community_id {
                for pk in &mut guard.pubkeys {
                    pk.zeroize();
                }
                guard.pubkeys.clear();
                guard.community_id = active_comm.community_id.clone();
            }
            let following = if let Some(pos) = guard.pubkeys.iter().position(|pk| pk == &clean_pk) {
                guard.pubkeys.remove(pos);
                false
            } else {
                if guard.pubkeys.len() >= MAX_FOLLOWED_PUBKEYS {
                    return Err(DomainError::new(
                        ErrorCode::RelayRateLimited,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("maximum of 500 followed pubkeys reached"));
                }
                guard.pubkeys.push(clean_pk.clone());
                guard.pubkeys.sort();
                guard.pubkeys.dedup();
                true
            };
            guard.updated_at_unix = now;
            (following, guard.pubkeys.clone())
        };
        self.persist_followed_pubkeys_if_configured(trace_id)?;

        // Sign & enqueue NIP-02 kind:3 contact list STRICTLY to LocalCommunity (NEVER public relays!)
        if !active_comm.relay_url.is_empty() {
            let mut tags = Vec::with_capacity(followed_pubkeys.len().saturating_add(1));
            tags.push(vec!["-".to_string()]);
            for pk in &followed_pubkeys {
                tags.push(vec!["p".to_string(), pk.clone()]);
            }
            let kind3_ev = self.security.sign_and_validate_egress_event(
                RelayScope::LocalCommunity,
                RelayScope::LocalCommunity,
                &[],
                KIND_FOLLOW_LIST,
                tags,
                String::new(),
                self.entropy.as_ref(),
                trace_id,
            )?;
            let _ = self.enqueue_signed_event_to_outbox(
                RelayScope::LocalCommunity,
                &active_comm.relay_url,
                kind3_ev,
                trace_id,
            )?;
        }

        serde_json::to_string(&serde_json::json!({
            "pubkey": clean_pk,
            "following": following,
            "followed_pubkeys": followed_pubkeys,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    fn query_followed_pubkeys_inner(&self, trace_id: &str) -> Result<String, DomainError> {
        self.ensure_authenticated_session(trace_id)?;
        let pubkeys = self
            .followed_pubkeys
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .pubkeys
            .clone();
        serde_json::to_string(&serde_json::json!({ "pubkeys": pubkeys })).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    fn add_wallet_contact_inner(
        &self,
        display_name_raw: &str,
        lud16_raw: &str,
        role_badge_opt: Option<&str>,
        pubkey_opt: Option<&str>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.ensure_authenticated_session(trace_id)?;
        let clean_name = display_name_raw.trim();
        if clean_name.is_empty()
            || clean_name.chars().count() > 64
            || has_forbidden_control_or_bidi(clean_name, false)
        {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("wallet contact display_name must be 1..=64 clean plain-text chars"));
        }
        reject_raw_html_or_script(clean_name, trace_id)?;
        if contains_gps_pattern(&clean_name.to_ascii_lowercase()) {
            return Err(DomainError::new(
                ErrorCode::ZeroGpsViolation,
                "app-runtime",
                trace_id,
            )
            .with_detail("wallet contact display_name violates Zero-GPS policy"));
        }

        let clean_lud16 = validate_lud16_format(lud16_raw, trace_id)?;
        if contains_gps_pattern(&clean_lud16.to_ascii_lowercase()) {
            return Err(DomainError::new(
                ErrorCode::ZeroGpsViolation,
                "app-runtime",
                trace_id,
            )
            .with_detail("wallet contact lud16 violates Zero-GPS policy"));
        }

        let clean_role_badge = match role_badge_opt.map(str::trim).filter(|s| !s.is_empty()) {
            Some(rb) => {
                if rb.chars().count() > 40 || has_forbidden_control_or_bidi(rb, false) {
                    return Err(DomainError::new(
                        ErrorCode::ProfileMetadataInvalid,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("wallet contact role_badge must be <= 40 plain-text chars"));
                }
                reject_raw_html_or_script(rb, trace_id)?;
                if contains_gps_pattern(&rb.to_ascii_lowercase()) {
                    return Err(DomainError::new(
                        ErrorCode::ZeroGpsViolation,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("wallet contact role_badge violates Zero-GPS policy"));
                }
                Some(rb.to_string())
            }
            None => None,
        };

        let clean_pubkey = match pubkey_opt.map(str::trim).filter(|s| !s.is_empty()) {
            Some(pk_raw) => {
                let norm = pk_raw.to_ascii_lowercase();
                if !is_canonical_hex64(&norm) {
                    return Err(DomainError::new(
                        ErrorCode::ProfileMetadataInvalid,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("wallet contact pubkey must be canonical 64-char lowercase hex"));
                }
                Some(norm)
            }
            None => None,
        };

        let now = self.security.now_unix();
        let mut id_bytes = [0u8; 8];
        self.entropy.fill_bytes(&mut id_bytes);
        let new_id = format!("wc_{}", hex::encode(id_bytes));

        let saved = {
            let mut guard = self.wallet_contacts.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if let Some(existing) = guard.iter_mut().find(|c| c.lud16 == clean_lud16) {
                existing.display_name = clean_name.to_string();
                existing.role_badge = clean_role_badge;
                existing.pubkey = clean_pubkey;
                existing.clone()
            } else {
                if guard.len() >= MAX_WALLET_CONTACTS {
                    return Err(DomainError::new(
                        ErrorCode::RelayRateLimited,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("maximum of 256 wallet contacts reached"));
                }
                let contact = WalletContactDto {
                    id: new_id,
                    display_name: clean_name.to_string(),
                    lud16: clean_lud16,
                    role_badge: clean_role_badge,
                    pubkey: clean_pubkey,
                    created_at_unix: now,
                };
                guard.push(contact.clone());
                contact
            }
        };
        self.persist_wallet_contacts_if_configured(trace_id)?;

        serde_json::to_string(&saved).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    fn remove_wallet_contact_inner(
        &self,
        contact_id_raw: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.ensure_authenticated_session(trace_id)?;
        let clean_id = contact_id_raw.trim();
        if clean_id.is_empty()
            || clean_id.len() > 128
            || has_forbidden_control_or_bidi(clean_id, false)
        {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("invalid wallet contact_id"));
        }
        let removed = {
            let mut guard = self.wallet_contacts.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if let Some(pos) = guard.iter().position(|c| c.id == clean_id) {
                let mut old = guard.remove(pos);
                old.id.zeroize();
                old.display_name.zeroize();
                old.lud16.zeroize();
                if let Some(ref mut rb) = old.role_badge {
                    rb.zeroize();
                }
                if let Some(ref mut pk) = old.pubkey {
                    pk.zeroize();
                }
                true
            } else {
                false
            }
        };
        if removed {
            self.persist_wallet_contacts_if_configured(trace_id)?;
        }
        serde_json::to_string(&serde_json::json!({
            "removed": removed,
            "contact_id": clean_id,
        }))
        .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))
    }

    fn query_wallet_contacts_inner(&self, trace_id: &str) -> Result<String, DomainError> {
        self.ensure_authenticated_session(trace_id)?;
        let contacts = self
            .wallet_contacts
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .clone();
        serde_json::to_string(&serde_json::json!({ "contacts": contacts })).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    // =========================================================================
    // Milestone 2 · Slice M2.2 Live Relay, NIP-11, Outbox & Blossom Commands
    // (`ARCH-M2S2-001` §1–§2, `SEC-M22-01`..`SEC-M22-08`)
    // =========================================================================

    fn sign_nip98_http_auth_json(
        &self,
        method: &str,
        full_url: &str,
        payload_sha256: Option<&str>,
        include_x_tag: bool,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let mut tags = vec![
            vec!["method".to_string(), method.to_string()],
            vec!["u".to_string(), full_url.to_string()],
        ];
        if let Some(sha) = payload_sha256 {
            tags.push(vec!["payload".to_string(), sha.to_string()]);
            if include_x_tag {
                tags.push(vec!["x".to_string(), sha.to_string()]);
            }
        }
        let auth_ev = self.security.sign_and_validate_egress_event(
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &[],
            27235,
            tags,
            String::new(),
            self.entropy.as_ref(),
            trace_id,
        )?;
        let compact = serde_json::to_string(&auth_ev).map_err(|_| {
            DomainError::new(ErrorCode::RelayAuthChallengeFailed, "app-runtime", trace_id)
                .with_detail("failed serializing NIP-98 X-Nostr-Auth JSON")
        })?;
        // SEC-M22-SPEC-02: Reject any CR/LF/NUL/CTL in serialized header value fail-closed!
        validate_http_header_value_strict(
            &compact,
            ErrorCode::RelayAuthChallengeFailed,
            trace_id,
        )?;
        Ok(compact)
    }

    fn make_nip42_signer(&self, trace_id: &str) -> Nip42SignerFn {
        let sec = Arc::clone(&self.security);
        let tid = trace_id.to_string();
        Box::new(move |conn, decl, chal| sec.sign_nip42_auth(conn, decl, chal, &tid))
    }

    fn ensure_epoch_unchanged(&self, expected_epoch: u64, trace_id: &str) -> Result<(), DomainError> {
        if self.session_epoch.load(Ordering::SeqCst) != expected_epoch {
            return Err(
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                    .with_detail("session was locked or wiped while network operation was in flight"),
            );
        }
        Ok(())
    }

    fn build_sync_status_dto(&self) -> SyncStatusDto {
        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| self.default_communities_state().active());
        let pending_outbox_count = self
            .outbox
            .lock()
            .map(|g| u32::try_from(g.len()).unwrap_or(u32::MAX))
            .unwrap_or(0);
        let tracker = self
            .sync_tracker
            .lock()
            .map(|g| {
                (
                    g.connectivity,
                    g.last_sync_unix,
                    g.revoked_or_closed,
                    g.last_error_code.clone(),
                )
            })
            .unwrap_or((SyncConnectivity::Offline, None, false, None));
        SyncStatusDto {
            connectivity: tracker.0,
            active_relay_url: active_comm.relay_url,
            active_blossom_url: active_comm.blossom_url,
            last_sync_unix: tracker.1,
            pending_outbox_count,
            revoked_or_closed: tracker.2,
            last_error_code: tracker.3,
            is_live_network_enabled: self.network.is_live_enabled(),
        }
    }

    fn query_sync_status_inner(&self, trace_id: &str) -> Result<String, DomainError> {
        let dto = self.build_sync_status_dto();
        serde_json::to_string(&dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode SyncStatusDto JSON")
        })
    }

    fn query_public_relays_inner(&self, trace_id: &str) -> Result<String, DomainError> {
        self.ensure_authenticated_session(trace_id)?;
        let (public_relays, configured) = {
            let g = self.public_relays.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (g.relay_urls.clone(), g.configured)
        };
        let dto = PublicRelaysResponseDto {
            public_relays,
            configured,
        };
        serde_json::to_string(&dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode PublicRelaysResponseDto JSON")
        })
    }

    fn configure_public_relays_inner(
        &self,
        public_relays: Vec<String>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.ensure_authenticated_session(trace_id)?;
        let validated = self.configure_public_relays(public_relays, trace_id)?;
        let dto = PublicRelaysResponseDto {
            public_relays: validated,
            configured: true,
        };
        serde_json::to_string(&dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode PublicRelaysResponseDto JSON")
        })
    }

    fn fetch_community_nip11_preview_inner(
        &self,
        relay_url: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let url_owned = relay_url.to_string();
        let tid = trace_id.to_string();

        let fetched = self.run_async(trace_id, async move {
            net.fetch_nip11(&url_owned, cancel_rx, &tid).await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        let (address_rail_mode, lnurl_domain) =
            resolve_optional_community_alias_domain(&fetched.doc)
                .unwrap_or_else(|| resolve_effective_lnurl_domain(&fetched.doc));
        let dto = Nip11PreviewResponseDto {
            canonical_wss_url: fetched.canonical_wss_url,
            blossom_url: fetched.canonical_blossom_url,
            supported_nips: fetched.doc.supported_nips,
            auth_required: fetched.doc.limitation.auth_required,
            restricted_writes: fetched.doc.limitation.restricted_writes,
            pubkey: fetched.pubkey,
            lnurl_domain,
            address_rail_mode,
            directory_card: fetched.doc.circular_economy_profile.directory_card,
        };
        serde_json::to_string(&dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode Nip11PreviewResponseDto JSON")
        })
    }

    fn join_community_live_inner(
        &self,
        relay_url: &str,
        invite_code: Option<&RedactedInviteCode>,
        expected_blossom_url: Option<&str>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let claimant_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let (canonical_wss, relay_host) = validate_relay_origin_for_https(relay_url, trace_id)?;

        // Preserve RFC 2606 `.example` offline AdmissionAdapter flow strictly when live network is disabled (`ARCH-M2S2-001` §1.2)
        if !self.network.is_live_enabled() && relay_host.ends_with(".example") {
            let now = self.security.now_unix();
            let role = if let Some(code_wrap) = invite_code {
                let trimmed = code_wrap.as_str().trim();
                if trimmed.is_empty() {
                    CommunityRole::Neighbor
                } else {
                    self.admission
                        .redeem_invite(&canonical_wss, &claimant_pk, trimmed, now)
                        .map_err(|e| stamp_trace(e, trace_id))?
                        .role
                }
            } else {
                CommunityRole::Neighbor
            };

            let (dto, card) = {
                let mut c_guard = self.communities.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                })?;
                let mut comm = c_guard
                    .catalog_by_relay
                    .get(&canonical_wss)
                    .cloned()
                    .unwrap_or_else(|| CommunityStateDto {
                        community_id: relay_host.replace('.', "-"),
                        name: relay_host.clone(),
                        relay_url: canonical_wss.clone(),
                        blossom_url: format!("https://media.{relay_host}"),
                        lnurl_domain: DEFAULT_FALLBACK_LNURL_DOMAIN.to_string(),
                        address_rail_mode: CommunityLnurlMode::SharedFallbackDomain,
                        relay_pubkey: None,
                        authoritative_lnurl_nostr_pubkey: None,
                        fiat_currency: DEFAULT_FIAT_CURRENCY.to_string(),
                        city_weather_code: CityWeatherCode::Sunny,
                        role,
                        p2p_listing_expiry_days: DEFAULT_MARKET_P2P_EXPIRY_DAYS,
                        market_categories: default_market_listing_categories(),
                    });
                if let Some(exp_raw) = expected_blossom_url.map(str::trim).filter(|s| !s.is_empty())
                {
                    let exp_host = parse_and_validate_bare_https_origin(exp_raw, trace_id)?;
                    if format!("https://{exp_host}") != comm.blossom_url {
                        return Err(DomainError::new(
                            ErrorCode::BlossomOriginInsecure,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail("expected_blossom_url disagrees with community blossom_url"));
                    }
                }
                comm.role = role;
                if let Some(existing) = c_guard
                    .joined
                    .iter_mut()
                    .find(|c| c.community_id == comm.community_id)
                {
                    *existing = comm.clone();
                } else {
                    c_guard.joined.push(comm.clone());
                }
                c_guard.active_community_id = comm.community_id.clone();
                let card = DirectoryCard7Fields {
                    name: comm.name.clone(),
                    welcome_summary: "Offline RFC 2606 example community.".to_string(),
                    approx_member_count: 1,
                    verified_merchant_count: 0,
                    supported_languages: vec!["en".to_string()],
                    local_currency: comm.fiat_currency.clone(),
                    public_classroom_preview_refs: vec![],
                };
                (comm, card)
            };
            self.purge_private_media_if_configured();
            self.purge_persisted_community_caches_if_configured();
            self.prune_colliding_public_relays_for_origins(
                &[dto.relay_url.as_str(), dto.blossom_url.as_str()],
                trace_id,
            )?;
            self.persist_communities_state_if_configured(trace_id)?;
            self.persist_townsquare_chat_state_if_configured(trace_id)?;
            let resp = JoinCommunityLiveResponseDto {
                community_id: dto.community_id,
                community_name: dto.name,
                relay_url: dto.relay_url,
                blossom_url: dto.blossom_url,
                admitted_live: false,
                synced_event_count: 0,
                role: dto.role,
                directory_card: card,
            };
            return serde_json::to_string(&resp).map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            });
        }

        // Step 1: Live NIP-11 fetch & strict validation (`SEC-M22-02`)
        let cancel_rx_1 = self.cancel_tx.subscribe();
        let net_1 = Arc::clone(&self.network);
        let url_1 = canonical_wss.clone();
        let tid_1 = trace_id.to_string();
        let fetched = self.run_async(trace_id, async move {
            net_1.fetch_nip11(&url_1, cancel_rx_1, &tid_1).await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        // Enforce pinned expected_blossom_url when previewed (`SEC-M22-SPEC-02`)
        if let Some(raw_exp) = expected_blossom_url.map(str::trim).filter(|s| !s.is_empty()) {
            let exp_host = parse_and_validate_bare_https_origin(raw_exp, trace_id)?;
            let exp_canonical = format!("https://{exp_host}");
            if exp_canonical != fetched.canonical_blossom_url {
                return Err(
                    DomainError::new(ErrorCode::BlossomOriginInsecure, "app-runtime", trace_id)
                        .with_detail("expected_blossom_url mismatches fetched NIP-11 blossom_url"),
                );
            }
        }

        // Enforce zero cross-community blossom_url collisions (`SEC-M22-SPEC-02`)
        {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let collides = c_guard.joined.iter().any(|existing| {
                existing.relay_url != fetched.canonical_wss_url
                    && existing
                        .blossom_url
                        .eq_ignore_ascii_case(&fetched.canonical_blossom_url)
            });
            if collides {
                return Err(
                    DomainError::new(ErrorCode::BlossomOriginInsecure, "app-runtime", trace_id)
                        .with_detail("community blossom_url collides with another joined community"),
                );
            }
        }

        // Step 2: Optional invite redemption (`POST https://<relay_host>/api/v1/admission/redeem`)
        let mut admitted_role = CommunityRole::Neighbor;
        if let Some(code_wrap) = invite_code {
            let trimmed_code = code_wrap.as_str().trim();
            if !trimmed_code.is_empty() {
                let body_json =
                    Zeroizing::new(serde_json::json!({ "invite_code": trimmed_code }).to_string());
                let payload_sha = sha256_hex(body_json.as_bytes());
                let redeem_url = format!("https://{}/api/v1/admission/redeem", fetched.relay_host);
                let auth_json = self.sign_nip98_http_auth_json(
                    "POST",
                    &redeem_url,
                    Some(&payload_sha),
                    false,
                    trace_id,
                )?;
                let cancel_rx_2 = self.cancel_tx.subscribe();
                let net_2 = Arc::clone(&self.network);
                let url_2 = fetched.canonical_wss_url.clone();
                let code_owned = Zeroizing::new(trimmed_code.to_string());
                let tid_2 = trace_id.to_string();
                let redeem_res = self.run_async(trace_id, async move {
                    net_2
                        .redeem_admission_invite(
                            &url_2,
                            code_owned.as_str(),
                            &auth_json,
                            cancel_rx_2,
                            &tid_2,
                        )
                        .await
                })?;
                self.ensure_epoch_unchanged(epoch, trace_id)?;
                admitted_role = redeem_res.role;
            }
        }

        // Step 3: Live `wss://` NIP-42 AUTH + initial backfill sync (`SEC-M22-03`)
        let cancel_rx_3 = self.cancel_tx.subscribe();
        let net_3 = Arc::clone(&self.network);
        let url_3 = fetched.canonical_wss_url.clone();
        let signer = self.make_nip42_signer(trace_id);
        let tid_3 = trace_id.to_string();
        let batch = self.run_async(trace_id, async move {
            net_3
                .sync_community_relay(&url_3, None, signer, cancel_rx_3, &tid_3)
                .await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        if batch.revoked_or_closed {
            self.purge_private_media_if_configured();
            // SEC-SC-04 #1: If the revoked relay matches the currently active community,
            // unconditionally delete its persisted encrypted SQLite caches too!
            let active_matches_revoked = self
                .communities
                .lock()
                .map(|g| g.active().relay_url == fetched.canonical_wss_url)
                .unwrap_or(false);
            if active_matches_revoked {
                self.purge_persisted_community_caches_if_configured();
            }
            return Err(
                DomainError::new(ErrorCode::RelayMembershipDenied, "app-runtime", trace_id)
                    .with_detail("community relay rejected or closed subscription during join"),
            );
        }

        // Validate every inbound event & compute clamped sync watermark BEFORE committing state!
        let now_unix = self.security.now_unix();
        let mut valid_events = Vec::new();
        let mut valid_timestamps = Vec::new();
        for ev in batch.events {
            if validate_inbound_synced_event(RelayScope::LocalCommunity, &ev, now_unix, trace_id)
                .is_ok()
            {
                valid_timestamps.push(ev.created_at);
                valid_events.push(ev);
            }
        }

        // Re-check session_epoch immediately before mutating any state (`SEC-M22-SPEC-04`)
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        let (address_rail_mode, lnurl_domain) =
            resolve_optional_community_alias_domain(&fetched.doc)
                .unwrap_or_else(|| resolve_effective_lnurl_domain(&fetched.doc));
        let card = fetched.doc.circular_economy_profile.directory_card;
        let authoritative_pk = fetched
            .doc
            .circular_economy_profile
            .lnurl_profile
            .as_ref()
            .map(|lp| lp.authoritative_lnurl_nostr_pubkey.clone());
        let comm_id = fetched.relay_host.replace('.', "-");
        let validated_relay_pubkey = fetched
            .pubkey
            .as_deref()
            .map(str::trim)
            .filter(|pk| is_canonical_hex64(pk))
            .map(ToString::to_string);
        let comm_dto = CommunityStateDto {
            community_id: comm_id.clone(),
            name: card.name.clone(),
            relay_url: fetched.canonical_wss_url.clone(),
            blossom_url: fetched.canonical_blossom_url.clone(),
            lnurl_domain,
            address_rail_mode,
            relay_pubkey: validated_relay_pubkey,
            authoritative_lnurl_nostr_pubkey: authoritative_pk,
            fiat_currency: card.local_currency.clone(),
            city_weather_code: CityWeatherCode::Sunny,
            role: admitted_role,
            p2p_listing_expiry_days: fetched.p2p_listing_expiry_days,
            market_categories: if fetched.market_categories.is_empty() {
                default_market_listing_categories()
            } else {
                fetched.market_categories
            },
        };

        {
            let mut c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            if !is_example_demo_relay(&comm_dto.relay_url) {
                c_guard.prune_example_demo_communities();
            }
            c_guard
                .catalog_by_relay
                .insert(comm_dto.relay_url.clone(), comm_dto.clone());
            if let Some(existing) = c_guard
                .joined
                .iter_mut()
                .find(|c| c.relay_url == comm_dto.relay_url)
            {
                *existing = comm_dto.clone();
            } else {
                c_guard.joined.push(comm_dto.clone());
            }
            c_guard.active_community_id = comm_dto.community_id.clone();
        }

        // Purge prior community's Class B-1 private cache, persisted community caches & synced neighbor profiles BEFORE
        // ingesting the newly joined community's events (`SEC-M22-SPEC-03` / `COND-01` / `SEC-B1-02`).
        self.purge_private_media_if_configured();
        self.purge_persisted_community_caches_if_configured();
        self.apply_automatic_safe_fallback_for_active_community(trace_id);

        // SEC-SB-02: Sort inbound community batch deterministically (`kind:0 -> 30078 -> normal -> kind:5`,
        // tie-breaking `(created_at ASC, id ASC)`) before ingestion!
        sort_local_community_events_deterministic(&mut valid_events);
        let mut synced_event_count: u32 = 0;
        for ev in valid_events {
            if self.ingest_synced_event_bounded_internal(
                RelayScope::LocalCommunity,
                ev,
                true,
                trace_id,
            )? {
                synced_event_count = synced_event_count.saturating_add(1);
            }
        }
        if synced_event_count > 0 {
            self.persist_synced_local_events_if_configured(trace_id)?;
        }
        {
            let mut cur_guard = self.sync_cursors.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let current = cur_guard
                .cursors_by_relay
                .get(&fetched.canonical_wss_url)
                .copied();
            if let Some(next_since) =
                compute_clamped_next_cursor(current, &valid_timestamps, now_unix)
            {
                cur_guard
                    .cursors_by_relay
                    .insert(fetched.canonical_wss_url.clone(), next_since);
            }
        }
        {
            let mut tr = self.sync_tracker.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            tr.connectivity = SyncConnectivity::Online;
            tr.last_sync_unix = Some(now_unix);
            tr.revoked_or_closed = false;
            tr.last_error_code = None;
        }

        self.prune_colliding_public_relays_for_origins(
            &[comm_dto.relay_url.as_str(), comm_dto.blossom_url.as_str()],
            trace_id,
        )?;
        self.persist_communities_state_if_configured(trace_id)?;
        self.persist_sync_cursors_if_configured(trace_id)?;
        self.persist_townsquare_chat_state_if_configured(trace_id)?;

        let resp = JoinCommunityLiveResponseDto {
            community_id: comm_dto.community_id,
            community_name: comm_dto.name,
            relay_url: comm_dto.relay_url,
            blossom_url: comm_dto.blossom_url,
            admitted_live: true,
            synced_event_count,
            role: comm_dto.role,
            directory_card: card,
        };
        serde_json::to_string(&resp).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode JoinCommunityLiveResponseDto JSON")
        })
    }

    fn flush_outbox_inner(&self, trace_id: &str) -> Result<String, DomainError> {
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let res = self.flush_outbox_with_epoch(epoch, trace_id)?;
        serde_json::to_string(&res).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode FlushOutboxResponseDto JSON")
        })
    }

    fn flush_outbox_with_epoch(
        &self,
        epoch: u64,
        trace_id: &str,
    ) -> Result<FlushOutboxResponseDto, DomainError> {
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        let (active_comm, joined_relays, known_private) = {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let joined_relays: Vec<String> =
                c_guard.joined.iter().map(|c| c.relay_url.clone()).collect();
            (c_guard.active(), joined_relays, c_guard.known_private_origins())
        };
        let priv_refs: Vec<&str> = known_private.iter().map(String::as_str).collect();
        let public_relays_list = self.query_public_relays();
        let is_revoked = self
            .sync_tracker
            .lock()
            .map(|g| g.revoked_or_closed)
            .unwrap_or(false);
        let snapshot_entries = self.query_outbox_snapshot().entries;

        if is_revoked
            && snapshot_entries.iter().any(|e| {
                e.origin_scope == RelayScope::LocalCommunity
                    && e.origin_relay_url == active_comm.relay_url
            })
        {
            return Err(
                DomainError::new(ErrorCode::RelayMembershipDenied, "app-runtime", trace_id)
                    .with_detail(
                        "local outbox flush paused after relay revocation/CLOSED (NEVER rerouted to International relays)",
                    ),
            );
        }

        let mut flushed_count: u32 = 0;
        let mut dropped_rejected_count: u32 = 0;
        let mut first_public_err: Option<DomainError> = None;

        for entry in snapshot_entries {
            self.ensure_epoch_unchanged(epoch, trace_id)?;

            match entry.origin_scope {
                RelayScope::LocalCommunity => {
                    if entry.origin_relay_url != active_comm.relay_url {
                        // Park legitimate entries belonging to another joined community safely!
                        if joined_relays.contains(&entry.origin_relay_url) {
                            continue;
                        }
                        // Unknown/cross-scope origin_relay_url -> verify fails closed (`NEG-01`), drop with 0 frames sent!
                        let _ = OutboxStore::verify_entry_before_flush(
                            &entry,
                            RelayScope::LocalCommunity,
                            &active_comm.relay_url,
                            &priv_refs,
                            trace_id,
                        );
                        if let Ok(mut ob) = self.outbox.lock() {
                            ob.remove_by_event_id_and_relay(&entry.event.id, &entry.origin_relay_url);
                        }
                        dropped_rejected_count = dropped_rejected_count.saturating_add(1);
                        continue;
                    }

                    if let Err(err) = OutboxStore::verify_entry_before_flush(
                        &entry,
                        RelayScope::LocalCommunity,
                        &active_comm.relay_url,
                        &priv_refs,
                        trace_id,
                    ) {
                        if let Ok(mut ob) = self.outbox.lock() {
                            ob.remove_by_event_id_and_relay(&entry.event.id, &entry.origin_relay_url);
                        }
                        if let Ok(mut tr) = self.sync_tracker.lock() {
                            tr.last_error_code = Some(err.code.as_str().to_string());
                        }
                        dropped_rejected_count = dropped_rejected_count.saturating_add(1);
                        continue;
                    }

                    let cancel_rx = self.cancel_tx.subscribe();
                    let net = Arc::clone(&self.network);
                    let relay_url = active_comm.relay_url.clone();
                    let ev_clone = entry.event.clone();
                    let signer = self.make_nip42_signer(trace_id);
                    let tid = trace_id.to_string();
                    let pub_res = self.run_async(trace_id, async move {
                        net.publish_community_event(&relay_url, &ev_clone, signer, cancel_rx, &tid)
                            .await
                    });
                    self.ensure_epoch_unchanged(epoch, trace_id)?;

                    match pub_res {
                        Ok(res) if res.revoked_or_closed => {
                            self.purge_private_media_if_configured();
                            self.purge_persisted_community_caches_if_configured();
                            let _ = self.persist_townsquare_chat_state_if_configured(trace_id);
                            if let Ok(mut tr) = self.sync_tracker.lock() {
                                tr.revoked_or_closed = true;
                                tr.connectivity = SyncConnectivity::Disconnected;
                                tr.last_error_code =
                                    Some(ErrorCode::RelayMembershipDenied.as_str().to_string());
                            }
                            self.persist_outbox_state_if_configured(trace_id)?;
                            return Err(DomainError::new(
                                ErrorCode::RelayMembershipDenied,
                                "app-runtime",
                                trace_id,
                            )
                            .with_detail("community relay revoked membership during outbox flush"));
                        }
                        Ok(res) if res.accepted || res.message.to_ascii_lowercase().contains("duplicate") => {
                            if let Ok(mut ob) = self.outbox.lock() {
                                ob.remove_by_event_id_and_relay(&entry.event.id, &entry.origin_relay_url);
                            }
                            flushed_count = flushed_count.saturating_add(1);
                        }
                        Ok(_) => {
                            if let Ok(mut ob) = self.outbox.lock() {
                                ob.remove_by_event_id_and_relay(&entry.event.id, &entry.origin_relay_url);
                            }
                            dropped_rejected_count = dropped_rejected_count.saturating_add(1);
                        }
                        Err(err) => {
                            if matches!(
                                err.code,
                                ErrorCode::RelayMembershipDenied | ErrorCode::RelayChannelAclDenied
                            ) {
                                self.purge_private_media_if_configured();
                                self.purge_persisted_community_caches_if_configured();
                                let _ = self.persist_townsquare_chat_state_if_configured(trace_id);
                                if let Ok(mut tr) = self.sync_tracker.lock() {
                                    tr.revoked_or_closed = true;
                                    tr.connectivity = SyncConnectivity::Disconnected;
                                    tr.last_error_code = Some(err.code.as_str().to_string());
                                }
                            } else if let Ok(mut tr) = self.sync_tracker.lock() {
                                if !tr.revoked_or_closed {
                                    tr.connectivity = SyncConnectivity::Offline;
                                }
                                tr.last_error_code = Some(err.code.as_str().to_string());
                            }
                            self.persist_outbox_state_if_configured(trace_id)?;
                            return Err(err);
                        }
                    }
                }
                RelayScope::PublicInternational => {
                    if let Err(err) = OutboxStore::verify_entry_before_flush(
                        &entry,
                        RelayScope::PublicInternational,
                        &entry.origin_relay_url,
                        &priv_refs,
                        trace_id,
                    ) {
                        if let Ok(mut ob) = self.outbox.lock() {
                            ob.remove_by_event_id_and_relay(&entry.event.id, &entry.origin_relay_url);
                        }
                        if let Ok(mut tr) = self.sync_tracker.lock() {
                            tr.last_error_code = Some(err.code.as_str().to_string());
                        }
                        dropped_rejected_count = dropped_rejected_count.saturating_add(1);
                        continue;
                    }
                    if !public_relays_list.contains(&entry.origin_relay_url) {
                        continue;
                    }

                    let cancel_rx = self.cancel_tx.subscribe();
                    let net = Arc::clone(&self.network);
                    let target_pub = entry.origin_relay_url.clone();
                    let ev_clone = entry.event.clone();
                    let known_priv_owned = known_private.clone();
                    let tid = trace_id.to_string();
                    let pub_res = self.run_async(trace_id, async move {
                        net.publish_public_event(
                            &target_pub,
                            &ev_clone,
                            &known_priv_owned,
                            cancel_rx,
                            &tid,
                        )
                        .await
                    });
                    self.ensure_epoch_unchanged(epoch, trace_id)?;

                    match pub_res {
                        Ok((accepted, msg)) => {
                            if let Ok(mut ob) = self.outbox.lock() {
                                ob.remove_by_event_id_and_relay(&entry.event.id, &entry.origin_relay_url);
                            }
                            if accepted || msg.to_ascii_lowercase().contains("duplicate") {
                                flushed_count = flushed_count.saturating_add(1);
                            } else {
                                dropped_rejected_count = dropped_rejected_count.saturating_add(1);
                            }
                        }
                        Err(err) => {
                            // CR-SB-04: Record first transient public relay error and continue flushing
                            // remaining relay entries instead of short-circuiting healthy relays!
                            if let Ok(mut tr) = self.sync_tracker.lock() {
                                tr.last_error_code = Some(err.code.as_str().to_string());
                            }
                            first_public_err = first_public_err.or(Some(err));
                        }
                    }
                }
            }
        }

        self.ensure_epoch_unchanged(epoch, trace_id)?;
        self.persist_outbox_state_if_configured(trace_id)?;
        if let Some(err) = first_public_err {
            return Err(err);
        }
        let remaining_count = self
            .outbox
            .lock()
            .map(|g| u32::try_from(g.len()).unwrap_or(u32::MAX))
            .unwrap_or(0);
        Ok(FlushOutboxResponseDto {
            flushed_count,
            remaining_count,
            dropped_rejected_count,
        })
    }

    fn sync_active_community_inner(
        &self,
        include_public_international: bool,
        flush_outbox_first: bool,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);

        if self.session_epoch.load(Ordering::SeqCst) == epoch {
            if let Ok(mut tr) = self.sync_tracker.lock() {
                if !tr.revoked_or_closed {
                    tr.connectivity = SyncConnectivity::Syncing;
                }
            }
        }

        match self.sync_active_community_with_epoch(
            epoch,
            include_public_international,
            flush_outbox_first,
            trace_id,
        ) {
            Ok(json) => Ok(json),
            Err(err) => {
                // CR-S24-03 / SEC-S24-01: Guarantee `connectivity` never stays stuck in `Syncing`
                // on any early `Err` exit while preserving `Disconnected` on revocation and
                // avoiding tracker mutation if `session_epoch` advanced during lock/wipe.
                if self.session_epoch.load(Ordering::SeqCst) == epoch {
                    if let Ok(mut tr) = self.sync_tracker.lock() {
                        tr.connectivity = if tr.revoked_or_closed {
                            SyncConnectivity::Disconnected
                        } else {
                            SyncConnectivity::Offline
                        };
                        tr.last_error_code = Some(err.code.as_str().to_string());
                    }
                }
                Err(err)
            }
        }
    }

    fn sync_active_community_with_epoch(
        &self,
        epoch: u64,
        include_public_international: bool,
        flush_outbox_first: bool,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let mut flushed_outbox_count: u32 = 0;
        if flush_outbox_first {
            match self.flush_outbox_with_epoch(epoch, trace_id) {
                Ok(flush_res) => {
                    flushed_outbox_count = flush_res.flushed_count;
                }
                Err(err) => {
                    self.ensure_epoch_unchanged(epoch, trace_id)?;
                    if !include_public_international
                        || matches!(
                            err.code,
                            ErrorCode::RelayMembershipDenied
                                | ErrorCode::RelayChannelAclDenied
                                | ErrorCode::KeystoreUnavailable
                        )
                    {
                        return Err(err);
                    }
                    // Transient flush failure while `include_public_international` is true:
                    // outbox entries remain safely queued & persisted; continue so International
                    // relays can still sync while the private community relay is offline.
                }
            }
        }

        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();

        let mut comm_err: Option<DomainError> = None;
        let mut valid_comm_events = Vec::new();
        let mut valid_comm_timestamps = Vec::new();
        if active_comm.relay_url.is_empty() {
            let err = DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("no active joined community relay configured");
            if self.session_epoch.load(Ordering::SeqCst) == epoch {
                if let Ok(mut tr) = self.sync_tracker.lock() {
                    if !tr.revoked_or_closed {
                        tr.connectivity = SyncConnectivity::Offline;
                    }
                    tr.last_error_code = Some(err.code.as_str().to_string());
                }
            }
            if !include_public_international {
                return Err(err);
            }
            comm_err = Some(err);
        } else {
            // C1: Pass `since = None` on the first sync after cold restart / lock-wipe when
            // volatile RAM feed is empty; only pass persisted `sync_cursors[url]` on subsequent
            // incremental syncs within the same session!
            let comm_hydrated = self
                .hydrated_relays_this_session
                .lock()
                .map(|g| g.contains(&active_comm.relay_url))
                .unwrap_or(false);
            let since_comm = if comm_hydrated {
                self.sync_cursors
                    .lock()
                    .ok()
                    .and_then(|g| g.cursors_by_relay.get(&active_comm.relay_url).copied())
            } else {
                None
            };

            let cancel_rx = self.cancel_tx.subscribe();
            let net = Arc::clone(&self.network);
            let relay_url = active_comm.relay_url.clone();
            let signer = self.make_nip42_signer(trace_id);
            let tid = trace_id.to_string();
            match self.run_async(trace_id, async move {
                net.sync_community_relay(&relay_url, since_comm, signer, cancel_rx, &tid)
                    .await
            }) {
                Ok(comm_batch) => {
                    self.ensure_epoch_unchanged(epoch, trace_id)?;
                    if comm_batch.revoked_or_closed {
                        // SEC-M22-SPEC-03 / NEG-13 / SEC-SB-05: Immediate teardown + B-1 cache, persisted community cache,
                        // and `townsquare_chat_v1` SQLite scrub + pause local outbox!
                        self.purge_private_media_if_configured();
                        self.purge_persisted_community_caches_if_configured();
                        let _ = self.persist_townsquare_chat_state_if_configured(trace_id);
                        if let Ok(mut tr) = self.sync_tracker.lock() {
                            tr.revoked_or_closed = true;
                            tr.connectivity = SyncConnectivity::Disconnected;
                            tr.last_error_code =
                                Some(ErrorCode::RelayChannelAclDenied.as_str().to_string());
                        }
                        return Err(DomainError::new(
                            ErrorCode::RelayChannelAclDenied,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "community relay issued CLOSED; session disconnected and B-1 cache purged",
                        ));
                    }
                    let comm_now_unix = self.security.now_unix();
                    for ev in comm_batch.events {
                        if validate_inbound_synced_event(
                            RelayScope::LocalCommunity,
                            &ev,
                            comm_now_unix,
                            trace_id,
                        )
                        .is_ok()
                        {
                            valid_comm_timestamps.push(ev.created_at);
                            valid_comm_events.push(ev);
                        }
                    }
                }
                Err(err) => {
                    self.ensure_epoch_unchanged(epoch, trace_id)?;
                    if matches!(
                        err.code,
                        ErrorCode::RelayMembershipDenied | ErrorCode::RelayChannelAclDenied
                    ) {
                        // SEC-M22-SPEC-03 / NEG-13 / SEC-SB-05: Strict fail-closed on joined-relay revocation!
                        self.purge_private_media_if_configured();
                        self.purge_persisted_community_caches_if_configured();
                        let _ = self.persist_townsquare_chat_state_if_configured(trace_id);
                        if let Ok(mut tr) = self.sync_tracker.lock() {
                            tr.revoked_or_closed = true;
                            tr.connectivity = SyncConnectivity::Disconnected;
                            tr.last_error_code = Some(err.code.as_str().to_string());
                        }
                        return Err(err);
                    }
                    if err.code == ErrorCode::KeystoreUnavailable {
                        return Err(err);
                    }
                    if let Ok(mut tr) = self.sync_tracker.lock() {
                        if !tr.revoked_or_closed {
                            tr.connectivity = SyncConnectivity::Offline;
                        }
                        tr.last_error_code = Some(err.code.as_str().to_string());
                    }
                    if !include_public_international {
                        return Err(err);
                    }
                    comm_err = Some(err);
                }
            }
        }

        let now_unix = self.security.now_unix();

        // Optional International NIP-65 pull (strictly isolated from LocalCommunity!)
        let mut valid_pub_batches: Vec<(String, Vec<NostrEventEnvelope>, Vec<i64>)> = Vec::new();
        let mut attempted_public_relays = false;
        let mut public_relay_succeeded = false;
        if include_public_international {
            let known_priv = self.known_private_origins_snapshot();
            let priv_refs: Vec<&str> = known_priv.iter().map(String::as_str).collect();
            let pub_relays =
                validate_public_relay_list(&self.query_public_relays(), &priv_refs, trace_id)?;
            attempted_public_relays = !pub_relays.is_empty();
            for pub_url in pub_relays {
                self.ensure_epoch_unchanged(epoch, trace_id)?;
                let pub_hydrated = self
                    .hydrated_relays_this_session
                    .lock()
                    .map(|g| g.contains(&pub_url))
                    .unwrap_or(false);
                let pub_since = if pub_hydrated {
                    self.sync_cursors
                        .lock()
                        .ok()
                        .and_then(|g| g.cursors_by_relay.get(&pub_url).copied())
                } else {
                    None
                };
                let c_rx = self.cancel_tx.subscribe();
                let n = Arc::clone(&self.network);
                let p_url = pub_url.clone();
                let p_tid = trace_id.to_string();
                if let Ok(raw_pub_events) = self.run_async(trace_id, async move {
                    n.sync_public_relay(&p_url, pub_since, c_rx, &p_tid).await
                }) {
                    public_relay_succeeded = true;
                    let mut p_valid = Vec::new();
                    let mut p_ts = Vec::new();
                    for ev in raw_pub_events {
                        if validate_inbound_synced_event(
                            RelayScope::PublicInternational,
                            &ev,
                            now_unix,
                            trace_id,
                        )
                        .is_ok()
                        {
                            if ev.kind == 1 {
                                p_ts.push(ev.created_at);
                            }
                            p_valid.push(ev);
                        }
                    }
                    valid_pub_batches.push((pub_url, p_valid, p_ts));
                }
            }
        }

        // SEC-M22-SPEC-04: Re-verify session_epoch strictly BEFORE committing pulled events or cursors!
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        // SEC-SB-02: Sort inbound community batch deterministically (`kind:0 -> 30078 -> normal -> kind:5`,
        // tie-breaking `(created_at ASC, id ASC)`) before ingestion!
        sort_local_community_events_deterministic(&mut valid_comm_events);
        let mut pulled_community_events: u32 = 0;
        for ev in valid_comm_events {
            if self.ingest_synced_event_bounded_internal(
                RelayScope::LocalCommunity,
                ev,
                true,
                trace_id,
            )? {
                pulled_community_events = pulled_community_events.saturating_add(1);
            }
        }
        if pulled_community_events > 0 {
            self.persist_synced_local_events_if_configured(trace_id)?;
        }
        let mut pulled_public_events: u32 = 0;
        for (pub_url, p_events, p_ts) in valid_pub_batches {
            for ev in p_events {
                if self.ingest_synced_event_bounded_internal(
                    RelayScope::PublicInternational,
                    ev,
                    false,
                    trace_id,
                )? {
                    pulled_public_events = pulled_public_events.saturating_add(1);
                }
            }
            if let Ok(mut cur_guard) = self.sync_cursors.lock() {
                let current = cur_guard.cursors_by_relay.get(&pub_url).copied();
                if let Some(next_since) = compute_clamped_next_cursor(current, &p_ts, now_unix) {
                    cur_guard.cursors_by_relay.insert(pub_url.clone(), next_since);
                }
            }
            if let Ok(mut hyd) = self.hydrated_relays_this_session.lock() {
                hyd.insert(pub_url);
            }
        }

        match comm_err {
            None => {
                if !active_comm.relay_url.is_empty() {
                    if let Ok(mut cur_guard) = self.sync_cursors.lock() {
                        let current = cur_guard
                            .cursors_by_relay
                            .get(&active_comm.relay_url)
                            .copied();
                        if let Some(next_since) =
                            compute_clamped_next_cursor(current, &valid_comm_timestamps, now_unix)
                        {
                            cur_guard
                                .cursors_by_relay
                                .insert(active_comm.relay_url.clone(), next_since);
                        }
                    }
                    if let Ok(mut hyd) = self.hydrated_relays_this_session.lock() {
                        hyd.insert(active_comm.relay_url.clone());
                    }
                }
                if let Ok(mut tr) = self.sync_tracker.lock() {
                    tr.connectivity = SyncConnectivity::Online;
                    tr.last_sync_unix = Some(now_unix);
                    tr.revoked_or_closed = false;
                    tr.last_error_code = None;
                }
                self.persist_sync_cursors_if_configured(trace_id)?;
                // C7b / ADR-0007: Best-effort refresh of community map merchant pins after WS sync succeeds
                self.refresh_map_merchants_best_effort(&active_comm.relay_url, epoch, trace_id);
            }
            Some(err) => {
                let effective_err = if active_comm.relay_url.is_empty()
                    && include_public_international
                    && !public_relay_succeeded
                    && attempted_public_relays
                {
                    DomainError::new(ErrorCode::RelayUnreachable, "app-runtime", trace_id)
                        .with_detail("all configured public relays were unreachable")
                } else {
                    err
                };
                if let Ok(mut tr) = self.sync_tracker.lock() {
                    tr.connectivity = if tr.revoked_or_closed {
                        SyncConnectivity::Disconnected
                    } else {
                        SyncConnectivity::Offline
                    };
                    tr.last_error_code = Some(effective_err.code.as_str().to_string());
                }
                if !(include_public_international && public_relay_succeeded) {
                    return Err(effective_err);
                }
                self.persist_sync_cursors_if_configured(trace_id)?;
                // C7b / ADR-0007: Best-effort refresh of community map merchant pins after WS sync succeeds
                self.refresh_map_merchants_best_effort(&active_comm.relay_url, epoch, trace_id);
            }
        }

        let resp = SyncActiveCommunityResponseDto {
            status: self.build_sync_status_dto(),
            pulled_community_events,
            pulled_public_events,
            flushed_outbox_count,
        };
        serde_json::to_string(&resp).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode SyncActiveCommunityResponseDto JSON")
        })
    }

    fn upload_blossom_image_file_inner(
        &self,
        staged_file_path: &str,
        mime: &str,
        storage_class: Option<MediaClass>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        if self.security.is_web_surface() {
            return Err(
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                    .with_detail("Web Companion forbids native staged media uploads"),
            );
        }
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let root = self.storage_root_dir_opt().ok_or_else(|| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("native storage must be configured before Blossom media operations")
        })?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);

        let effective_class = storage_class.unwrap_or(MediaClass::ClassB1);
        if effective_class == MediaClass::ClassB2 {
            return Err(
                DomainError::new(ErrorCode::BlossomMimeRejected, "app-runtime", trace_id)
                    .with_detail("Class B-2 is not permitted on plaintext Blossom image upload"),
            );
        }

        // SEC-M22-04: Validate staged path strictly inside `<root>/media_staging/` & wrap immediately in RAII unlink guard!
        let validated_path = validate_staged_file_path(&root, staged_file_path, trace_id)?;
        let _cleanup_guard = StagingFileCleanupGuard::new(validated_path.clone());

        let raw_bytes = read_bounded_staged_file(&validated_path, trace_id)?;
        let norm_mime = mime.trim().to_ascii_lowercase();
        if !matches!(norm_mime.as_str(), "image/jpeg" | "image/png" | "image/webp") {
            return Err(
                DomainError::new(ErrorCode::BlossomMimeRejected, "app-runtime", trace_id)
                    .with_detail("Blossom image upload accepts only image/jpeg, image/png, or image/webp"),
            );
        }

        // Structural EXIF/GPS/XMP/IPTC/comment/trailing-polyglot strip strictly BEFORE hashing!
        let stripped = strip_image_metadata_strict(&raw_bytes, &norm_mime, trace_id)?;
        let sha256 = sha256_hex(&stripped.bytes);

        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        let blossom_host = validate_blossom_origin_for_https(
            &active_comm.blossom_url,
            ErrorCode::BlossomOriginInsecure,
            trace_id,
        )?;
        let canonical_blossom_origin = format!("https://{blossom_host}");

        // OPS-M22-03: Sign X-Nostr-Auth (kind:27235) strictly AFTER strip + hash so created_at stays within ±60s!
        let upload_u_url = format!("{canonical_blossom_origin}/blossom/upload");
        let auth_json = self.sign_nip98_http_auth_json(
            "PUT",
            &upload_u_url,
            Some(&sha256),
            true,
            trace_id,
        )?;

        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let origin_owned = canonical_blossom_origin.clone();
        let mime_owned = norm_mime.clone();
        let bytes_owned = stripped.bytes;
        let sha_owned = sha256.clone();
        let tid = trace_id.to_string();

        let wire = self.run_async(trace_id, async move {
            net.upload_blossom(
                &origin_owned,
                effective_class,
                &mime_owned,
                &bytes_owned,
                &sha_owned,
                &auth_json,
                cancel_rx,
                &tid,
            )
            .await
        })?;
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        if wire.sha256 != sha256 {
            return Err(
                DomainError::new(ErrorCode::BlossomHashMismatch, "app-runtime", trace_id)
                    .with_detail("Blossom server returned mismatched SHA-256"),
            );
        }

        let resp = UploadBlossomImageResponseDto {
            full_url: format!("{canonical_blossom_origin}/blossom/{sha256}"),
            sha256: wire.sha256,
            blossom_url: canonical_blossom_origin,
            mime: wire.mime,
            size_bytes: wire.size_bytes,
            storage_class: wire.storage_class,
            scan_status: wire.scan_status,
        };
        serde_json::to_string(&resp).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode UploadBlossomImageResponseDto JSON")
        })
    }

    fn fetch_blossom_image_file_inner(
        &self,
        sha256: &str,
        storage_class: MediaClass,
        blossom_url: Option<&str>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        if self.security.is_web_surface() {
            return Err(
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                    .with_detail("Web Companion forbids native media cache writes"),
            );
        }
        let _caller_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let root = self.storage_root_dir_opt().ok_or_else(|| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("native storage must be configured before Blossom media operations")
        })?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);

        if !is_canonical_hex64(sha256) {
            return Err(
                DomainError::new(ErrorCode::BlossomHashMismatch, "app-runtime", trace_id)
                    .with_detail("Blossom sha256 must be canonical 64-char lowercase hex"),
            );
        }

        let (active_comm, joined_blossom_origins) = {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let origins: Vec<String> = c_guard
                .joined
                .iter()
                .map(|c| c.blossom_url.clone())
                .collect();
            (c_guard.active(), origins)
        };
        let active_host = validate_blossom_origin_for_https(
            &active_comm.blossom_url,
            ErrorCode::BlossomSsrfBlocked,
            trace_id,
        )?;
        let active_origin = format!("https://{active_host}");

        let (target_origin, auth_json_opt) = match storage_class {
            MediaClass::ClassB1 => {
                // SEC-M22-SPEC-02: FORBID arbitrary blossom_url overrides on Class B-1!
                if let Some(raw_ov) = blossom_url.map(str::trim).filter(|s| !s.is_empty()) {
                    let ov_host = validate_blossom_origin_for_https(
                        raw_ov,
                        ErrorCode::BlossomSsrfBlocked,
                        trace_id,
                    )?;
                    let ov_origin = format!("https://{ov_host}");
                    if ov_origin != active_origin {
                        return Err(DomainError::new(
                            ErrorCode::BlossomSsrfBlocked,
                            "app-runtime",
                            trace_id,
                        )
                        .with_detail(
                            "Class B-1 Blossom download strictly forbids overriding active community blossom_url",
                        ));
                    }
                }
                let get_u_url = format!("{active_origin}/blossom/{sha256}");
                let auth_json =
                    self.sign_nip98_http_auth_json("GET", &get_u_url, None, false, trace_id)?;
                (active_origin, Some(auth_json))
            }
            MediaClass::ClassA => {
                // SEC-M22-SPEC-02: Restrict unauth Class A strictly to verified joined-community Blossom origins!
                let target = match blossom_url.map(str::trim).filter(|s| !s.is_empty()) {
                    Some(raw_ov) => {
                        let ov_host = validate_blossom_origin_for_https(
                            raw_ov,
                            ErrorCode::BlossomSsrfBlocked,
                            trace_id,
                        )?;
                        format!("https://{ov_host}")
                    }
                    None => active_origin,
                };
                if !joined_blossom_origins
                    .iter()
                    .any(|o| o.eq_ignore_ascii_case(&target))
                {
                    return Err(DomainError::new(
                        ErrorCode::BlossomSsrfBlocked,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail(
                        "Class A Blossom download restricted strictly to verified joined-community Blossom origins",
                    ));
                }
                (target, None)
            }
            MediaClass::ClassB2 => {
                return Err(
                    DomainError::new(ErrorCode::BlossomMimeRejected, "app-runtime", trace_id)
                        .with_detail("Class B-2 is not permitted on plaintext Blossom image download"),
                );
            }
        };

        let cancel_rx = self.cancel_tx.subscribe();
        let net = Arc::clone(&self.network);
        let origin_owned = target_origin.clone();
        let sha_owned = sha256.to_string();
        let tid = trace_id.to_string();
        let fetched = self.run_async(trace_id, async move {
            net.fetch_blossom(
                &origin_owned,
                &sha_owned,
                storage_class,
                auth_json_opt.as_deref(),
                cancel_rx,
                &tid,
            )
            .await
        })?;

        // Defense-in-depth SHA-256 + image magic-byte check BEFORE atomic 0600 cache write!
        if sha256_hex(&fetched.bytes) != sha256 {
            return Err(
                DomainError::new(ErrorCode::BlossomHashMismatch, "app-runtime", trace_id)
                    .with_detail("downloaded Blossom bytes failed SHA-256 integrity check"),
            );
        }
        let verified_mime = detect_image_magic_mime(&fetched.bytes, trace_id)?;

        // SEC-M22-SPEC-04: Re-verify session_epoch BEFORE writing to disk cache!
        self.ensure_epoch_unchanged(epoch, trace_id)?;

        let cached_path =
            write_cached_media_atomic(&root, storage_class, sha256, &fetched.bytes, trace_id)?;

        let resp = FetchBlossomImageResponseDto {
            sha256: sha256.to_string(),
            cached_file_path: cached_path.to_string_lossy().to_string(),
            mime: verified_mime.to_string(),
            size_bytes: fetched.bytes.len() as u64,
            storage_class,
        };
        serde_json::to_string(&resp).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode FetchBlossomImageResponseDto JSON")
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_send_payment_inner(
        &self,
        slot: ProfileSlot,
        confirmed_shop_wallet: bool,
        idempotency_key: &str,
        target: &str,
        amount_sats: u64,
        label: &str,
        merchant_pubkey: Option<&str>,
        confirmed_target_sha256: Option<&str>,
        relay_payout_target_updated_at_unix: Option<i64>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        match slot {
            ProfileSlot::Personal => {
                self.security.guard_wallet_send(amount_sats, trace_id)?;
            }
            ProfileSlot::Shop => {
                if !confirmed_shop_wallet {
                    return Err(DomainError::new(
                        ErrorCode::PinLockedCooldown,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail(
                        "Shop wallet spend requires explicit confirmed_shop_wallet confirmation",
                    ));
                }
                if amount_sats == 0 {
                    return Err(DomainError::new(
                        ErrorCode::WalletInvoiceMalformed,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("send amount must be > 0 sats"));
                }
                // Unconditionally enforce independent Shop Spend PIN (never PIN-less bypass on Shop!)
                self.security
                    .guard_slot_spend_pin(ProfileSlot::Shop, trace_id)?;
            }
        }
        if let Some(pk) = merchant_pubkey {
            if !is_canonical_hex64(pk) {
                return Err(DomainError::new(
                    ErrorCode::ProfileMetadataInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("merchant_pubkey must be canonical 64-char lowercase hex"));
            }
        }

        let now = self.security.now_unix();
        let spend_auth = Zeroizing::new(format!("runtime-spend-auth-{now}"));

        #[cfg(feature = "live-spark-sdk")]
        let live_adapter = self.ensure_live_spark_connected(slot, trace_id);
        #[cfg(feature = "live-spark-sdk")]
        let has_live_adapter = live_adapter.is_some();
        #[cfg(not(feature = "live-spark-sdk"))]
        let has_live_adapter = false;

        let effective_network = if has_live_adapter {
            self.active_bitcoin_network()
        } else {
            // Validate Bitcoin-only Mainnet payment target first so canonical rail/L1/dust errors fire unchanged.
            let _ = validate_bitcoin_payment_target(target, amount_sats, trace_id)
                .map_err(|err| stamp_trace(err, trace_id))?;
            BitcoinNetwork::Mainnet
        };

        // SEC-M23-01 / CR-M23-02: Classify target and enforce 72h customer-side anti-swap pin
        // strictly BEFORE any live or offline wallet spend dispatch!
        let classified =
            classify_and_hash_payout_target_for_network(target, effective_network, trace_id)?;
        let pending_pin = self.verify_merchant_payout_pin_before_spend(
            merchant_pubkey,
            &classified,
            relay_payout_target_updated_at_unix,
            confirmed_target_sha256,
            now,
            trace_id,
        )?;

        #[cfg(feature = "live-spark-sdk")]
        let receipt = if let Some(live) = live_adapter {
            live.execute_payment(
                idempotency_key,
                target,
                amount_sats,
                Some(spend_auth.as_str()),
                now,
            )
            .map_err(|err| stamp_trace(err, trace_id))?
        } else {
            self.wallet_for_slot(slot)
                .execute_payment_with_label(
                    idempotency_key,
                    target,
                    amount_sats,
                    label,
                    Some(spend_auth.as_str()),
                    now,
                )
                .map_err(|err| stamp_trace(err, trace_id))?
        };
        #[cfg(not(feature = "live-spark-sdk"))]
        let receipt = self
            .wallet_for_slot(slot)
            .execute_payment_with_label(
                idempotency_key,
                target,
                amount_sats,
                label,
                Some(spend_auth.as_str()),
                now,
            )
            .map_err(|err| stamp_trace(err, trace_id))?;

        if matches!(
            receipt.status,
            PaymentStatus::Settled | PaymentStatus::PendingVerification
        ) {
            self.commit_merchant_payout_pin_after_spend(pending_pin, trace_id)?;
        }

        encode_receipt(&receipt, trace_id)
    }

    // =========================================================================
    // Milestone 2 · Slice M2.3 Live Spark, Primary Rates, Modular Home & Wallet
    // (`ARCH-M2S3-001` §§1–6)
    // =========================================================================

    #[cfg(feature = "live-spark-sdk")]
    fn live_spark_for_slot(&self, slot: ProfileSlot) -> Option<Arc<LiveSparkWalletAdapter>> {
        let lock = match slot {
            ProfileSlot::Personal => &self.live_personal_spark,
            ProfileSlot::Shop => &self.live_shop_spark,
        };
        lock.read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(Arc::clone)
    }

    #[cfg(feature = "live-spark-sdk")]
    fn ensure_live_spark_connected(
        &self,
        slot: ProfileSlot,
        trace_id: &str,
    ) -> Option<Arc<LiveSparkWalletAdapter>> {
        if let Some(existing) = self.live_spark_for_slot(slot) {
            return Some(existing);
        }
        if self.security.is_web_surface() {
            return None;
        }
        let root = self.storage_root_dir_opt()?;
        let vault_rec = self
            .security
            .export_persisted_vault_record(slot, trace_id)
            .ok()??;
        let mnemonic = Zeroizing::new(vault_rec.wallet_mnemonic_words.join(" "));
        let backup_state = vault_rec.backup_state;
        let slot_dir = match slot {
            ProfileSlot::Personal => "personal",
            ProfileSlot::Shop => "shop",
        };
        let spark_dir = root.join("spark").join(slot_dir);
        let runtime_key = self
            .runtime_spark_api_key
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let cfg = match runtime_key {
            Some(key) => LiveSparkConfig::new(LiveSparkNetwork::Regtest, Some(key), spark_dir),
            None => LiveSparkConfig::from_env(LiveSparkNetwork::Regtest, spark_dir),
        };
        match LiveSparkWalletAdapter::connect(cfg, mnemonic, backup_state, trace_id) {
            Ok(adapter) => {
                let arc = Arc::new(adapter);
                let lock = match slot {
                    ProfileSlot::Personal => &self.live_personal_spark,
                    ProfileSlot::Shop => &self.live_shop_spark,
                };
                if let Ok(mut w) = lock.write() {
                    *w = Some(Arc::clone(&arc));
                }
                self.live_spark_connected.store(true, Ordering::SeqCst);
                Some(arc)
            }
            Err(_) => {
                self.live_spark_connected.store(false, Ordering::SeqCst);
                None
            }
        }
    }

    #[cfg(feature = "live-spark-sdk")]
    fn wipe_live_spark_slots(&self) {
        self.live_spark_connected.store(false, Ordering::SeqCst);
        for lock in [&self.live_personal_spark, &self.live_shop_spark] {
            let taken = {
                let mut w = lock
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                w.take()
            };
            if let Some(adapter) = taken {
                adapter.wipe_session_state();
                let _ = adapter.disconnect("session-wipe");
                drop(adapter);
            }
        }
    }

    fn persist_wallet_prefs_if_configured(&self, trace_id: &str) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let persisted = {
            let g = self.wallet_prefs.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            g.clone()
        };
        let bytes = serde_json::to_vec(&persisted).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode wallet_prefs_v1")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_WALLET_PREFS, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn persist_rate_history_if_configured(&self, trace_id: &str) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let persisted = {
            let g = self.rate_history.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            g.clone()
        };
        let bytes = serde_json::to_vec(&persisted).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode rate_history_v1")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_RATE_HISTORY, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn persist_fiat_rates_cache_if_configured(&self, trace_id: &str) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let persisted: BTreeMap<String, ExchangeRateSnapshot> = {
            let g = self.fiat_rates_cache.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            g.iter()
                .filter(|(ccy, snap)| {
                    ccy.len() == 3
                        && ccy.bytes().all(|b| b.is_ascii_uppercase())
                        && snap.currency_code == **ccy
                        && (1..=MAX_FIAT_RATE_SATS_PER_MAJOR_X100)
                            .contains(&snap.sats_per_major_unit_x100)
                })
                .take(MAX_PERSISTED_FIAT_RATES_ENTRIES)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };
        let bytes = serde_json::to_vec(&persisted).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode fiat_rates_cache_v1")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_FIAT_RATES_CACHE, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn resolve_cached_rate_for_currency(&self, currency_code: &str) -> (u64, i64) {
        if currency_code == "SATS_ONLY" {
            return (0, self.rate_fetched_at_unix);
        }
        if let Ok(guard) = self.fiat_rates_cache.lock() {
            if let Some(snap) = guard.get(currency_code) {
                return (snap.sats_per_major_unit_x100, snap.fetched_at_unix);
            }
        }
        (DEFAULT_SATS_PER_FIAT_MAJOR_X100, self.rate_fetched_at_unix)
    }

    fn record_rate_history_point(
        &self,
        currency_code: &str,
        sats_per_fiat_major_x100: u64,
        now_unix: i64,
    ) -> Vec<RateHistoryPointDto> {
        if currency_code == "SATS_ONLY" || sats_per_fiat_major_x100 == 0 {
            return Vec::new();
        }
        let Ok(mut guard) = self.rate_history.lock() else {
            return Vec::new();
        };
        let series = guard.entry(currency_code.to_string()).or_default();
        let should_append = match series.last() {
            None => true,
            Some(last) => last.timestamp_unix.saturating_add(RATE_HISTORY_MIN_CADENCE_SECS) <= now_unix,
        };
        if should_append {
            if series.len() >= RATE_HISTORY_MAX_POINTS {
                series.remove(0);
            }
            series.push(RateHistoryPointDto {
                timestamp_unix: now_unix,
                sats_per_fiat_major_x100,
            });
        }
        series.clone()
    }

    fn apply_automatic_safe_fallback_for_active_community(&self, trace_id: &str) {
        let active_alias_dom = self
            .communities
            .lock()
            .ok()
            .and_then(|g| Self::community_optional_alias_domain(&g.active()));
        let now = self.security.now_unix();
        let mut any_updated = false;
        for slot in [ProfileSlot::Personal, ProfileSlot::Shop] {
            if let Some(restored) = self
                .wallet_for_slot(slot)
                .apply_automatic_safe_fallback_if_needed(slot, active_alias_dom.as_deref(), now)
            {
                if let Ok(mut p_guard) = self.profiles.lock() {
                    let entry = p_guard.by_slot.entry(slot).or_default();
                    entry.0.name = restored.handle.clone();
                    entry.0.lud16 = Some(restored.lud16.clone());
                    entry.0.nip05 = Some(restored.lud16.clone());
                }
                any_updated = true;
            }
        }
        if any_updated {
            let _ = self.persist_profiles_state_if_configured(trace_id);
        }
    }

    fn guard_slot_wallet_receive(
        &self,
        slot: ProfileSlot,
        amount_sats: u64,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        match slot {
            ProfileSlot::Personal => self.security.guard_wallet_receive(amount_sats, trace_id),
            ProfileSlot::Shop => {
                let _ = self.security.loaded_slot_vault_pubkey(ProfileSlot::Shop, trace_id)?;
                if amount_sats == 0 {
                    return Err(DomainError::new(
                        ErrorCode::WalletInvoiceMalformed,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("receive amount must be > 0 sats"));
                }
                if self.security.slot_backup_state(ProfileSlot::Shop) != WalletBackupState::Active {
                    return Err(DomainError::new(
                        ErrorCode::WalletBackupRequired,
                        "app-runtime",
                        trace_id,
                    ));
                }
                Ok(())
            }
        }
    }

    fn create_receive_invoice_for_slot_inner(
        &self,
        slot: ProfileSlot,
        amount_sats: u64,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.guard_slot_wallet_receive(slot, amount_sats, trace_id)?;
        let now = self.security.now_unix();
        #[cfg(feature = "live-spark-sdk")]
        if let Some(live) = self.ensure_live_spark_connected(slot, trace_id) {
            return live
                .create_receive_invoice(amount_sats, now)
                .map_err(|err| stamp_trace(err, trace_id));
        }
        self.wallet_for_slot(slot)
            .create_receive_invoice(amount_sats, now)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn reconcile_pending_payment_for_slot_inner(
        &self,
        slot: ProfileSlot,
        idempotency_key: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        match slot {
            ProfileSlot::Personal => self.security.guard_wallet_native_active(trace_id)?,
            ProfileSlot::Shop => {
                let _ = self.security.loaded_slot_vault_pubkey(ProfileSlot::Shop, trace_id)?;
                if self.security.slot_backup_state(ProfileSlot::Shop) != WalletBackupState::Active {
                    return Err(DomainError::new(
                        ErrorCode::WalletBackupRequired,
                        "app-runtime",
                        trace_id,
                    ));
                }
            }
        }
        #[cfg(feature = "live-spark-sdk")]
        if let Some(live) = self.live_spark_for_slot(slot) {
            let receipt = live
                .reconcile_pending_payment(idempotency_key)
                .map_err(|err| stamp_trace(err, trace_id))?;
            return encode_receipt(&receipt, trace_id);
        }
        let receipt = self
            .wallet_for_slot(slot)
            .reconcile_pending_payment(idempotency_key)
            .map_err(|err| stamp_trace(err, trace_id))?;
        encode_receipt(&receipt, trace_id)
    }

    fn set_active_wallet_slot_inner(
        &self,
        slot: ProfileSlot,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        if slot == ProfileSlot::Shop && !self.security.has_loaded_shop_vault() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Shop vault must be provisioned before switching to Shop wallet"));
        }
        {
            let mut prefs = self.wallet_prefs.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            prefs.active_wallet_slot = slot;
        }
        self.persist_wallet_prefs_if_configured(trace_id)?;
        let snap = self.query_wallet_snapshot_for_slot(slot);
        serde_json::to_string(&snap).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode WalletSnapshotDto JSON")
        })
    }

    fn query_wallet_slot_snapshot_inner(
        &self,
        slot: ProfileSlot,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        if slot == ProfileSlot::Shop && !self.security.has_loaded_shop_vault() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Shop vault is not provisioned"));
        }
        let snap = self.query_wallet_snapshot_for_slot(slot);
        serde_json::to_string(&snap).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode WalletSnapshotDto JSON")
        })
    }

    fn query_home_tiles_inner(&self, trace_id: &str) -> Result<String, DomainError> {
        let now_unix = self.security.now_unix();
        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| self.default_communities_state().active());
        let is_live_community_mode =
            self.network.is_live_enabled() || !is_example_demo_relay(&active_comm.relay_url);

        let mut tiles: Vec<HomeTileDto> = Vec::with_capacity(5);

        // Slot 1: BackupRequired (shown ONLY while Personal backup state == LockedUnbacked)
        let personal_backup = self.security.wallet_backup_state();
        if personal_backup == WalletBackupState::LockedUnbacked {
            tiles.push(HomeTileDto::BackupRequired {
                backup_state: personal_backup,
            });
        }

        // Slot 2: UnreadDms (shown ONLY when unread_dm_count > 0; STRICTLY ZERO DM plaintext — INV-M23-04!)
        let own_personal_pk = self.security.loaded_vault_pubkey("q-home-dm").ok();
        let (unread_count, unread_senders) = {
            let dms = self
                .private_dms
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let synced_profiles = self
                .profiles
                .lock()
                .map(|g| g.synced_by_pubkey.clone())
                .unwrap_or_default();
            let (last_read_by_thread, muted_pubkeys) = self
                .townsquare_chat
                .lock()
                .map(|g| (g.chat_last_read_unix.clone(), g.muted_pubkeys.clone()))
                .unwrap_or_default();

            let mut count: u32 = 0;
            let mut by_sender: BTreeMap<String, UnreadDmSenderSummaryDto> = BTreeMap::new();
            for dm in dms {
                if own_personal_pk.as_deref() == Some(dm.sender_pubkey.as_str())
                    || muted_pubkeys.contains(&dm.sender_pubkey)
                {
                    continue;
                }
                let last_read = last_read_by_thread
                    .get(&dm.sender_pubkey)
                    .copied()
                    .unwrap_or(0);
                if dm.timestamp_unix <= last_read {
                    continue;
                }
                count = count.saturating_add(1);
                let prof = synced_profiles.get(&dm.sender_pubkey);
                let display_name = prof
                    .map(|p| {
                        if p.display_name.trim().is_empty() {
                            p.name.clone()
                        } else {
                            p.display_name.clone()
                        }
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        let short = &dm.sender_pubkey[..dm.sender_pubkey.len().min(8)];
                        format!("Neighbor {short}")
                    });
                let avatar_url = prof.and_then(|p| p.picture.clone());
                by_sender
                    .entry(dm.sender_pubkey.clone())
                    .and_modify(|existing| {
                        if dm.timestamp_unix > existing.latest_timestamp_unix {
                            existing.latest_timestamp_unix = dm.timestamp_unix;
                        }
                    })
                    .or_insert(UnreadDmSenderSummaryDto {
                        pubkey_hex64: dm.sender_pubkey,
                        display_name,
                        avatar_url,
                        latest_timestamp_unix: dm.timestamp_unix,
                    });
            }
            let mut senders: Vec<UnreadDmSenderSummaryDto> = by_sender.into_values().collect();
            senders.sort_by(|a, b| {
                b.latest_timestamp_unix
                    .cmp(&a.latest_timestamp_unix)
                    .then_with(|| a.pubkey_hex64.cmp(&b.pubkey_hex64))
            });
            senders.truncate(5);
            (count, senders)
        };
        if unread_count > 0 {
            tiles.push(HomeTileDto::UnreadDms {
                unread_count,
                senders: unread_senders,
            });
        }

        // Slot 3: BentoRow (always shown — merchant POS tile + real Spark fiat rate card)
        let wallet_snap = self.query_wallet_snapshot_for_slot(ProfileSlot::Personal);
        let rate_freshness = classify_rate_freshness(wallet_snap.rate_fetched_at_unix, now_unix);
        let effective_freshness = if wallet_snap.sats_per_fiat_major_x100 == 0
            && !wallet_snap.fiat_display_suppressed_by_user
        {
            RateFreshnessBand::SuppressedSatsOnly24h
        } else {
            rate_freshness
        };
        let fiat_minor_for_1000_sats = if wallet_snap.fiat_display_suppressed_by_user
            || effective_freshness == RateFreshnessBand::SuppressedSatsOnly24h
            || wallet_snap.sats_per_fiat_major_x100 == 0
        {
            None
        } else {
            let snap = ExchangeRateSnapshot {
                currency_code: wallet_snap.fiat_currency.clone(),
                sats_per_major_unit_x100: wallet_snap.sats_per_fiat_major_x100,
                fetched_at_unix: wallet_snap.rate_fetched_at_unix,
                divergence_guard_active: false,
            };
            convert_sats_to_fiat_minor(1_000, &snap, now_unix, trace_id)
                .ok()
                .map(|(minor, _)| minor)
        };
        let shop_pubkey = self.security.loaded_shop_vault_pubkey();
        let is_merchant_or_staff =
            shop_pubkey.is_some() || active_comm.role.can_manage_pos_display();
        let shop_name = if is_merchant_or_staff {
            self.profiles
                .lock()
                .ok()
                .and_then(|g| g.by_slot.get(&ProfileSlot::Shop).cloned())
                .map(|(m, _)| {
                    if !m.display_name.trim().is_empty() {
                        m.display_name
                    } else {
                        m.name
                    }
                })
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        tiles.push(HomeTileDto::BentoRow {
            is_merchant_or_staff,
            shop_name,
            shop_pubkey,
            fiat_currency: wallet_snap.fiat_currency,
            sats_per_fiat_major_x100: wallet_snap.sats_per_fiat_major_x100,
            rate_fetched_at_unix: wallet_snap.rate_fetched_at_unix,
            rate_freshness: effective_freshness,
            fiat_display_suppressed_by_user: wallet_snap.fiat_display_suppressed_by_user,
            fiat_minor_for_1000_sats,
            rate_history: wallet_snap.rate_history,
            rate_delta_bps: wallet_snap.rate_delta_bps,
        });

        // Slot 4: AgendaSevenDay (always shown, anchored strictly to Rust ClockPort UTC day bucket)
        fn parse_nip52_start_unix(raw: &str) -> Option<i64> {
            let trimmed = raw.trim();
            if let Ok(ts) = trimmed.parse::<i64>() {
                return Some(ts);
            }
            // NIP-52 kind:31922 date-based `YYYY-MM-DD` -> UTC midnight Unix timestamp
            let mut parts = trimmed.split('-');
            let year: i64 = parts.next()?.parse().ok()?;
            let month: u32 = parts.next()?.parse().ok()?;
            let day: u32 = parts.next()?.parse().ok()?;
            if parts.next().is_some()
                || !(1970..=9999).contains(&year)
                || !(1..=12).contains(&month)
                || !(1..=31).contains(&day)
            {
                return None;
            }
            let y = year - i64::from(month <= 2);
            let era = y.div_euclid(400);
            let yoe = y - era * 400;
            let m = i64::from(month);
            let d = i64::from(day);
            let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
            let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
            let days = era * 146_097 + doe - 719_468;
            Some(days.saturating_mul(86_400))
        }
        let today_day_index = now_unix.div_euclid(86_400);
        let local_feed = self.query_townsquare_feed(RelayScope::LocalCommunity);
        let own_pk_for_rsvp = self.security.loaded_vault_pubkey(trace_id).ok();
        let (accepted_rsvp_event_ids, hidden_post_ids): (
            std::collections::BTreeSet<String>,
            std::collections::BTreeSet<String>,
        ) = match self.townsquare_chat.lock() {
            Ok(st) => {
                let accepted = match own_pk_for_rsvp.as_deref() {
                    Some(pk) => st
                        .event_rsvps
                        .iter()
                        .filter(|(_, map)| map.get(pk).map(String::as_str) == Some("accepted"))
                        .map(|(eid, _)| eid.clone())
                        .collect(),
                    None => std::collections::BTreeSet::new(),
                };
                (accepted, st.hidden_post_ids.clone())
            }
            Err(_) => (
                std::collections::BTreeSet::new(),
                std::collections::BTreeSet::new(),
            ),
        };
        let mut days: Vec<AgendaDayDto> = (0..7)
            .map(|offset| {
                let d_idx = today_day_index.saturating_add(offset);
                AgendaDayDto {
                    day_index: d_idx,
                    day_start_unix: d_idx.saturating_mul(86_400),
                    event_count: 0,
                    events: Vec::new(),
                }
            })
            .collect();
        for ev in &local_feed {
            if !matches!(ev.kind, 31922 | 31923) || hidden_post_ids.contains(&ev.id) {
                continue;
            }
            let start_unix = ev
                .first_tag_value("start")
                .and_then(parse_nip52_start_unix)
                .unwrap_or(ev.created_at);
            let ev_day = start_unix.div_euclid(86_400);
            if ev_day >= today_day_index && ev_day < today_day_index.saturating_add(7) {
                let idx = (ev_day - today_day_index) as usize;
                let title = ev
                    .first_tag_value("title")
                    .or_else(|| ev.first_tag_value("name"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Community Event")
                    .to_string();
                let is_going = accepted_rsvp_event_ids.contains(&ev.id);
                if let Some(day_slot) = days.get_mut(idx) {
                    day_slot.events.push(AgendaEventSummaryDto {
                        event_id: ev.id.clone(),
                        event_post_id: Some(ev.id.clone()),
                        title,
                        start_unix,
                        is_date_based: ev.kind == 31922,
                        is_going,
                    });
                    day_slot.event_count = u32::try_from(day_slot.events.len()).unwrap_or(u32::MAX);
                }
            }
        }
        tiles.push(HomeTileDto::AgendaSevenDay {
            today_day_index,
            days,
        });

        // Slot 5: NextClassroomLesson & live Classroom progress counts (`H4`).
        // Computed live from `ClassroomRuntimeState` for the active community, falling back to
        // standalone `kind:30023` feed events if no syllabus has been ingested yet.
        let (completed_lessons_count, total_lessons_count, next_lesson_tile) = {
            let cls_guard = self.classroom.lock().ok();
            let projected_courses = cls_guard
                .as_ref()
                .map(|g| {
                    self.project_classroom_courses_for_community(
                        g,
                        &active_comm,
                        Some(&[active_comm.role]),
                        now_unix,
                        trace_id,
                    )
                })
                .unwrap_or_default();

            let course_total: usize = projected_courses.iter().map(|c| c.lessons.len()).sum();
            let course_completed: usize = projected_courses
                .iter()
                .flat_map(|c| c.lessons.iter())
                .filter(|l| l.is_completed)
                .count();

            if course_total > 0 {
                let completed_u32 = u32::try_from(course_completed).unwrap_or(u32::MAX);
                let total_u32 = u32::try_from(course_total).unwrap_or(u32::MAX);
                let chosen = projected_courses
                    .iter()
                    .find_map(|c| {
                        c.lessons
                            .iter()
                            .find(|l| !l.is_completed && !l.is_drip_locked)
                            .map(|l| (c, l))
                    })
                    .or_else(|| {
                        projected_courses
                            .iter()
                            .find_map(|c| c.lessons.first().map(|l| (c, l)))
                    });
                let tile = chosen.map(|(course, lesson)| {
                    let event_id = cls_guard
                        .as_ref()
                        .and_then(|g| g.lessons_by_community.get(&active_comm.community_id))
                        .and_then(|m| m.get(&lesson.id))
                        .map(|ev| ev.id.clone())
                        .unwrap_or_else(|| lesson.id.clone());
                    HomeTileDto::NextClassroomLesson {
                        event_id,
                        title: lesson.title.clone(),
                        module_label: course.title.clone(),
                        duration_label: lesson.duration_label.clone(),
                        completed_count: completed_u32,
                        total_count: total_u32,
                    }
                });
                (completed_u32, total_u32, tile)
            } else {
                let mut standalone: Vec<NostrEventEnvelope> = Vec::new();
                if let Some(ref g) = cls_guard {
                    if let Some(by_lesson) = g.lessons_by_community.get(&active_comm.community_id) {
                        for ev in by_lesson.values() {
                            standalone.push(ev.clone());
                        }
                    }
                }
                for ev in &local_feed {
                    if ev.kind == 30023 && !standalone.iter().any(|existing| existing.id == ev.id) {
                        standalone.push(ev.clone());
                    }
                }
                let completed_u32 = cls_guard
                    .as_ref()
                    .map(|g| {
                        g.completed_lessons
                            .iter()
                            .filter(|(cid, _, _)| cid == &active_comm.community_id)
                            .count()
                    })
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(0);
                let total_u32 = u32::try_from(standalone.len()).unwrap_or(u32::MAX);
                let tile = standalone.first().map(|first_lesson| {
                    let title = first_lesson
                        .first_tag_value("title")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("Bitcoin Lesson")
                        .to_string();
                    let module_label = first_lesson
                        .first_tag_value("module")
                        .or_else(|| first_lesson.first_tag_value("t"))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("Classroom")
                        .to_string();
                    let duration_label = first_lesson
                        .first_tag_value("duration")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("Self-paced")
                        .to_string();
                    HomeTileDto::NextClassroomLesson {
                        event_id: first_lesson.id.clone(),
                        title,
                        module_label,
                        duration_label,
                        completed_count: completed_u32,
                        total_count: total_u32,
                    }
                });
                (completed_u32, total_u32, tile)
            }
        };
        if let Some(tile) = next_lesson_tile {
            tiles.push(tile);
        }

        let snapshot = HomeTilesSnapshotDto {
            now_unix,
            community_id: active_comm.community_id,
            community_name: active_comm.name,
            is_live_community_mode,
            completed_lessons_count,
            total_lessons_count,
            tiles,
        };
        serde_json::to_string(&snapshot).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode HomeTilesSnapshotDto JSON")
        })
    }

    fn refresh_fiat_rates_inner(&self, trace_id: &str) -> Result<String, DomainError> {
        let now_unix = self.security.now_unix();
        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| self.default_communities_state().active());
        let prefs = self
            .wallet_prefs
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let target_currency = match prefs.preferred_currency.as_deref() {
            Some("SATS_ONLY") => active_comm.fiat_currency.clone(),
            Some(ccy) => ccy.to_string(),
            None => active_comm.fiat_currency.clone(),
        };

        let mut source = "cache";
        #[cfg(feature = "live-spark-sdk")]
        if let Some(live) = self.ensure_live_spark_connected(ProfileSlot::Personal, trace_id) {
            if let Ok(quotes) = live.fetch_fiat_rates(now_unix, trace_id) {
                if let Ok(mut cache) = self.fiat_rates_cache.lock() {
                    for q in quotes {
                        cache.insert(
                            q.currency_code.clone(),
                            ExchangeRateSnapshot {
                                currency_code: q.currency_code,
                                sats_per_major_unit_x100: q.sats_per_major_unit_x100,
                                fetched_at_unix: q.fetched_at_unix,
                                divergence_guard_active: false,
                            },
                        );
                    }
                }
                source = "spark";
                let _ = self.persist_fiat_rates_cache_if_configured(trace_id);
            }
        }

        // H1: When live-spark-sdk is NOT connected and live network transport is enabled, fetch
        // privacy-safe zero-auth public BTC fiat rates (best-effort; network error falls back cleanly).
        if source != "spark" && self.network.is_live_enabled() {
            let epoch = self.session_epoch.load(Ordering::SeqCst);
            let cancel_rx = self.cancel_tx.subscribe();
            let net = Arc::clone(&self.network);
            let tid = trace_id.to_string();
            if let Ok(quotes) = self.run_async(trace_id, async move {
                net.fetch_public_btc_fiat_rates(cancel_rx, &tid).await
            }) {
                if self.session_epoch.load(Ordering::SeqCst) == epoch && !quotes.is_empty() {
                    if let Ok(mut cache) = self.fiat_rates_cache.lock() {
                        for q in quotes {
                            cache.insert(
                                q.currency_code.clone(),
                                ExchangeRateSnapshot {
                                    currency_code: q.currency_code,
                                    sats_per_major_unit_x100: q.sats_per_major_unit_x100,
                                    fetched_at_unix: now_unix,
                                    divergence_guard_active: false,
                                },
                            );
                        }
                    }
                    source = "public_fiat_feed";
                    let _ = self.persist_fiat_rates_cache_if_configured(trace_id);
                }
            }
        }

        let (sats_per_fiat_major_x100, fetched_at_unix) =
            self.resolve_cached_rate_for_currency(&target_currency);
        let freshness = classify_rate_freshness(fetched_at_unix, now_unix);
        let history = if freshness != RateFreshnessBand::SuppressedSatsOnly24h {
            let h = self.record_rate_history_point(
                &target_currency,
                sats_per_fiat_major_x100,
                now_unix,
            );
            let _ = self.persist_rate_history_if_configured(trace_id);
            h
        } else {
            self.rate_history
                .lock()
                .ok()
                .and_then(|g| g.get(&target_currency).cloned())
                .unwrap_or_default()
        };

        let payload = serde_json::json!({
            "currency": target_currency,
            "sats_per_fiat_major_x100": sats_per_fiat_major_x100,
            "fetched_at_unix": fetched_at_unix,
            "source": source,
            "rate_history": history,
        });
        serde_json::to_string(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode RefreshFiatRates JSON")
        })
    }

    fn configure_fiat_preferences_inner(
        &self,
        preferred_currency: Option<&str>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let normalized = match preferred_currency.map(str::trim).filter(|s| !s.is_empty()) {
            None => None,
            Some(raw) => {
                let upper = raw.to_ascii_uppercase();
                if !ALLOWED_FIAT_PREFERENCES.contains(&upper.as_str()) {
                    return Err(DomainError::new(
                        ErrorCode::ExchangeRateUnavailable,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail(
                        "preferred_currency must be in ALLOWED_FIAT_PREFERENCES or null",
                    ));
                }
                Some(upper)
            }
        };

        let updated = {
            let mut prefs = self.wallet_prefs.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            prefs.preferred_currency = normalized;
            prefs.clone()
        };
        self.persist_wallet_prefs_if_configured(trace_id)?;
        serde_json::to_string(&updated).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode PersistedWalletPrefsDto JSON")
        })
    }

    fn configure_quick_zap_default_inner(
        &self,
        amount_sats: u64,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let requires_pin = validate_quick_zap_default_sats(amount_sats, trace_id)?;
        {
            let mut prefs = self.wallet_prefs.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            prefs.quick_zap_default_sats = amount_sats;
        }
        self.persist_wallet_prefs_if_configured(trace_id)?;
        let payload = serde_json::json!({
            "quick_zap_default_sats": amount_sats,
            "requires_pin": requires_pin,
        });
        serde_json::to_string(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    fn classify_payment_target_inner(
        &self,
        target: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let classified = classify_smart_send_target(target, self.active_bitcoin_network(), trace_id)?;
        serde_json::to_string(&classified).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode SmartSendTargetClassification JSON")
        })
    }

    fn create_receive_address_inner(
        &self,
        slot: ProfileSlot,
        rail: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.security.guard_native_loaded_vault(trace_id)?;
        if slot == ProfileSlot::Shop && !self.security.has_loaded_shop_vault() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Shop vault is not provisioned"));
        }
        let backup_state = self.security.slot_backup_state(slot);
        if backup_state != WalletBackupState::Active {
            return Err(DomainError::new(
                ErrorCode::WalletBackupRequired,
                "app-runtime",
                trace_id,
            ));
        }

        let rail_norm = rail.trim().to_ascii_lowercase();
        if !matches!(rail_norm.as_str(), "bitcoin_l1" | "spark") {
            return Err(DomainError::new(
                ErrorCode::WalletInvoiceMalformed,
                "app-runtime",
                trace_id,
            )
            .with_detail("rail must be 'bitcoin_l1' or 'spark'"));
        }

        let now = self.security.now_unix();
        #[cfg(feature = "live-spark-sdk")]
        if let Some(live) = self.ensure_live_spark_connected(slot, trace_id) {
            let address = match rail_norm.as_str() {
                "bitcoin_l1" => live
                    .create_onchain_receive_address(now, trace_id)
                    .map_err(|e| stamp_trace(e, trace_id))?,
                _ => live
                    .create_spark_receive_address(now, trace_id)
                    .map_err(|e| stamp_trace(e, trace_id))?,
            };
            let payload = serde_json::json!({
                "slot": slot,
                "rail": rail_norm,
                "address": address,
            });
            return serde_json::to_string(&payload).map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            });
        }

        // CRIT-01 (Fund-Safety): NEVER fall back to unspendable synthetic `bc1q...` / `spark1...`
        // burn addresses when live networking is enabled and no live Spark node is connected!
        if self.is_live_network_enabled() {
            return Err(DomainError::new(
                ErrorCode::WalletSspUnreachable,
                "app-runtime",
                trace_id,
            )
            .with_detail(
                "live Bitcoin wallet node is not connected; refusing unowned receive address",
            ));
        }

        let address = self
            .wallet_for_slot(slot)
            .create_deterministic_receive_address(
                slot,
                &rail_norm,
                self.active_bitcoin_network(),
                now,
                backup_state,
                trace_id,
            )
            .map_err(|e| stamp_trace(e, trace_id))?;
        let payload = serde_json::json!({
            "slot": slot,
            "rail": rail_norm,
            "address": address,
        });
        serde_json::to_string(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    fn claim_community_lnurl_alias_inner(
        &self,
        slot: ProfileSlot,
        handle: &str,
        set_active: bool,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.security.guard_native_loaded_vault(trace_id)?;
        if slot == ProfileSlot::Shop && !self.security.has_loaded_shop_vault() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Shop vault is not provisioned"));
        }
        let backup_state = self.security.slot_backup_state(slot);
        if backup_state != WalletBackupState::Active {
            return Err(DomainError::new(
                ErrorCode::WalletBackupRequired,
                "app-runtime",
                trace_id,
            ));
        }
        if slot == ProfileSlot::Shop && set_active {
            self.security
                .guard_slot_spend_pin(ProfileSlot::Shop, trace_id)?;
        }

        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        let Some(alias_domain) = Self::community_optional_alias_domain(&active_comm) else {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("active community does not offer an optional Mode A/B LNURL alias"));
        };

        let norm_handle = normalize_and_validate_handle(handle, trace_id)?;
        let wire_resp = self.put_community_handle_if_live(
            &active_comm,
            slot,
            &norm_handle,
            "active",
            trace_id,
        )?;
        // SEC-SC-01: Strictly pin server echo to requested handle, active community alias_domain,
        // and `"active"` status — fail closed with ZERO local wallet/profile/outbox mutation!
        if let Some(ref wire) = wire_resp {
            let wire_dom = wire.lnurl_domain.trim().to_ascii_lowercase();
            if !wire.handle_normalized.eq_ignore_ascii_case(&norm_handle)
                || !wire_dom.eq_ignore_ascii_case(&alias_domain)
                || wire.status != "active"
            {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "app-runtime",
                    trace_id,
                )
                .with_detail(
                    "relay alias PUT response failed strict handle/domain/active echo pinning",
                ));
            }
        }
        let (effective_handle, effective_domain) = (norm_handle, alias_domain);

        let now = self.security.now_unix();
        let rec = self
            .wallet_for_slot(slot)
            .claim_community_lnurl_alias(
                slot,
                &effective_handle,
                &effective_domain,
                active_comm.address_rail_mode,
                set_active,
                backup_state,
                now,
                trace_id,
            )
            .map_err(|e| stamp_trace(e, trace_id))?;

        if set_active {
            if let Ok(mut p_guard) = self.profiles.lock() {
                let entry = p_guard.by_slot.entry(slot).or_default();
                entry.0.name = rec.handle.clone();
                entry.0.lud16 = Some(rec.lud16.clone());
                entry.0.nip05 = Some(rec.lud16.clone());
            }
            self.persist_profiles_state_if_configured(trace_id)?;
            if self.network.is_live_enabled() && !active_comm.relay_url.is_empty() {
                self.enqueue_updated_kind0_for_slot(slot, &active_comm, trace_id)?;
            }
        }

        let slot_dto = self.build_profile_slot_snapshot(slot, &active_comm, now);
        serde_json::to_string(&slot_dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode ProfileSlotSnapshotDto JSON")
        })
    }

    fn select_active_lightning_address_inner(
        &self,
        slot: ProfileSlot,
        source: ActiveLightningAddressSource,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.security.guard_native_loaded_vault(trace_id)?;
        if slot == ProfileSlot::Shop && !self.security.has_loaded_shop_vault() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Shop vault is not provisioned"));
        }
        let backup_state = self.security.slot_backup_state(slot);
        if backup_state != WalletBackupState::Active {
            return Err(DomainError::new(
                ErrorCode::WalletBackupRequired,
                "app-runtime",
                trace_id,
            ));
        }
        if slot == ProfileSlot::Shop {
            self.security
                .guard_slot_spend_pin(ProfileSlot::Shop, trace_id)?;
        }

        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        let now = self.security.now_unix();
        let rec = self
            .wallet_for_slot(slot)
            .select_active_lightning_address(slot, source, backup_state, now, trace_id)
            .map_err(|e| stamp_trace(e, trace_id))?;

        if let Ok(mut p_guard) = self.profiles.lock() {
            let entry = p_guard.by_slot.entry(slot).or_default();
            entry.0.name = rec.handle.clone();
            entry.0.lud16 = Some(rec.lud16.clone());
            entry.0.nip05 = Some(rec.lud16.clone());
        }
        self.persist_profiles_state_if_configured(trace_id)?;

        let slot_dto = self.build_profile_slot_snapshot(slot, &active_comm, now);
        serde_json::to_string(&slot_dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode ProfileSlotSnapshotDto JSON")
        })
    }

    fn format_escpos_receipt_inner(
        &self,
        receipt: &ReceiptDocument,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let bytes = format_escpos_receipt(receipt, trace_id)?;
        let escpos_base64 = encode_base64_standard(&bytes);
        let payload = serde_json::json!({
            "escpos_base64": escpos_base64,
            "byte_len": bytes.len(),
        });
        serde_json::to_string(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    fn drain_received_zap_receipts_inner(
        &self,
        slot: ProfileSlot,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.security.guard_native_loaded_vault(trace_id)?;
        if slot == ProfileSlot::Shop && !self.security.has_loaded_shop_vault() {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                "app-runtime",
                trace_id,
            )
            .with_detail("Shop vault is not provisioned"));
        }
        if self.security.slot_backup_state(slot) != WalletBackupState::Active {
            return Err(DomainError::new(
                ErrorCode::WalletBackupRequired,
                "app-runtime",
                trace_id,
            ));
        }

        #[cfg_attr(not(feature = "live-spark-sdk"), allow(unused_mut))]
        let mut receipt_ids: Vec<String> = Vec::new();
        #[cfg(feature = "live-spark-sdk")]
        if let Some(live) = self.ensure_live_spark_connected(slot, trace_id) {
            let active_relay_url = self
                .communities
                .lock()
                .map(|g| g.active().relay_url)
                .unwrap_or_default();
            if !active_relay_url.is_empty() {
                let drained = live
                    .drain_received_zap_receipts(trace_id)
                    .map_err(|e| stamp_trace(e, trace_id))?;
                for ev in drained {
                    if !is_local_community_zap_receipt_protected(&ev)
                        || verify_nostr_event_signature(&ev, trace_id).is_err()
                    {
                        continue;
                    }
                    let id = ev.id.clone();
                    if self
                        .enqueue_signed_event_to_outbox(
                            RelayScope::LocalCommunity,
                            &active_relay_url,
                            ev,
                            trace_id,
                        )
                        .unwrap_or(false)
                    {
                        receipt_ids.push(id);
                    }
                }
            }
        }

        let payload = serde_json::json!({
            "relayed_count": receipt_ids.len(),
            "receipt_ids": receipt_ids,
        });
        serde_json::to_string(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    /// Executes the full fail-closed 8-step `NIP-57` Zap flow (`SEC-P4S5-CODE-06` (a), Contract §1.2).
    #[allow(clippy::too_many_arguments)]
    fn execute_send_nip57_zap(
        &self,
        idempotency_key: &str,
        slot: ProfileSlot,
        recipient_pubkey: &str,
        recipient_lud16: &str,
        amount_sats: u64,
        scope: RelayScope,
        origin_scope: Option<RelayScope>,
        target_event_id: Option<&str>,
        target_address: Option<&str>,
        comment: &str,
        is_restricted_channel: bool,
        public_relays: &[String],
        confirmed_target_sha256: Option<&str>,
        relay_payout_target_updated_at_unix: Option<i64>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        // Step 1: Native surface, Decision A2 backup & slot-isolated Spend PIN gate (`SEC-P4S6-SPEC-02`)
        self.security.guard_slot_spend_pin(slot, trace_id)?;

        // Step 2: Input bounds & canonical target normalization (`SEC-P4S6-SPEC-04`)
        let idem = idempotency_key.trim();
        if idem.is_empty()
            || idem.len() > MAX_IDEMPOTENCY_KEY_LEN
            || idem.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, "app-runtime", trace_id)
                    .with_detail("idempotency_key must be 1..=128 printable ASCII graphic bytes"),
            );
        }
        if amount_sats == 0 || amount_sats > MAX_BOLT11_AMOUNT_SATS {
            return Err(
                DomainError::new(ErrorCode::WalletInvoiceMalformed, "app-runtime", trace_id)
                    .with_detail("amount_sats must be within 1..=100_000_000 sats"),
            );
        }
        let amount_msat = amount_sats.checked_mul(1_000).ok_or_else(|| {
            DomainError::new(ErrorCode::WalletInvoiceMalformed, "app-runtime", trace_id)
                .with_detail("amount_msat overflow")
        })?;
        if !is_canonical_hex64(recipient_pubkey) {
            return Err(
                DomainError::new(ErrorCode::ProfileMetadataInvalid, "app-runtime", trace_id)
                    .with_detail("recipient_pubkey must be canonical 64-char lowercase hex"),
            );
        }
        let (recipient_domain, canonical_lnurlp_url, target_sha256) =
            canonicalize_lnurl_recipient(recipient_lud16, trace_id)?;
        let lnurlp_url = Zeroizing::new(canonical_lnurlp_url);
        let classified_target = PayoutTargetClass::ReusableMerchantTarget { target_sha256 };

        if let Some(eid) = target_event_id {
            if !is_canonical_hex64(eid) {
                return Err(DomainError::new(
                    ErrorCode::WalletZapReceiptInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("target_event_id must be canonical 64-char lowercase hex"));
            }
        }
        if let Some(coord) = target_address {
            let valid_coord =
                parse_addressable_coord(coord).is_some_and(|(k, _, _)| is_zappable_addressable_kind(k));
            if !valid_coord {
                return Err(DomainError::new(
                    ErrorCode::WalletZapReceiptInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("target_address must be a zappable addressable coordinate"));
            }
        }

        let now_unix = self.security.now_unix();

        // Step 3: Customer-side target-bound 72h anti-swap gate BEFORE any outbound HTTP or wallet debit
        let pending_pin = self.verify_merchant_payout_pin_before_spend(
            Some(recipient_pubkey),
            &classified_target,
            relay_payout_target_updated_at_unix,
            confirmed_target_sha256,
            now_unix,
            trace_id,
        )?;

        // Step 4: Scope-enforced kind:9734 construction, Dual-Scope Firewall & known_private_relays union
        let (active_comm, known_private_relays) = {
            let c_guard = self.communities.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            (c_guard.active(), c_guard.known_private_origins())
        };
        let known_private_relay_refs: Vec<&str> =
            known_private_relays.iter().map(String::as_str).collect();
        let effective_origin = origin_scope.unwrap_or(scope);

        // SEC-P4S6-SPEC-03: Mode B & Mode C are ALWAYS external LNURL even on active_comm.lnurl_domain!
        let is_external_lnurl = active_comm.address_rail_mode
            != CommunityLnurlMode::SelfHostedCommunityLnurl
            || recipient_domain != active_comm.lnurl_domain;

        let effective_comment = Zeroizing::new(
            if scope == RelayScope::LocalCommunity && is_restricted_channel && is_external_lnurl {
                String::new()
            } else {
                comment.to_string()
            },
        );

        if effective_comment.chars().count() > MAX_ZAP_COMMENT_CHARS
            || has_forbidden_control_or_bidi(&effective_comment, false)
        {
            return Err(DomainError::new(
                ErrorCode::WalletZapReceiptInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("zap comment exceeds 140 chars or contains control/BiDi chars"));
        }
        reject_raw_html_or_script(&effective_comment, trace_id).map_err(|_| {
            DomainError::new(ErrorCode::WalletZapReceiptInvalid, "app-runtime", trace_id)
                .with_detail("HTML/script rejected in zap comment")
        })?;
        if contains_gps_pattern(&effective_comment.to_ascii_lowercase()) {
            return Err(
                DomainError::new(ErrorCode::ZeroGpsViolation, "app-runtime", trace_id)
                    .with_detail("GPS coordinate or map URL forbidden in zap comment"),
            );
        }

        let caller_slot_pubkey = self.security.loaded_slot_vault_pubkey(slot, trace_id)?;
        let mut tags: Vec<Vec<String>> = Vec::with_capacity(6);

        match scope {
            RelayScope::LocalCommunity => {
                if !public_relays.is_empty() {
                    return Err(DomainError::new(
                        ErrorCode::RelayScopeLeakBlocked,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("public_relays must be empty for LocalCommunity NIP-57 zaps"));
                }
                let canonical_comm_wss =
                    canonicalize_wss_relay_url(&active_comm.relay_url, trace_id)?;
                tags.push(vec!["-".to_string()]);
                tags.push(vec!["relays".to_string(), canonical_comm_wss]);
                tags.push(vec!["amount".to_string(), amount_msat.to_string()]);
                tags.push(vec!["p".to_string(), recipient_pubkey.to_string()]);
                if let Some(eid) = target_event_id {
                    tags.push(vec!["e".to_string(), eid.to_string()]);
                }
                if let Some(coord) = target_address {
                    tags.push(vec!["a".to_string(), coord.to_string()]);
                }

                let candidate = NostrEventEnvelope {
                    id: String::new(),
                    pubkey: caller_slot_pubkey,
                    created_at: now_unix,
                    kind: KIND_ZAP_REQUEST,
                    tags: tags.clone(),
                    content: (*effective_comment).clone(),
                    sig: String::new(),
                };
                validate_local_zap_request_9734(
                    &candidate,
                    &active_comm.relay_url,
                    is_restricted_channel,
                    is_external_lnurl,
                    trace_id,
                )?;
                validate_outbound_scope(
                    &candidate,
                    effective_origin,
                    RelayScope::LocalCommunity,
                    &known_private_relay_refs,
                    trace_id,
                )?;
                enforce_zero_gps_on_event(&candidate, trace_id)?;
            }
            RelayScope::PublicInternational => {
                if public_relays.is_empty() || public_relays.len() > MAX_PUBLIC_ZAP_RELAYS {
                    return Err(DomainError::new(
                        ErrorCode::RelayScopeLeakBlocked,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("PublicInternational NIP-57 zap requires 1..=8 public wss relays"));
                }
                let mut relays_tag = Vec::with_capacity(1 + public_relays.len());
                relays_tag.push("relays".to_string());
                for r in public_relays {
                    relays_tag.push(validate_public_wss_relay_url(r, trace_id)?);
                }
                tags.push(relays_tag);
                tags.push(vec!["amount".to_string(), amount_msat.to_string()]);
                tags.push(vec!["p".to_string(), recipient_pubkey.to_string()]);
                if let Some(eid) = target_event_id {
                    tags.push(vec!["e".to_string(), eid.to_string()]);
                }
                if let Some(coord) = target_address {
                    tags.push(vec!["a".to_string(), coord.to_string()]);
                }

                let candidate = NostrEventEnvelope {
                    id: String::new(),
                    pubkey: caller_slot_pubkey,
                    created_at: now_unix,
                    kind: KIND_ZAP_REQUEST,
                    tags: tags.clone(),
                    content: (*effective_comment).clone(),
                    sig: String::new(),
                };
                validate_public_zap_request_9734(
                    &candidate,
                    &known_private_relay_refs,
                    trace_id,
                )?;
                validate_outbound_scope(
                    &candidate,
                    effective_origin,
                    RelayScope::PublicInternational,
                    &known_private_relay_refs,
                    trace_id,
                )?;
                enforce_zero_gps_on_event(&candidate, trace_id)?;
            }
        }

        // Step 5: Slot-isolated BIP-340 Schnorr signing & Pre-HTTP 120s duplicate-payment guard
        let zap_request_event = self.security.sign_and_validate_egress_event_for_slot(
            slot,
            effective_origin,
            scope,
            &known_private_relay_refs,
            KIND_ZAP_REQUEST,
            tags,
            (*effective_comment).clone(),
            self.entropy.as_ref(),
            trace_id,
        )?;
        verify_nostr_event_signature(&zap_request_event, trace_id)?;

        let zap_request_json = Zeroizing::new(serde_json::to_string(&zap_request_event).map_err(
            |_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                    .with_detail("failed to serialize signed kind:9734 zap request JSON")
            },
        )?);
        let zap_request_sha256_hex = hex::encode(Sha256::digest(zap_request_json.as_bytes()));

        // Pre-HTTP 120s duplicate-payment guard (`SEC-P4S6-SPEC-08`)
        let attempt_seq = self.register_pre_http_zap_attempt(
            idem,
            slot,
            recipient_pubkey,
            target_event_id,
            target_address,
            amount_sats,
            now_unix,
            trace_id,
        )?;

        // Step 6: SSRF-pinned LNURL-Pay resolution & BOLT11 cryptographic binding verification.
        // If Step 6 fails deterministically BEFORE reaching Step 7 wallet debit, release the
        // pre-HTTP attempt record cleanly so transient/upstream errors don't wedge the user!
        let step6_outcome = (|| -> Result<(String, String, Zeroizing<String>), DomainError> {
            // 6a: Metadata fetch & strict NIP-57 / NIP-11 / anti-self-sign checks
            let metadata = fetch_lnurl_pay_metadata(
                self.lnurl_client.as_ref(),
                lnurlp_url.as_str(),
                trace_id,
            )
            .map_err(|err| stamp_trace(err, trace_id))?;

            if metadata.nostr_pubkey == recipient_pubkey {
                return Err(DomainError::new(
                    ErrorCode::WalletZapReceiptInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail(
                    "LNURL nostrPubkey cannot equal recipient_pubkey (anti-self-sign protection)",
                ));
            }

            if let Some(ref expected_pk) = active_comm.authoritative_lnurl_nostr_pubkey {
                if (recipient_domain == active_comm.lnurl_domain
                    || recipient_domain == DEFAULT_FALLBACK_LNURL_DOMAIN)
                    && metadata.nostr_pubkey != *expected_pk
                {
                    return Err(DomainError::new(
                        ErrorCode::WalletZapReceiptInvalid,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail(
                        "LNURL nostrPubkey disagrees with community NIP-11 authoritative_lnurl_nostr_pubkey",
                    ));
                }
            }

            if !effective_comment.is_empty() {
                let allowed_len = metadata.comment_allowed.unwrap_or(0) as usize;
                if allowed_len == 0 || effective_comment.chars().count() > allowed_len {
                    return Err(DomainError::new(
                        ErrorCode::WalletInvoiceMalformed,
                        "app-runtime",
                        trace_id,
                    )
                    .with_detail("LNURL server does not allow zap comment of requested length"));
                }
            }

            if amount_msat < metadata.min_sendable_msat || amount_msat > metadata.max_sendable_msat
            {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceMalformed,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("zap amount outside LNURL minSendable..=maxSendable bounds"));
            }

            // 6b: Callback invoice fetch
            let sep = if metadata.callback.contains('?') { '&' } else { '?' };
            let encoded_nostr = Zeroizing::new(percent_encode_rfc3986(zap_request_json.as_str()));
            let callback_url = Zeroizing::new(format!(
                "{}{sep}amount={amount_msat}&nostr={}",
                metadata.callback,
                encoded_nostr.as_str()
            ));
            let pr = fetch_lnurl_callback_invoice(
                self.lnurl_client.as_ref(),
                callback_url.as_str(),
                trace_id,
            )
            .map_err(|err| stamp_trace(err, trace_id))?;

            // 6c: BOLT11 cryptographic binding verification
            let parsed = parse_bolt11_for_nip57(pr.as_str(), trace_id)?;
            if parsed.amount_msat != Some(amount_msat) {
                return Err(DomainError::new(
                    ErrorCode::WalletPaymentTargetMismatch,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("LNURL BOLT11 invoice amount_msat disagrees with requested zap amount"));
            }
            if parsed.description_hash_hex != zap_request_sha256_hex {
                return Err(DomainError::new(
                    ErrorCode::WalletPaymentTargetMismatch,
                    "app-runtime",
                    trace_id,
                )
                .with_detail(
                    "LNURL BOLT11 description_hash does not match SHA-256 of signed kind:9734",
                ));
            }
            if parsed.is_expired_at(now_unix) {
                return Err(DomainError::new(
                    ErrorCode::WalletInvoiceExpired,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("LNURL returned an already-expired BOLT11 invoice"));
            }

            Ok((metadata.nostr_pubkey, parsed.payment_hash_hex, pr))
        })();

        let (lnurl_nostr_pubkey, bolt11_payment_hash, pr) = match step6_outcome {
            Ok(tuple) => tuple,
            Err(err) => {
                self.release_pre_http_zap_attempt(attempt_seq);
                return Err(err);
            }
        };

        // Step 7: Slot-isolated Spark wallet debit (`SEC-P4S6-SPEC-02`, `CR-M23-02` — NEVER hardcoding `self.wallet`!)
        let spend_auth = Zeroizing::new(format!("runtime-spend-auth-{now_unix}"));
        let sanitized_label = format!("Zap · {}", &recipient_pubkey[..8]);
        #[cfg(feature = "live-spark-sdk")]
        let payment_receipt = if let Some(live) = self.ensure_live_spark_connected(slot, trace_id) {
            live.execute_payment(
                idem,
                pr.as_str(),
                amount_sats,
                Some(spend_auth.as_str()),
                now_unix,
            )
            .map_err(|err| stamp_trace(err, trace_id))?
        } else {
            self.wallet_for_slot(slot)
                .execute_payment_with_label(
                    idem,
                    pr.as_str(),
                    amount_sats,
                    &sanitized_label,
                    Some(spend_auth.as_str()),
                    now_unix,
                )
                .map_err(|err| stamp_trace(err, trace_id))?
        };
        #[cfg(not(feature = "live-spark-sdk"))]
        let payment_receipt = self
            .wallet_for_slot(slot)
            .execute_payment_with_label(
                idem,
                pr.as_str(),
                amount_sats,
                &sanitized_label,
                Some(spend_auth.as_str()),
                now_unix,
            )
            .map_err(|err| stamp_trace(err, trace_id))?;

        // Step 8: Commit customer-side payout pin ONLY after payment succeeds & return DTO
        if matches!(
            payment_receipt.status,
            PaymentStatus::Settled | PaymentStatus::PendingVerification
        ) {
            self.commit_merchant_payout_pin_after_spend(pending_pin, trace_id)?;
        }

        let dto = SendNip57ZapReceiptDto {
            payment_receipt,
            zap_request_event,
            lnurl_nostr_pubkey,
            bolt11_payment_hash,
            scope,
        };
        serde_json::to_string(&dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode SendNip57ZapReceiptDto JSON")
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn register_pre_http_zap_attempt(
        &self,
        idempotency_key: &str,
        slot: ProfileSlot,
        recipient_pubkey: &str,
        target_event_id: Option<&str>,
        target_address: Option<&str>,
        amount_sats: u64,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<u64, DomainError> {
        let mut guard = self.recent_zap_attempts.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;

        // Prune expired attempts (`now - ts >= 120s`; keep if clock rolled backward!)
        let mut idx = 0usize;
        while idx < guard.len() {
            let elapsed = now_unix.saturating_sub(guard[idx].timestamp_unix);
            if elapsed >= PAYMENT_DUPLICATE_WINDOW_SECONDS as i64 {
                let mut expired = guard.remove(idx);
                expired.zeroize_fields();
            } else {
                idx += 1;
            }
        }

        let duplicate = guard.iter().any(|entry| {
            entry.idempotency_key == idempotency_key
                || (entry.slot == slot
                    && entry.recipient_pubkey == recipient_pubkey
                    && entry.target_event_id.as_deref() == target_event_id
                    && entry.target_address.as_deref() == target_address
                    && entry.amount_sats == amount_sats)
        });
        if duplicate {
            return Err(DomainError::new(
                ErrorCode::WalletDuplicatePaymentGuard,
                "app-runtime",
                trace_id,
            )
            .with_detail(
                "duplicate NIP-57 zap blocked within 120s pre-HTTP duplicate guard window",
            ));
        }

        while guard.len() >= MAX_RECENT_ZAP_ATTEMPTS {
            let mut oldest = guard.remove(0);
            oldest.zeroize_fields();
        }

        let seq = self.zap_attempt_seq.fetch_add(1, Ordering::SeqCst) + 1;
        guard.push(RecentZapAttempt {
            attempt_seq: seq,
            idempotency_key: idempotency_key.to_string(),
            slot,
            recipient_pubkey: recipient_pubkey.to_string(),
            target_event_id: target_event_id.map(ToString::to_string),
            target_address: target_address.map(ToString::to_string),
            amount_sats,
            timestamp_unix: now_unix,
        });
        Ok(seq)
    }

    fn release_pre_http_zap_attempt(&self, attempt_seq: u64) {
        if let Ok(mut guard) = self.recent_zap_attempts.lock() {
            if let Some(pos) = guard.iter().position(|e| e.attempt_seq == attempt_seq) {
                let mut removed = guard.remove(pos);
                removed.zeroize_fields();
            }
        }
    }

    /// Evaluates customer-side 72h anti-swap protection BEFORE any network call or wallet debit
    /// (`SEC-P4S6-SPEC-04`, Contract §2.4).
    fn verify_merchant_payout_pin_before_spend(
        &self,
        merchant_pubkey: Option<&str>,
        classified: &PayoutTargetClass,
        relay_payout_target_updated_at_unix: Option<i64>,
        confirmed_target_sha256: Option<&str>,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<Option<MerchantPayoutPinRecord>, DomainError> {
        if let Some(pk) = merchant_pubkey {
            if !is_canonical_hex64(pk) {
                return Err(DomainError::new(
                    ErrorCode::ProfileMetadataInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("merchant_pubkey must be canonical 64-char lowercase hex"));
            }
        }

        match (merchant_pubkey, classified) {
            (Some(pk), PayoutTargetClass::ReusableMerchantTarget { target_sha256 }) => {
                let stored_state = match self.persistence_port().get(NS_MERCHANT_PAYOUT_PINS, pk)? {
                    None => StoredPayoutPinState::Missing,
                    Some(bytes) => match decode_and_verify_payout_pin_record(&bytes, pk) {
                        Ok(rec) => StoredPayoutPinState::Valid(rec),
                        Err(_) => StoredPayoutPinState::Corrupt,
                    },
                };

                match evaluate_customer_payout_pin(
                    pk,
                    target_sha256,
                    &stored_state,
                    relay_payout_target_updated_at_unix,
                    false,
                    now_unix,
                    trace_id,
                )? {
                    PayoutPinDecision::Allow { next_record } => Ok(Some(next_record)),
                    PayoutPinDecision::RequireConfirmation {
                        expected_target_sha256,
                        ..
                    } => {
                        if self.try_consume_pending_confirmation(
                            Some(pk),
                            &expected_target_sha256,
                            confirmed_target_sha256,
                            now_unix,
                        ) {
                            match evaluate_customer_payout_pin(
                                pk,
                                target_sha256,
                                &stored_state,
                                relay_payout_target_updated_at_unix,
                                true,
                                now_unix,
                                trace_id,
                            )? {
                                PayoutPinDecision::Allow { next_record } => Ok(Some(next_record)),
                                PayoutPinDecision::RequireConfirmation {
                                    expected_target_sha256,
                                    ..
                                } => Err(self.issue_pending_confirmation_error(
                                    Some(pk),
                                    &expected_target_sha256,
                                    now_unix,
                                    trace_id,
                                )),
                            }
                        } else {
                            Err(self.issue_pending_confirmation_error(
                                Some(pk),
                                &expected_target_sha256,
                                now_unix,
                                trace_id,
                            ))
                        }
                    }
                }
            }
            // `merchant_pubkey == None` OR `EphemeralBolt11Mainnet`: NEVER reads/overwrites
            // `merchant_payout_pins`, yet STILL enforces 72h warning on `relay_payout_target_updated_at_unix`!
            (pk_opt, target_class) => {
                if let Some(relay_ts) = relay_payout_target_updated_at_unix {
                    if is_timestamp_within_72h_or_future(relay_ts, now_unix) {
                        let expected_hash = target_class.challenge_sha256();
                        if self.try_consume_pending_confirmation(
                            pk_opt,
                            expected_hash,
                            confirmed_target_sha256,
                            now_unix,
                        ) {
                            return Ok(None);
                        }
                        return Err(self.issue_pending_confirmation_error(
                            pk_opt,
                            expected_hash,
                            now_unix,
                            trace_id,
                        ));
                    }
                }
                Ok(None)
            }
        }
    }

    /// Commits a verified zero-PII [`MerchantPayoutPinRecord`] into `LocalPersistencePort`
    /// strictly AFTER payment settlement succeeds (`SEC-P4S6-SPEC-04`).
    fn commit_merchant_payout_pin_after_spend(
        &self,
        pending: Option<MerchantPayoutPinRecord>,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let Some(record) = pending else {
            return Ok(());
        };
        let encoded = serde_json::to_vec(&record).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode merchant payout pin record")
        })?;
        self.persistence_port()
            .put(NS_MERCHANT_PAYOUT_PINS, &record.merchant_pubkey_hex64, encoded)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn try_consume_pending_confirmation(
        &self,
        merchant_pubkey: Option<&str>,
        expected_target_sha256: &str,
        confirmed_target_sha256: Option<&str>,
        now_unix: i64,
    ) -> bool {
        let Some(provided) = confirmed_target_sha256 else {
            return false;
        };
        if !is_canonical_hex64(provided)
            || !constant_time_eq_bytes(provided.as_bytes(), expected_target_sha256.as_bytes())
        {
            return false;
        }

        let Ok(mut guard) = self.pending_payout_confirmations.lock() else {
            return false;
        };
        prune_expired_payout_confirmations(&mut guard, now_unix);
        let key = (
            merchant_pubkey.map(ToString::to_string),
            expected_target_sha256.to_string(),
        );
        if let Some(issued_at) = guard.remove(&key) {
            let age = now_unix.saturating_sub(issued_at);
            (0..=PENDING_PAYOUT_CONFIRMATION_TTL_SECONDS).contains(&age)
        } else {
            false
        }
    }

    fn issue_pending_confirmation_error(
        &self,
        merchant_pubkey: Option<&str>,
        expected_target_sha256: &str,
        now_unix: i64,
        trace_id: &str,
    ) -> DomainError {
        if let Ok(mut guard) = self.pending_payout_confirmations.lock() {
            prune_expired_payout_confirmations(&mut guard, now_unix);
            while guard.len() >= MAX_PENDING_PAYOUT_CONFIRMATIONS {
                if let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, issued)| **issued)
                    .map(|(k, _)| k.clone())
                {
                    if let Some(((mut pk_opt, mut hash), _)) = guard.remove_entry(&oldest_key) {
                        if let Some(ref mut pk) = pk_opt {
                            pk.zeroize();
                        }
                        hash.zeroize();
                    }
                } else {
                    break;
                }
            }
            guard.insert(
                (
                    merchant_pubkey.map(ToString::to_string),
                    expected_target_sha256.to_string(),
                ),
                now_unix,
            );
        }

        DomainError::new(
            ErrorCode::WalletPayoutTargetRecentlyChanged,
            "app-runtime",
            trace_id,
        )
        .with_detail(format!("confirm_target_sha256={expected_target_sha256}"))
    }

    fn wipe_classroom_state(&self) {
        let mut guard = self
            .classroom
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.zeroize_and_clear();
    }

    pub(crate) fn clear_classroom_state_for_community(&self, community_id: &str) {
        let mut guard = self
            .classroom
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear_community(community_id);
    }

    /// Caches a validated local `kind:30004` syllabus or `kind:30023` lesson event for the active
    /// community (strictly non-FFI Rust seam; rejects raw HTML/script fail-closed).
    pub fn cache_classroom_event(
        &self,
        event: NostrEventEnvelope,
        trace_id: &str,
    ) -> Result<bool, DomainError> {
        reject_raw_html_or_script(&event.content, trace_id)?;
        if let Some(title) = event.first_tag_value("title") {
            reject_raw_html_or_script(title, trace_id)?;
        }
        if let Some(summary) = event.first_tag_value("summary") {
            reject_raw_html_or_script(summary, trace_id)?;
        }
        if let Some(desc) = event.first_tag_value("description") {
            reject_raw_html_or_script(desc, trace_id)?;
        }
        match event.kind {
            KIND_CLASSROOM_SYLLABUS => Ok(self.ingest_classroom_syllabus_30004(&event, trace_id)),
            KIND_CLASSROOM_LESSON => Ok(self.ingest_classroom_lesson_30023(&event, trace_id)),
            _ => Err(
                DomainError::new(ErrorCode::RelayKindUnsupported, "app-runtime", trace_id)
                    .with_detail("expected kind:30004 syllabus or kind:30023 lesson"),
            ),
        }
    }

    fn persist_classroom_state_if_configured(&self, trace_id: &str) -> Result<(), DomainError> {
        if !self.is_native_storage_configured() {
            return Ok(());
        }
        let active_comm_id = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active()
            .community_id;
        if active_comm_id.is_empty() {
            return Ok(());
        }
        let persisted = {
            let guard = self.classroom.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let syllabi: BTreeMap<String, NostrEventEnvelope> = guard
                .syllabi_by_community
                .get(&active_comm_id)
                .map(|m| {
                    m.iter()
                        .take(MAX_CLASSROOM_COURSES_PER_COMMUNITY)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let lessons: BTreeMap<String, NostrEventEnvelope> = guard
                .lessons_by_community
                .get(&active_comm_id)
                .map(|m| {
                    m.iter()
                        .take(MAX_CLASSROOM_LESSONS_PER_COMMUNITY)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let completed_lessons: Vec<PersistedClassroomCompletedLesson> = guard
                .completed_lessons
                .iter()
                .filter(|(cid, _, _)| cid == &active_comm_id)
                .take(MAX_PERSISTED_CLASSROOM_COMPLETED_LESSONS)
                .map(|(_, course_id, lesson_id)| PersistedClassroomCompletedLesson {
                    course_id: course_id.clone(),
                    lesson_id: lesson_id.clone(),
                })
                .collect();
            let last_quiz_scores: Vec<PersistedClassroomQuizScore> = guard
                .last_quiz_scores
                .iter()
                .filter(|((cid, _, _), _)| cid == &active_comm_id)
                .take(MAX_PERSISTED_CLASSROOM_COMPLETED_LESSONS)
                .map(|((_, course_id, lesson_id), &score_pct)| PersistedClassroomQuizScore {
                    course_id: course_id.clone(),
                    lesson_id: lesson_id.clone(),
                    score_pct,
                })
                .collect();
            let saved_offline_courses: Vec<String> = guard
                .saved_offline_courses
                .iter()
                .filter(|(cid, _)| cid == &active_comm_id)
                .take(MAX_CLASSROOM_COURSES_PER_COMMUNITY)
                .map(|(_, course_id)| course_id.clone())
                .collect();
            let certificates: Vec<ClassroomCertificateDto> = guard
                .certificates
                .values()
                .filter(|(cid, _)| cid == &active_comm_id)
                .take(MAX_PERSISTED_CLASSROOM_CERTIFICATES)
                .map(|(_, cert)| cert.clone())
                .collect();
            let certificate_profile_visibility: BTreeMap<String, bool> = guard
                .certificate_profile_visibility
                .iter()
                .filter(|((cid, _), _)| cid == &active_comm_id)
                .take(MAX_PERSISTED_CLASSROOM_CERTIFICATES)
                .map(|((_, cert_id), &vis)| (cert_id.clone(), vis))
                .collect();
            let educator_progress_receipts_queued = guard
                .educator_progress_receipts_queued_by_community
                .get(&active_comm_id)
                .copied()
                .unwrap_or(0);
            let allowlisted_educators_by_course: BTreeMap<String, Vec<String>> = guard
                .allowlisted_educators_by_course
                .iter()
                .filter(|((cid, _), _)| cid == &active_comm_id)
                .take(MAX_CLASSROOM_COURSES_PER_COMMUNITY)
                .map(|((_, course_id), pks)| (course_id.clone(), pks.clone()))
                .collect();
            let paid_courses: Vec<String> = guard
                .paid_courses
                .iter()
                .filter(|(cid, _)| cid == &active_comm_id)
                .take(MAX_CLASSROOM_COURSES_PER_COMMUNITY)
                .map(|(_, course_id)| course_id.clone())
                .collect();
            let drip_clock_floor_unix = guard.drip_clock_floor.effective_drip_now_unix(0);
            PersistedClassroomState {
                community_id: active_comm_id,
                syllabi,
                lessons,
                completed_lessons,
                last_quiz_scores,
                saved_offline_courses,
                certificates,
                certificate_profile_visibility,
                educator_progress_receipts_queued,
                allowlisted_educators_by_course,
                paid_courses,
                drip_clock_floor_unix,
            }
        };
        let bytes = serde_json::to_vec(&persisted).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode classroom_state_v1")
        })?;
        self.persistence_port()
            .put(NS_APP_STATE, APP_STATE_KEY_CLASSROOM_STATE, bytes)
            .map_err(|err| stamp_trace(err, trace_id))
    }

    fn ingest_classroom_syllabus_30004(&self, ev: &NostrEventEnvelope, trace_id: &str) -> bool {
        if ev.kind != KIND_CLASSROOM_SYLLABUS {
            return false;
        }
        if reject_raw_html_or_script(&ev.content, trace_id).is_err() {
            return false;
        }
        for key in ["title", "name", "description", "summary"] {
            if let Some(val) = ev.first_tag_value(key) {
                if reject_raw_html_or_script(val, trace_id).is_err() {
                    return false;
                }
            }
        }
        let comm_id = self
            .communities
            .lock()
            .map(|g| g.active().community_id)
            .unwrap_or_default();
        if comm_id.is_empty() {
            return false;
        }
        let course_id = ev
            .first_tag_value("d")
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= MAX_CLASSROOM_ID_LEN)
            .unwrap_or(ev.id.as_str())
            .to_string();
        if course_id.is_empty() {
            return false;
        }
        {
            let Ok(mut guard) = self.classroom.lock() else {
                return false;
            };
            let by_course = guard.syllabi_by_community.entry(comm_id).or_default();
            if let Some(existing) = by_course.get(&course_id) {
                if ev.created_at < existing.created_at {
                    return false;
                }
            } else if by_course.len() >= MAX_CLASSROOM_COURSES_PER_COMMUNITY {
                return false;
            }
            by_course.insert(course_id, ev.clone());
        }
        let _ = self.persist_classroom_state_if_configured(trace_id);
        true
    }

    fn ingest_classroom_lesson_30023(&self, ev: &NostrEventEnvelope, trace_id: &str) -> bool {
        if ev.kind != KIND_CLASSROOM_LESSON {
            return false;
        }
        if reject_raw_html_or_script(&ev.content, trace_id).is_err() {
            return false;
        }
        for key in ["title", "summary"] {
            if let Some(val) = ev.first_tag_value(key) {
                if reject_raw_html_or_script(val, trace_id).is_err() {
                    return false;
                }
            }
        }
        let comm_id = self
            .communities
            .lock()
            .map(|g| g.active().community_id)
            .unwrap_or_default();
        if comm_id.is_empty() {
            return false;
        }
        let lesson_id = ev
            .first_tag_value("d")
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= MAX_CLASSROOM_ID_LEN)
            .unwrap_or(ev.id.as_str())
            .to_string();
        if lesson_id.is_empty() {
            return false;
        }
        {
            let Ok(mut guard) = self.classroom.lock() else {
                return false;
            };
            let by_lesson = guard.lessons_by_community.entry(comm_id).or_default();
            if let Some(existing) = by_lesson.get(&lesson_id) {
                if ev.created_at < existing.created_at {
                    return false;
                }
            } else if by_lesson.len() >= MAX_CLASSROOM_LESSONS_PER_COMMUNITY {
                return false;
            }
            by_lesson.insert(lesson_id, ev.clone());
        }
        let _ = self.persist_classroom_state_if_configured(trace_id);
        true
    }

    fn project_classroom_courses_for_community(
        &self,
        state: &ClassroomRuntimeState,
        active_comm: &CommunityStateDto,
        caller_roles_filter: Option<&[CommunityRole]>,
        now_unix: i64,
        trace_id: &str,
    ) -> Vec<ClassroomCourseDto> {
        let comm_id = &active_comm.community_id;
        if comm_id.is_empty() {
            return Vec::new();
        }
        let Some(syllabi) = state.syllabi_by_community.get(comm_id) else {
            return Vec::new();
        };

        let mut referenced_a_coords: BTreeSet<(String, String)> = BTreeSet::new();
        for syllabus in syllabi.values() {
            for a_val in syllabus.tag_values("a") {
                let mut parts = a_val.splitn(3, ':');
                if let (Some("30023"), Some(pk), Some(d_tag)) =
                    (parts.next(), parts.next(), parts.next())
                {
                    let clean_pk = pk.trim().to_ascii_lowercase();
                    let clean_d = d_tag.trim();
                    if is_canonical_hex64(&clean_pk) && !clean_d.is_empty() {
                        referenced_a_coords.insert((clean_pk, clean_d.to_string()));
                    }
                }
            }
        }

        let mut merged_lessons: BTreeMap<String, NostrEventEnvelope> = state
            .lessons_by_community
            .get(comm_id)
            .cloned()
            .unwrap_or_default();
        for ev in self.query_townsquare_feed(RelayScope::LocalCommunity) {
            if ev.kind == KIND_CLASSROOM_LESSON
                && reject_raw_html_or_script(&ev.content, trace_id).is_ok()
            {
                let lid = ev
                    .first_tag_value("d")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(ev.id.as_str())
                    .to_string();
                if !referenced_a_coords.contains(&(ev.pubkey.to_ascii_lowercase(), lid.clone())) {
                    continue;
                }
                let replace = merged_lessons
                    .get(&lid)
                    .is_none_or(|prev| ev.created_at >= prev.created_at);
                if replace {
                    merged_lessons.insert(lid, ev);
                }
            }
        }

        let mut courses = Vec::new();
        for (course_id, syllabus) in syllabi {
            let allowed_roles = parse_course_allowed_roles(syllabus);
            if let Some(caller_roles) = caller_roles_filter {
                if !can_learner_access_course(&allowed_roles, caller_roles) {
                    continue;
                }
            }

            let title = syllabus
                .first_tag_value("title")
                .or_else(|| syllabus.first_tag_value("name"))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Untitled Course")
                .to_string();
            let description = syllabus
                .first_tag_value("description")
                .or_else(|| syllabus.first_tag_value("summary"))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| syllabus.content.trim())
                .to_string();
            let cover_image_url = syllabus
                .first_tag_value("image")
                .and_then(|u| {
                    validate_pinned_community_blossom_url(u, &active_comm.blossom_url, trace_id)
                });
            let provenance_mode = match syllabus.first_tag_value("provenance") {
                Some("live_mirror") => CourseProvenanceMode::LiveMirror,
                Some("fork_adapt") => CourseProvenanceMode::ForkAdapt,
                _ => CourseProvenanceMode::Local,
            };
            let origin_community = syllabus
                .first_tag_value("origin_community")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if active_comm.name.trim().is_empty() {
                        "Local Community"
                    } else {
                        active_comm.name.trim()
                    }
                })
                .to_string();
            let edited_by_community = syllabus
                .first_tag_value("edited_by_community")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);

            let educator_pubkeys = resolve_course_educators(
                syllabus,
                provenance_mode,
                state
                    .allowlisted_educators_by_course
                    .get(&(comm_id.clone(), course_id.clone())),
            );

            // Resolve ordered lesson IDs from `["a", "30023:<pk>:<d>"]`, `["lesson", "<d>"]`,
            // and any cached `kind:30023` carrying `["course", "<course_id>"]`.
            let mut ordered_lesson_ids: Vec<String> = Vec::new();
            for a_val in syllabus.tag_values("a") {
                let mut parts = a_val.splitn(3, ':');
                if let (Some(kind_s), Some(_pk), Some(d_tag)) =
                    (parts.next(), parts.next(), parts.next())
                {
                    if kind_s == "30023" {
                        let clean_d = d_tag.trim();
                        if !clean_d.is_empty()
                            && !ordered_lesson_ids.iter().any(|existing| existing == clean_d)
                        {
                            ordered_lesson_ids.push(clean_d.to_string());
                        }
                    }
                }
            }
            for lesson_ref in syllabus.tag_values("lesson") {
                let clean = lesson_ref.trim();
                if !clean.is_empty() && !ordered_lesson_ids.iter().any(|existing| existing == clean)
                {
                    ordered_lesson_ids.push(clean.to_string());
                }
            }
            for (lid, lev) in &merged_lessons {
                if lev.first_tag_value("course") == Some(course_id.as_str())
                    && !ordered_lesson_ids.iter().any(|existing| existing == lid)
                {
                    ordered_lesson_ids.push(lid.clone());
                }
            }

            let mut lessons = Vec::new();
            for lid in ordered_lesson_ids {
                let Some(lesson_ev) = merged_lessons.get(&lid) else {
                    continue;
                };
                if reject_raw_html_or_script(&lesson_ev.content, trace_id).is_err() {
                    continue;
                }
                let l_title = lesson_ev
                    .first_tag_value("title")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Lesson")
                    .to_string();
                let l_summary = lesson_ev
                    .first_tag_value("summary")
                    .map(str::trim)
                    .unwrap_or("")
                    .to_string();
                let duration_label = lesson_ev
                    .first_tag_value("duration")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Self-paced")
                    .to_string();
                let quiz = lesson_ev
                    .first_tag_value("quiz_json")
                    .and_then(|raw| serde_json::from_str::<QuizSchemaV1>(raw).ok())
                    .filter(|q| {
                        q.schema_version == "1"
                            && !q.questions.is_empty()
                            && q.pass_threshold_pct <= 100
                            && q.questions.iter().all(|item| {
                                reject_raw_html_or_script(&item.prompt_plain_text, trace_id).is_ok()
                                    && item
                                        .explanation_plain_text
                                        .as_deref()
                                        .is_none_or(|e| reject_raw_html_or_script(e, trace_id).is_ok())
                                    && item.choices.iter().all(|c| {
                                        reject_raw_html_or_script(&c.text_plain_text, trace_id)
                                            .is_ok()
                                    })
                            })
                    });
                let format_label = lesson_ev
                    .first_tag_value("format")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(if quiz.is_some() { "Quiz" } else { "Reading" })
                    .to_string();

                let explicit_unlock = lesson_ev
                    .first_tag_value("unlock_at")
                    .and_then(|s| s.parse::<i64>().ok());
                let cohort_start = lesson_ev
                    .first_tag_value("cohort_start")
                    .and_then(|s| s.parse::<i64>().ok());
                let week_offset = lesson_ev
                    .first_tag_value("week_offset")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let (is_drip_locked, drip_unlock_days_remaining) =
                    if explicit_unlock.is_some() || cohort_start.is_some() {
                        let start = cohort_start.unwrap_or(0);
                        let locked = state
                            .drip_clock_floor
                            .check_lesson_unlocked(
                                now_unix,
                                start,
                                week_offset,
                                explicit_unlock,
                                false,
                                trace_id,
                            )
                            .is_err();
                        if locked {
                            let effective_unlock = explicit_unlock.unwrap_or_else(|| {
                                let offset_secs =
                                    i64::try_from(week_offset.saturating_mul(SECONDS_PER_WEEK))
                                        .unwrap_or(i64::MAX);
                                start.saturating_add(offset_secs)
                            });
                            let drip_now = state.drip_clock_floor.effective_drip_now_unix(now_unix);
                            let remaining_secs =
                                effective_unlock.saturating_sub(drip_now).max(1) as u64;
                            let days = remaining_secs.div_ceil(SECONDS_PER_DAY);
                            (true, u32::try_from(days).unwrap_or(u32::MAX))
                        } else {
                            (false, 0)
                        }
                    } else {
                        (false, 0)
                    };

                let has_assignment = lesson_ev
                    .first_tag_value("has_assignment")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
                let audio_url = lesson_ev.first_tag_value("audio_url").and_then(|u| {
                    validate_pinned_community_blossom_url(u, &active_comm.blossom_url, trace_id)
                });
                let audio_duration_label = lesson_ev
                    .first_tag_value("audio_duration")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let pdf_url = lesson_ev.first_tag_value("pdf_url").and_then(|u| {
                    validate_pinned_community_blossom_url(u, &active_comm.blossom_url, trace_id)
                });
                let pdf_title = lesson_ev
                    .first_tag_value("pdf_title")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let pdf_size_label = lesson_ev
                    .first_tag_value("pdf_size")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let blossom_video_url = lesson_ev
                    .first_tag_value("blossom_video_url")
                    .or_else(|| lesson_ev.first_tag_value("video_url"))
                    .and_then(|u| {
                        validate_pinned_community_blossom_url(u, &active_comm.blossom_url, trace_id)
                    });
                let lesson_key = (comm_id.clone(), course_id.clone(), lid.clone());
                let is_completed = state.completed_lessons.contains(&lesson_key);
                let last_quiz_score_pct = state.last_quiz_scores.get(&lesson_key).copied();

                lessons.push(ClassroomLessonDto {
                    id: lid,
                    course_id: course_id.clone(),
                    title: l_title,
                    summary: l_summary,
                    duration_label,
                    format_label,
                    markdown_body: lesson_ev.content.clone(),
                    is_completed,
                    is_drip_locked,
                    drip_unlock_days_remaining,
                    has_assignment,
                    audio_url,
                    audio_duration_label,
                    pdf_url,
                    pdf_title,
                    pdf_size_label,
                    blossom_video_url,
                    quiz,
                    last_quiz_score_pct,
                });
            }

            let reward_sats = syllabus
                .first_tag_value("reward_sats")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let reward_max_spots = syllabus
                .first_tag_value("reward_max_spots")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let reward_spots_claimed = syllabus
                .first_tag_value("reward_spots_claimed")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);

            let course_completed = !lessons.is_empty()
                && lessons.iter().all(|l| !l.is_drip_locked && l.is_completed);
            let learner_already_paid = state
                .paid_courses
                .contains(&(comm_id.clone(), course_id.clone()));
            let reward_status = compute_course_reward_status(
                reward_sats,
                reward_max_spots,
                reward_spots_claimed,
                course_completed,
                learner_already_paid,
            );

            let cert_opt = state
                .certificates
                .values()
                .find(|(c_comm, cert)| c_comm == comm_id && cert.course_id == *course_id)
                .map(|(_, cert)| cert);
            let certificate_id = cert_opt.map(|c| c.certificate_id.clone());
            let certificate_show_on_profile = cert_opt.is_some_and(|c| {
                state
                    .certificate_profile_visibility
                    .get(&(comm_id.clone(), c.certificate_id.clone()))
                    .copied()
                    .unwrap_or(c.show_on_profile)
            });

            courses.push(ClassroomCourseDto {
                id: course_id.clone(),
                title,
                description,
                cover_image_url,
                allowed_roles,
                provenance_mode,
                origin_community,
                edited_by_community,
                educator_pubkeys,
                saved_offline: state
                    .saved_offline_courses
                    .contains(&(comm_id.clone(), course_id.clone())),
                reward_sats,
                reward_max_spots,
                reward_spots_claimed,
                reward_status,
                certificate_id,
                certificate_show_on_profile,
                lessons,
            });
        }
        courses
    }

    fn query_classroom_overview_inner(
        &self,
        caller_roles: Option<Vec<CommunityRole>>,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| self.default_communities_state().active());
        if active_comm.community_id.is_empty() {
            let empty = ClassroomOverviewDto {
                courses: Vec::new(),
                certificates: Vec::new(),
                educator_progress_receipts_queued: 0,
            };
            return serde_json::to_string(&empty).map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            });
        }
        let now_unix = self.security.now_unix();
        let authoritative_roles = [active_comm.role];
        let effective_roles: Vec<CommunityRole> = match caller_roles {
            None => authoritative_roles.to_vec(),
            Some(requested) => requested
                .into_iter()
                .filter(|r| authoritative_roles.contains(r))
                .collect(),
        };
        let guard = self.classroom.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;
        let courses = self.project_classroom_courses_for_community(
            &guard,
            &active_comm,
            Some(&effective_roles),
            now_unix,
            trace_id,
        );
        let comm_id = &active_comm.community_id;
        let mut certificates: Vec<ClassroomCertificateDto> = guard
            .certificates
            .values()
            .filter(|(c_comm, _)| c_comm == comm_id)
            .map(|(_, cert)| {
                let mut cloned = cert.clone();
                if let Some(&vis) = guard
                    .certificate_profile_visibility
                    .get(&(comm_id.clone(), cloned.certificate_id.clone()))
                {
                    cloned.show_on_profile = vis;
                }
                cloned
            })
            .collect();
        certificates.sort_by(|a, b| {
            a.issued_at_unix
                .cmp(&b.issued_at_unix)
                .then_with(|| a.certificate_id.cmp(&b.certificate_id))
        });
        let educator_progress_receipts_queued = guard
            .educator_progress_receipts_queued_by_community
            .get(comm_id)
            .copied()
            .unwrap_or(0);
        drop(guard);

        let dto = ClassroomOverviewDto {
            courses,
            certificates,
            educator_progress_receipts_queued,
        };
        serde_json::to_string(&dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode ClassroomOverviewDto JSON")
        })
    }

    fn complete_classroom_lesson_inner(
        &self,
        course_id: &str,
        lesson_id: &str,
        quiz_answers: &BTreeMap<String, String>,
        supplied_educators: &[String],
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let clean_course_id = validate_classroom_id(course_id, trace_id)?;
        let clean_lesson_id = validate_classroom_id(lesson_id, trace_id)?;
        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| self.default_communities_state().active());
        if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before completing classroom lessons"));
        }
        let comm_id = active_comm.community_id.clone();
        let now_unix = self.security.now_unix();

        // Snapshot course projection under lock, then fail-closed on missing course / role ACL / quiz / recipients!
        let cached_course = {
            let guard = self.classroom.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let courses = self.project_classroom_courses_for_community(
                &guard,
                &active_comm,
                None,
                now_unix,
                trace_id,
            );
            courses.into_iter().find(|c| c.id == clean_course_id)
        };

        let Some(course) = cached_course else {
            return Err(DomainError::new(
                ErrorCode::ClassroomCurriculumMissingLesson,
                "app-runtime",
                trace_id,
            )
            .with_detail("course_id not found in active community classroom cache"));
        };
        if !can_learner_access_course(&course.allowed_roles, &[active_comm.role]) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("caller role lacks access to classroom course"));
        }

        let Some(lesson) = course.lessons.iter().find(|l| l.id == clean_lesson_id) else {
            return Err(DomainError::new(
                ErrorCode::ClassroomCurriculumMissingLesson,
                "app-runtime",
                trace_id,
            )
            .with_detail("lesson_id not found in cached course syllabus"));
        };
        if lesson.is_drip_locked {
            return Err(DomainError::new(
                ErrorCode::ClassroomDripLocked,
                "app-runtime",
                trace_id,
            )
            .with_detail("classroom lesson is still drip-locked"));
        }

        let mut quiz_result = None;
        if let Some(ref quiz) = lesson.quiz {
            let eval = evaluate_quiz_v1(quiz, quiz_answers, trace_id)?;
            if let Ok(mut guard) = self.classroom.lock() {
                guard.last_quiz_scores.insert(
                    (
                        comm_id.clone(),
                        clean_course_id.clone(),
                        clean_lesson_id.clone(),
                    ),
                    eval.score_pct,
                );
            }
            if !eval.passed {
                self.persist_classroom_state_if_configured(trace_id)?;
                let fail_dto = ClassroomLessonCompletionResultDto {
                    course_id: clean_course_id,
                    lesson_id: clean_lesson_id,
                    completed: false,
                    quiz_result: Some(eval),
                    progress_receipt_encrypted: false,
                    progress_recipient_count: 0,
                    course_completed_now: false,
                    certificate: None,
                };
                return serde_json::to_string(&fail_dto).map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                });
            }
            quiz_result = Some(eval);
        }

        // Validate educator recipients strictly against authoritative local course allowlist (ZERO self-allowlist!).
        let course_allowlist = course.educator_pubkeys.clone();
        let target_educators = if !supplied_educators.is_empty() {
            let normalized = normalize_and_validate_hex64_pubkeys(supplied_educators, trace_id)?;
            validate_homework_recipients(&normalized, &course_allowlist, trace_id)?;
            dedup_preserve_order(normalized)
        } else if !course_allowlist.is_empty() {
            if course_allowlist.len() > MAX_COURSE_EDUCATORS_FANOUT {
                return Err(DomainError::new(
                    ErrorCode::ClassroomHomeworkRecipientInvalid,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("course educator allowlist exceeds fanout cap"));
            }
            dedup_preserve_order(course_allowlist)
        } else {
            Vec::new()
        };

        // Queue real NIP-44 v2 / NIP-59 (`kind:1059`) progress receipt per verified local educator (`CR-SB-08`)!
        let mut progress_recipient_count: u32 = 0;
        if !target_educators.is_empty() {
            let learner_pk = self.security.loaded_vault_pubkey(trace_id)?;
            let progress_body = serde_json::json!({
                "type": "classroom_progress",
                "course_id": clean_course_id,
                "lesson_id": clean_lesson_id,
                "completed_at_unix": now_unix,
            })
            .to_string();
            for educator_pk in &target_educators {
                let rumor = build_unsigned_nip59_rumor(
                    &learner_pk,
                    now_unix,
                    14,
                    vec![
                        vec!["p".to_string(), educator_pk.clone()],
                        vec!["t".to_string(), "classroom-progress".to_string()],
                        vec!["course".to_string(), clean_course_id.clone()],
                        vec!["lesson".to_string(), clean_lesson_id.clone()],
                    ],
                    progress_body.clone(),
                );
                enforce_zero_gps_on_event(&rumor, trace_id)?;
                let gift_wrap = self.security.create_nip59_gift_wrap(
                    &rumor,
                    educator_pk,
                    now_unix,
                    self.entropy.as_ref(),
                    trace_id,
                )?;
                let _ = self.enqueue_signed_event_to_outbox(
                    RelayScope::LocalCommunity,
                    &active_comm.relay_url,
                    gift_wrap,
                    trace_id,
                )?;
                progress_recipient_count = progress_recipient_count.saturating_add(1);
            }
        }

        // Commit completion + increment receipt counter + mint NIP-58 certificate if course is now 100% done!
        let learner_pk_opt = self.security.loaded_vault_pubkey(trace_id).ok();
        let mut course_completed_now = false;
        let mut certificate: Option<ClassroomCertificateDto> = None;

        {
            let mut guard = self.classroom.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            guard.completed_lessons.insert((
                comm_id.clone(),
                clean_course_id.clone(),
                clean_lesson_id.clone(),
            ));
            if progress_recipient_count > 0 {
                let counter = guard
                    .educator_progress_receipts_queued_by_community
                    .entry(comm_id.clone())
                    .or_insert(0);
                *counter = counter.saturating_add(progress_recipient_count);
            }

            // CR-TAB3-02: Require ALL lessons of the course (including none remaining drip-locked) to be completed!
            let all_lessons_done = !course.lessons.is_empty()
                && course.lessons.iter().all(|l| {
                    !l.is_drip_locked
                        && guard.completed_lessons.contains(&(
                            comm_id.clone(),
                            clean_course_id.clone(),
                            l.id.clone(),
                        ))
                });
            if all_lessons_done {
                let existing_cert = guard
                    .certificates
                    .values()
                    .find(|(c_comm, cert)| {
                        c_comm == &comm_id && cert.course_id == clean_course_id
                    })
                    .map(|(_, cert)| cert.clone());
                if let Some(mut cert) = existing_cert {
                    if let Some(&vis) = guard
                        .certificate_profile_visibility
                        .get(&(comm_id.clone(), cert.certificate_id.clone()))
                    {
                        cert.show_on_profile = vis;
                    }
                    certificate = Some(cert);
                } else {
                    let learner_seed = learner_pk_opt.as_deref().unwrap_or("learner");
                    let cert_digest = sha256_hex(
                        format!("{comm_id}:{clean_course_id}:{learner_seed}").as_bytes(),
                    );
                    let slug_prefix: String = clean_course_id
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                        .take(64)
                        .collect();
                    let slug_part = if slug_prefix.is_empty() {
                        "course".to_string()
                    } else {
                        slug_prefix
                    };
                    let certificate_id =
                        format!("cert-{slug_part}-{}", &cert_digest[..12]);
                    let show_on_profile = guard
                        .certificate_profile_visibility
                        .get(&(comm_id.clone(), certificate_id.clone()))
                        .copied()
                        .unwrap_or(false);
                    let learner_already_paid = guard
                        .paid_courses
                        .contains(&(comm_id.clone(), clean_course_id.clone()));
                    let reward_status = compute_course_reward_status(
                        course.reward_sats,
                        course.reward_max_spots,
                        course.reward_spots_claimed,
                        true,
                        learner_already_paid,
                    );
                    let educator_name = guard
                        .syllabi_by_community
                        .get(&comm_id)
                        .and_then(|m| m.get(&clean_course_id))
                        .and_then(|ev| ev.first_tag_value("educator_name"))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("Community Educator")
                        .to_string();
                    let cert = ClassroomCertificateDto {
                        certificate_id: certificate_id.clone(),
                        course_id: clean_course_id.clone(),
                        course_title: course.title.clone(),
                        community_name: active_comm.name.clone(),
                        educator_name,
                        issued_at_unix: now_unix,
                        show_on_profile,
                        reward_sats: course.reward_sats,
                        reward_status,
                    };
                    guard
                        .certificates
                        .insert(certificate_id, (comm_id.clone(), cert.clone()));
                    course_completed_now = true;
                    certificate = Some(cert);
                }
            }
        }

        self.persist_classroom_state_if_configured(trace_id)?;

        let result_dto = ClassroomLessonCompletionResultDto {
            course_id: clean_course_id,
            lesson_id: clean_lesson_id,
            completed: true,
            quiz_result,
            progress_receipt_encrypted: progress_recipient_count > 0,
            progress_recipient_count,
            course_completed_now,
            certificate,
        };
        serde_json::to_string(&result_dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode ClassroomLessonCompletionResultDto JSON")
        })
    }

    fn submit_classroom_homework_inner(
        &self,
        course_id: &str,
        lesson_id: &str,
        message_plain_text: &str,
        attachment_sha256: Option<&str>,
        supplied_educators: &[String],
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let clean_course_id = validate_classroom_id(course_id, trace_id)?;
        let clean_lesson_id = validate_classroom_id(lesson_id, trace_id)?;

        let trimmed = message_plain_text.trim();
        reject_raw_html_or_script(trimmed, trace_id)?;
        if trimmed.is_empty()
            || trimmed.chars().count() > MAX_CLASSROOM_HOMEWORK_CHARS
            || has_forbidden_control_or_bidi(trimmed, true)
        {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("homework message_plain_text must be 1..=4000 clean chars"));
        }
        if contains_gps_pattern(&trimmed.to_ascii_lowercase()) {
            return Err(DomainError::new(
                ErrorCode::ZeroGpsViolation,
                "app-runtime",
                trace_id,
            )
            .with_detail("GPS coordinates forbidden in classroom homework"));
        }
        if let Some(digest) = attachment_sha256 {
            if !is_canonical_hex64(digest) {
                return Err(DomainError::new(
                    ErrorCode::BlossomHashMismatch,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("attachment_sha256 must be canonical 64-char lowercase hex"));
            }
        }

        let learner_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| self.default_communities_state().active());
        if active_comm.community_id.is_empty() || active_comm.relay_url.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before submitting classroom homework"));
        }
        let comm_id = active_comm.community_id.clone();
        let now_unix = self.security.now_unix();

        let (allowed_roles, course_allowlist) = {
            let guard = self.classroom.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let Some(syl) = guard
                .syllabi_by_community
                .get(&comm_id)
                .and_then(|m| m.get(&clean_course_id))
            else {
                return Err(DomainError::new(
                    ErrorCode::ClassroomCurriculumMissingLesson,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("course_id not found in active community classroom cache"));
            };
            let provenance_mode = match syl.first_tag_value("provenance") {
                Some("live_mirror") => CourseProvenanceMode::LiveMirror,
                Some("fork_adapt") => CourseProvenanceMode::ForkAdapt,
                _ => CourseProvenanceMode::Local,
            };
            let explicit = guard
                .allowlisted_educators_by_course
                .get(&(comm_id.clone(), clean_course_id.clone()));
            let allowed = parse_course_allowed_roles(syl);
            let educators = resolve_course_educators(syl, provenance_mode, explicit);
            (allowed, educators)
        };

        if !can_learner_access_course(&allowed_roles, &[active_comm.role]) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("caller role lacks access to classroom course"));
        }
        if course_allowlist.is_empty() {
            return Err(DomainError::new(
                ErrorCode::ClassroomHomeworkRecipientInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("course has no allowlisted local community educators"));
        }

        let candidates = if !supplied_educators.is_empty() {
            normalize_and_validate_hex64_pubkeys(supplied_educators, trace_id)?
        } else {
            course_allowlist.clone()
        };

        validate_homework_recipients(&candidates, &course_allowlist, trace_id)?;
        let target_educators = dedup_preserve_order(candidates);

        let mut envelope_count: u32 = 0;
        for educator_pk in &target_educators {
            let mut rumor_tags = vec![
                vec!["p".to_string(), educator_pk.clone()],
                vec!["t".to_string(), "classroom-homework".to_string()],
                vec!["course".to_string(), clean_course_id.clone()],
                vec!["lesson".to_string(), clean_lesson_id.clone()],
            ];
            if let Some(digest) = attachment_sha256 {
                rumor_tags.push(vec!["x".to_string(), digest.to_string()]);
            }
            let rumor = build_unsigned_nip59_rumor(
                &learner_pk,
                now_unix,
                14,
                rumor_tags,
                trimmed.to_string(),
            );
            enforce_zero_gps_on_event(&rumor, trace_id)?;
            let gift_wrap = self.security.create_nip59_gift_wrap(
                &rumor,
                educator_pk,
                now_unix,
                self.entropy.as_ref(),
                trace_id,
            )?;
            let _ = self.enqueue_signed_event_to_outbox(
                RelayScope::LocalCommunity,
                &active_comm.relay_url,
                gift_wrap,
                trace_id,
            )?;
            envelope_count = envelope_count.saturating_add(1);
        }

        self.persist_classroom_state_if_configured(trace_id)?;

        let dto = ClassroomHomeworkSubmissionResultDto {
            course_id: clean_course_id,
            lesson_id: clean_lesson_id,
            encrypted_envelope_count: envelope_count,
            recipient_count: envelope_count,
        };
        serde_json::to_string(&dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode ClassroomHomeworkSubmissionResultDto JSON")
        })
    }

    fn toggle_course_offline_saved_inner(
        &self,
        course_id: &str,
        saved_offline: bool,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let clean_course_id = validate_classroom_id(course_id, trace_id)?;
        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| self.default_communities_state().active());
        let comm_id = active_comm.community_id;
        if comm_id.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before toggling offline classroom storage"));
        }
        {
            let mut guard = self.classroom.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let Some(syl) = guard
                .syllabi_by_community
                .get(&comm_id)
                .and_then(|m| m.get(&clean_course_id))
            else {
                return Err(DomainError::new(
                    ErrorCode::ClassroomCurriculumMissingLesson,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("course_id not found in active community classroom cache"));
            };
            let allowed_roles = parse_course_allowed_roles(syl);
            if !can_learner_access_course(&allowed_roles, &[active_comm.role]) {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("caller role lacks access to classroom course"));
            }
            let key = (comm_id, clean_course_id.clone());
            if saved_offline {
                guard.saved_offline_courses.insert(key);
            } else {
                guard.saved_offline_courses.remove(&key);
            }
        }
        self.persist_classroom_state_if_configured(trace_id)?;
        Ok(serde_json::json!({
            "course_id": clean_course_id,
            "saved_offline": saved_offline,
        })
        .to_string())
    }

    fn toggle_certificate_on_profile_inner(
        &self,
        certificate_id: &str,
        show_on_profile: bool,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let clean_cert_id = validate_classroom_id(certificate_id, trace_id)?;
        let comm_id = self
            .communities
            .lock()
            .map(|g| g.active().community_id)
            .unwrap_or_default();
        if comm_id.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "app-runtime",
                trace_id,
            )
            .with_detail("join a community before toggling certificate profile visibility"));
        }
        {
            let mut guard = self.classroom.lock().map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            })?;
            let Some((owner_comm, cert)) = guard.certificates.get_mut(&clean_cert_id) else {
                return Err(DomainError::new(
                    ErrorCode::ClassroomCurriculumMissingLesson,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("certificate_id not found in active community classroom cache"));
            };
            if *owner_comm != comm_id {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("certificate belongs to a different community"));
            }
            cert.show_on_profile = show_on_profile;
            // CR-SC-NB-04: Bound `certificate_profile_visibility` strictly to `<= 64` entries!
            let key = (comm_id, clean_cert_id.clone());
            if !guard.certificate_profile_visibility.contains_key(&key)
                && guard.certificate_profile_visibility.len()
                    >= MAX_PERSISTED_CLASSROOM_CERTIFICATES
            {
                return Err(DomainError::new(
                    ErrorCode::RelayRateLimited,
                    "app-runtime",
                    trace_id,
                )
                .with_detail("certificate profile visibility map reached bounded cap"));
            }
            guard
                .certificate_profile_visibility
                .insert(key, show_on_profile);
        }
        self.persist_classroom_state_if_configured(trace_id)?;
        Ok(serde_json::json!({
            "certificate_id": clean_cert_id,
            "show_on_profile": show_on_profile,
        })
        .to_string())
    }
}

fn validate_classroom_id(raw: &str, trace_id: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CLASSROOM_ID_LEN
        || has_forbidden_control_or_bidi(trimmed, false)
    {
        return Err(DomainError::new(
            ErrorCode::ProfileMetadataInvalid,
            "app-runtime",
            trace_id,
        )
        .with_detail("classroom identifier must be 1..=128 clean characters"));
    }
    Ok(trimmed.to_string())
}

fn normalize_and_validate_hex64_pubkeys(
    raw_list: &[String],
    trace_id: &str,
) -> Result<Vec<String>, DomainError> {
    let mut out = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        let lower = raw.trim().to_ascii_lowercase();
        if !is_canonical_hex64(&lower) {
            return Err(DomainError::new(
                ErrorCode::ClassroomHomeworkRecipientInvalid,
                "app-runtime",
                trace_id,
            )
            .with_detail("educator pubkey must be canonical 64-char hex"));
        }
        out.push(lower);
    }
    Ok(out)
}

fn dedup_preserve_order(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

fn resolve_course_educators(
    syllabus: &NostrEventEnvelope,
    provenance_mode: CourseProvenanceMode,
    explicit_allowlist: Option<&Vec<String>>,
) -> Vec<String> {
    // SEC-T3-05: When an authoritative local allowlist is configured, use ONLY it (never union syllabus tags!).
    if let Some(local_allowlist) = explicit_allowlist {
        let mut pinned = Vec::new();
        for raw in local_allowlist {
            let lower = raw.trim().to_ascii_lowercase();
            if is_canonical_hex64(&lower)
                && !pinned.contains(&lower)
                && pinned.len() < MAX_COURSE_EDUCATORS_FANOUT
            {
                pinned.push(lower);
            }
        }
        if !pinned.is_empty() {
            return pinned;
        }
    }

    // SEC-T3-05 / ADR-0006 §4.4 #3 & §9.3: LiveMirror courses NEVER fall back to upstream Origin Community X pubkeys!
    if provenance_mode == CourseProvenanceMode::LiveMirror {
        return Vec::new();
    }

    let mut educators = Vec::new();
    for raw in syllabus.tag_values("educator") {
        let lower = raw.trim().to_ascii_lowercase();
        if is_canonical_hex64(&lower)
            && !educators.contains(&lower)
            && educators.len() < MAX_COURSE_EDUCATORS_FANOUT
        {
            educators.push(lower);
        }
    }
    if educators.is_empty() {
        let author_lower = syllabus.pubkey.trim().to_ascii_lowercase();
        if is_canonical_hex64(&author_lower) {
            educators.push(author_lower);
        }
    }
    educators
}

fn prune_expired_payout_confirmations(
    map: &mut BTreeMap<(Option<String>, String), i64>,
    now_unix: i64,
) {
    map.retain(|_, issued_at| {
        let age = now_unix.saturating_sub(*issued_at);
        (0..=PENDING_PAYOUT_CONFIRMATION_TTL_SECONDS).contains(&age)
    });
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Pure RFC 3986 percent-encoder for LNURL callback query values (`nostr=<kind:9734 JSON>`).
fn percent_encode_rfc3986(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input.as_bytes() {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0x0f)] as char);
        }
    }
    out
}

/// Returns `true` iff `raw` matches a reserved community trust title (`SEC-SB-01` / `CR-SB-01`)
/// that untrusted remote `kind:0` metadata MUST NEVER self-assert as `role_badge`.
fn is_reserved_trust_role_badge(raw: &str) -> bool {
    let collapsed = raw
        .trim()
        .to_ascii_lowercase()
        .split(|c: char| c.is_whitespace() || c == '_' || c == '-')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    matches!(
        collapsed.as_str(),
        "owner"
            | "board admin"
            | "moderator"
            | "steward"
            | "community steward"
            | "verified merchant"
            | "shop profile"
            | "merchant"
            | "admin"
            | "educator"
    )
}

/// Deterministic priority sort for `LocalCommunity` event batches (`SEC-SB-02`):
/// `kind:0 -> kind:30078 -> normal -> kind:5`, tie-breaking strictly by `(created_at ASC, id ASC)`.
fn sort_local_community_events_deterministic(events: &mut [NostrEventEnvelope]) {
    events.sort_by(|a, b| {
        let prio = |kind: u16| -> u8 {
            match kind {
                0 => 0,
                30078 => 1,
                5 => 3,
                _ => 2,
            }
        };
        prio(a.kind)
            .cmp(&prio(b.kind))
            .then_with(|| a.created_at.cmp(&b.created_at))
            .then_with(|| a.id.cmp(&b.id))
    });
}

fn zeroize_market_listing(item: &mut MarketListingDto) {
    item.id.zeroize();
    item.listing_id.zeroize();
    item.author_pubkey.zeroize();
    item.community_id.zeroize();
    item.title.zeroize();
    item.description.zeroize();
    item.price_sats = 0;
    item.price_amount_str.zeroize();
    item.currency.zeroize();
    if let Some(ref mut v) = item.category {
        v.zeroize();
    }
    item.category = None;
    if let Some(ref mut v) = item.discount_label {
        v.zeroize();
    }
    item.discount_label = None;
    if let Some(ref mut v) = item.image_ref {
        v.zeroize();
    }
    item.image_ref = None;
    for v in &mut item.image_refs {
        v.zeroize();
    }
    item.image_refs.clear();
    for v in &mut item.tags {
        v.zeroize();
    }
    item.tags.clear();
    item.stock_mode = MarketStockMode::default();
    item.fulfillment_mode = MarketFulfillmentMode::default();
    item.payment_preference = MarketPaymentPreference::default();
    item.status = MarketListingStatus::default();
    if let Some(ref mut v) = item.pickup_area {
        v.zeroize();
    }
    item.pickup_area = None;
    item.expires_at_unix = None;
    item.created_at_unix = 0;
    zeroize_envelope(&mut item.event);
}

fn zeroize_envelope(ev: &mut NostrEventEnvelope) {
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

fn stamp_trace(mut err: DomainError, trace_id: &str) -> DomainError {
    err.trace_id = trace_id.to_string();
    err
}

/// Verifies that a `kind: 9735` Zap Receipt is NIP-70 protected for `RelayScope::LocalCommunity`
/// (`SEC-M23-07`, `LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md` §2.1 #3):
/// external Breez-signed `kind: 9735` receipts omit outer `["-"]` and instead carry `["-"]` inside
/// their embedded `description` (`kind: 9734`) with a canonical community `relays` tag.
#[cfg_attr(not(any(test, feature = "live-spark-sdk")), allow(dead_code))]
#[must_use]
pub(crate) fn is_local_community_zap_receipt_protected(ev: &NostrEventEnvelope) -> bool {
    if ev.kind != KIND_ZAP_RECEIPT {
        return false;
    }
    ev.has_nip70_protected_tag() || is_valid_local_zap_receipt_wrapper(ev)
}

fn encode_receipt(receipt: &PaymentReceipt, trace_id: &str) -> Result<String, DomainError> {
    serde_json::to_string(receipt).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            .with_detail("failed to encode PaymentReceipt JSON")
    })
}

fn encode_base64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use core_custody::verify_nostr_event_signature;
    use core_types::ClassroomRewardStatus;
    use test_doubles::{SeededDeterministicRng, VirtualClock};

    #[test]
    fn cr_ft2_03_byo_without_prior_handle_reset_unclaimed_allows_publish_profile_metadata() {
        let clock = Arc::new(VirtualClock::new(1_700_700_000));
        let rng = Arc::new(SeededDeterministicRng::new(7203));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));

        // 1. Personal slot: provision -> backup quiz (Active) -> BYO (NO prior community handle)
        //    -> ResetToCommunityLightningAddress (Unclaimed, handle == "") -> PublishProfileMetadata!
        let personal_pk = rt
            .provision_native_account(rng.as_ref(), "246810", "t-cr03-p-prov")
            .unwrap();
        let p_words = rt
            .security()
            .wallet_words_for_backup("t-cr03-p-words")
            .unwrap()
            .words()
            .to_vec();
        assert_eq!(
            rt.complete_backup_quiz(
                [0, 5, 11],
                [&p_words[0], &p_words[5], &p_words[11]],
                "t-cr03-p-quiz",
            )
            .unwrap(),
            WalletBackupState::Active
        );
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::UnlockSpendPin {
                    pin: RedactedPin::from("246810"),
                },
                "t-cr03-p-pin",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::SetCustomByoLightningAddress {
                    slot: ProfileSlot::Personal,
                    lud16: "neighbor@pay.example".to_string(),
                },
                "t-cr03-p-byo",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let p_reset_msg = match rt.execute_command(
            RuntimeCommand::ResetToCommunityLightningAddress {
                slot: ProfileSlot::Personal,
            },
            "t-cr03-p-reset",
        ) {
            RuntimeCommandResponse::Ok { message } => message,
            other => panic!("expected Ok on Personal reset, got {other:?}"),
        };
        let p_reset_json: serde_json::Value = serde_json::from_str(&p_reset_msg).unwrap();
        assert_eq!(p_reset_json["state"], "UNCLAIMED");
        assert!(p_reset_json["handle"].is_null());

        let p_ev_json = match rt.execute_command(
            RuntimeCommand::PublishProfileMetadata {
                slot: ProfileSlot::Personal,
                display_name: "Grace Wanjiku".to_string(),
                about: "Local neighbor".to_string(),
                picture_url: None,
                banner_url: None,
                clear_picture: false,
                clear_banner: false,
                website: None,
                neighborhood_label: Some("Local Hub".to_string()),
                linked_shop_pubkey: None,
                linked_owner_pubkey: None,
            },
            "t-cr03-p-pub",
        ) {
            RuntimeCommandResponse::Ok { message } => message,
            other => panic!("Personal PublishProfileMetadata after Unclaimed reset failed: {other:?}"),
        };
        let p_ev: NostrEventEnvelope = serde_json::from_str(&p_ev_json).unwrap();
        verify_nostr_event_signature(&p_ev, "t-cr03-p-sig").unwrap();
        let p_meta: NostrProfileMetadata = serde_json::from_str(&p_ev.content).unwrap();
        assert_eq!(p_meta.name, format!("member_{}", &personal_pk[..8]));
        assert!(p_meta.lud16.is_none());
        assert!(p_meta.nip05.is_none());

        // 2. Shop slot: same sequence with Shop vault & Shop Spend PIN -> PublishProfileMetadata succeeds!
        let shop_pk = rt
            .provision_shop_account(rng.as_ref(), "975310", "t-cr03-s-prov")
            .unwrap();
        let s_words = rt
            .security()
            .shop_wallet_words_for_backup("t-cr03-s-words")
            .unwrap()
            .words()
            .to_vec();
        assert_eq!(
            rt.complete_shop_backup_quiz(
                [1, 4, 9],
                [&s_words[1], &s_words[4], &s_words[9]],
                "t-cr03-s-quiz",
            )
            .unwrap(),
            WalletBackupState::Active
        );
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::UnlockShopSpendPin {
                    pin: RedactedPin::from("975310"),
                },
                "t-cr03-s-pin",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::SetCustomByoLightningAddress {
                    slot: ProfileSlot::Shop,
                    lud16: "stall@pay.example".to_string(),
                },
                "t-cr03-s-byo",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let s_reset_msg = match rt.execute_command(
            RuntimeCommand::ResetToCommunityLightningAddress {
                slot: ProfileSlot::Shop,
            },
            "t-cr03-s-reset",
        ) {
            RuntimeCommandResponse::Ok { message } => message,
            other => panic!("expected Ok on Shop reset, got {other:?}"),
        };
        let s_reset_json: serde_json::Value = serde_json::from_str(&s_reset_msg).unwrap();
        assert_eq!(s_reset_json["state"], "UNCLAIMED");
        assert_eq!(s_reset_json["payout_target_changed_recently"], true);

        let s_ev_json = match rt.execute_command(
            RuntimeCommand::PublishProfileMetadata {
                slot: ProfileSlot::Shop,
                display_name: "Mama Grace Greens".to_string(),
                about: "Fresh produce".to_string(),
                picture_url: None,
                banner_url: None,
                clear_picture: false,
                clear_banner: false,
                website: None,
                neighborhood_label: None,
                linked_shop_pubkey: None,
                linked_owner_pubkey: Some(personal_pk),
            },
            "t-cr03-s-pub",
        ) {
            RuntimeCommandResponse::Ok { message } => message,
            other => panic!("Shop PublishProfileMetadata after Unclaimed reset failed: {other:?}"),
        };
        let s_ev: NostrEventEnvelope = serde_json::from_str(&s_ev_json).unwrap();
        verify_nostr_event_signature(&s_ev, "t-cr03-s-sig").unwrap();
        let s_meta: NostrProfileMetadata = serde_json::from_str(&s_ev.content).unwrap();
        assert_eq!(s_meta.name, format!("member_{}", &shop_pk[..8]));
        assert!(s_meta.lud16.is_none());
        assert!(s_meta.nip05.is_none());
    }

    struct MockLiveEnabledTransport {
        allow_live_join_for_host: Option<String>,
    }

    impl LiveNetworkTransport for MockLiveEnabledTransport {
        fn is_live_enabled(&self) -> bool {
            true
        }

        fn fetch_nip11<'a>(
            &'a self,
            relay_url: &'a str,
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::Nip11FetchedDocument>
        {
            if let Some(expected_host) = self.allow_live_join_for_host.clone() {
                let url_owned = relay_url.to_string();
                let tid = trace_id.to_string();
                return Box::pin(async move {
                    let (canonical_wss, host) =
                        validate_relay_origin_for_https(&url_owned, &tid)?;
                    if host != expected_host {
                        return Err(DomainError::new(
                            ErrorCode::RelayUnreachable,
                            "test-live-transport",
                            &tid,
                        ));
                    }
                    let blossom = format!("https://media.{host}");
                    Ok(adapter_relay_sync::http_client::Nip11FetchedDocument {
                        canonical_wss_url: canonical_wss,
                        relay_host: host.clone(),
                        canonical_blossom_url: blossom.clone(),
                        pubkey: None,
                        p2p_listing_expiry_days: DEFAULT_MARKET_P2P_EXPIRY_DAYS,
                        market_categories: default_market_listing_categories(),
                        doc: core_types::CircularEconomyNip11V1 {
                            supported_nips: vec![1, 11, 29, 40, 42, 43, 56, 57, 59, 70, 99],
                            limitation: core_types::Nip11Limitation {
                                auth_required: true,
                                restricted_writes: true,
                            },
                            circular_economy_profile: core_types::CircularEconomyProfileV1 {
                                version: "1.0".to_string(),
                                relay_auth_mode: "closed_nip42".to_string(),
                                nip42_max_skew_seconds: 60,
                                admission_modes: vec!["invite_qr".to_string()],
                                blossom_url: blossom,
                                blossom_private_class: "B-1".to_string(),
                                steward_report_delivery: "nip59_steward".to_string(),
                                directory_card: DirectoryCard7Fields {
                                    name: "Live Community Hub".to_string(),
                                    welcome_summary: "Live circular economy relay.".to_string(),
                                    approx_member_count: 12,
                                    verified_merchant_count: 3,
                                    supported_languages: vec!["en".to_string()],
                                    local_currency: "KES".to_string(),
                                    public_classroom_preview_refs: vec![],
                                },
                                board_policy_summary: core_types::BoardPolicySummary {
                                    merchant_max_active_discounts: 3,
                                    merchant_broadcast_max_per_24h: 1,
                                    merchant_discount_max_expiry_seconds: 604_800,
                                },
                                lnurl_profile: None,
                            },
                        },
                    })
                });
            }
            DisabledLiveNetworkTransport.fetch_nip11(relay_url, cancel_rx, trace_id)
        }

        fn redeem_admission_invite<'a>(
            &'a self,
            relay_url: &'a str,
            invite_code: &'a str,
            x_nostr_auth_json: &'a str,
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::AdmissionRedeemWireResult>
        {
            DisabledLiveNetworkTransport.redeem_admission_invite(
                relay_url,
                invite_code,
                x_nostr_auth_json,
                cancel_rx,
                trace_id,
            )
        }

        fn sync_community_relay<'a>(
            &'a self,
            canonical_relay_url: &'a str,
            since_unix: Option<i64>,
            sign_nip42: Nip42SignerFn,
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, network::RelaySyncBatchResult> {
            if self.allow_live_join_for_host.is_some() {
                return Box::pin(async move {
                    Ok(network::RelaySyncBatchResult {
                        events: vec![],
                        revoked_or_closed: false,
                    })
                });
            }
            DisabledLiveNetworkTransport.sync_community_relay(
                canonical_relay_url,
                since_unix,
                sign_nip42,
                cancel_rx,
                trace_id,
            )
        }

        fn publish_community_event<'a>(
            &'a self,
            canonical_relay_url: &'a str,
            event: &'a NostrEventEnvelope,
            sign_nip42: Nip42SignerFn,
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, network::RelayPublishResult> {
            DisabledLiveNetworkTransport.publish_community_event(
                canonical_relay_url,
                event,
                sign_nip42,
                cancel_rx,
                trace_id,
            )
        }

        fn sync_public_relay<'a>(
            &'a self,
            public_relay_url: &'a str,
            since_unix: Option<i64>,
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, Vec<NostrEventEnvelope>> {
            DisabledLiveNetworkTransport.sync_public_relay(
                public_relay_url,
                since_unix,
                cancel_rx,
                trace_id,
            )
        }

        fn publish_public_event<'a>(
            &'a self,
            public_relay_url: &'a str,
            event: &'a NostrEventEnvelope,
            known_private_origins: &'a [String],
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, (bool, String)> {
            DisabledLiveNetworkTransport.publish_public_event(
                public_relay_url,
                event,
                known_private_origins,
                cancel_rx,
                trace_id,
            )
        }

        fn upload_blossom<'a>(
            &'a self,
            blossom_origin: &'a str,
            storage_class: MediaClass,
            mime: &'a str,
            stripped_bytes: &'a [u8],
            expected_sha256: &'a str,
            x_nostr_auth_json: &'a str,
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::BlossomUploadWireResult>
        {
            DisabledLiveNetworkTransport.upload_blossom(
                blossom_origin,
                storage_class,
                mime,
                stripped_bytes,
                expected_sha256,
                x_nostr_auth_json,
                cancel_rx,
                trace_id,
            )
        }

        fn fetch_blossom<'a>(
            &'a self,
            blossom_origin: &'a str,
            sha256: &'a str,
            storage_class: MediaClass,
            x_nostr_auth_json: Option<&'a str>,
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::BlossomFetchWireResult>
        {
            DisabledLiveNetworkTransport.fetch_blossom(
                blossom_origin,
                sha256,
                storage_class,
                x_nostr_auth_json,
                cancel_rx,
                trace_id,
            )
        }
    }

    struct CleanStartSandbox {
        dir: PathBuf,
        db_path: PathBuf,
    }

    impl CleanStartSandbox {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .parent()
                .unwrap();
            let dir = root
                .join("target")
                .join("m2-clean-start-sandboxes")
                .join(format!("{tag}_{}_{}", std::process::id(), SEQ.fetch_add(1, Ordering::SeqCst)));
            std::fs::create_dir_all(&dir).unwrap();
            let db_path = dir.join("client.db");
            Self { dir, db_path }
        }
    }

    impl Drop for CleanStartSandbox {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn is_example_demo_relay_identifies_rfc2606_example_hosts_only() {
        assert!(is_example_demo_relay("wss://relay.local.example"));
        assert!(is_example_demo_relay("wss://relay.kijiji.example"));
        assert!(is_example_demo_relay("WSS://KILIFI.CIRCULAR.EXAMPLE:443/"));
        assert!(is_example_demo_relay("https://relay.kimbo.example."));
        assert!(is_example_demo_relay("relay.local.example"));
        assert!(is_example_demo_relay("wss://example"));
        assert!(!is_example_demo_relay(""));
        assert!(!is_example_demo_relay("wss://relay.kijiji-live.org"));
        assert!(!is_example_demo_relay("wss://example.com"));
        assert!(!is_example_demo_relay("wss://relay.myexample.org"));
    }

    #[test]
    fn live_mode_fresh_native_vault_starts_empty_and_offline_mode_preserves_seeded() {
        let clock = Arc::new(VirtualClock::new(1_700_980_000));
        let rng = Arc::new(SeededDeterministicRng::new(9901));
        let sandbox = CleanStartSandbox::new("fresh_live");
        let msk = "a1".repeat(32);

        // 1. Live mode fresh native vault starts with ZERO `.example` communities & zero panics on reads
        let rt_live = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(Arc::new(MockLiveEnabledTransport {
                allow_live_join_for_host: None,
            }));
        assert!(matches!(
            rt_live.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.dir.to_string_lossy().to_string(),
                    db_path: sandbox.db_path.to_string_lossy().to_string(),
                    master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                },
                "t-live-fresh-cfg"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let _ = rt_live
            .provision_native_account(rng.as_ref(), "123456", "t-live-fresh-prov")
            .unwrap();

        let prof = rt_live.query_profile_state();
        assert!(prof.communities.is_empty(), "live mode fresh vault must have 0 seeded communities");
        assert_eq!(prof.active_community.community_id, "");
        assert_eq!(prof.active_community.name, "Kijiji");
        assert_eq!(prof.active_community.relay_url, "");
        assert_eq!(prof.active_community.blossom_url, "");
        assert_eq!(prof.active_community.lnurl_domain, DEFAULT_FALLBACK_LNURL_DOMAIN);
        assert_eq!(prof.active_community.fiat_currency, DEFAULT_FIAT_CURRENCY);
        assert_eq!(prof.active_community.role, CommunityRole::Neighbor);

        let wallet = rt_live.query_wallet_snapshot();
        assert_eq!(wallet.fiat_currency, DEFAULT_FIAT_CURRENCY);
        assert_eq!(wallet.community_name, "Kijiji");

        let sync_json = match rt_live.execute_command(RuntimeCommand::QuerySyncStatus, "t-live-sync-q") {
            RuntimeCommandResponse::Ok { message } => message,
            other => panic!("expected Ok on QuerySyncStatus, got {other:?}"),
        };
        let sync_dto: SyncStatusDto = serde_json::from_str(&sync_json).unwrap();
        assert!(sync_dto.is_live_network_enabled);
        assert_eq!(sync_dto.active_relay_url, "");
        assert_eq!(sync_dto.active_blossom_url, "");
        assert!(rt_live.query_market_listings().is_empty());

        // Pre-join profile metadata edit (without media URLs) MUST succeed cleanly even with empty blossom_url!
        assert!(matches!(
            rt_live.execute_command(
                RuntimeCommand::PublishProfileMetadata {
                    slot: ProfileSlot::Personal,
                    display_name: "Pre-Join Neighbor".to_string(),
                    about: "Onboarding before joining a community".to_string(),
                    picture_url: None,
                    banner_url: None,
                    clear_picture: false,
                    clear_banner: false,
                    website: None,
                    neighborhood_label: None,
                    linked_shop_pubkey: None,
                    linked_owner_pubkey: None,
                },
                "t-live-fresh-prof"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        // 2. Offline mode (`is_live_enabled() == false`) preserves seeded communities 100% unchanged!
        let rt_offline = AppRuntime::new_with_entropy(false, clock, rng)
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let off_prof = rt_offline.query_profile_state();
        assert_eq!(off_prof.communities.len(), 1);
        assert_eq!(off_prof.active_community.community_id, DEFAULT_COMMUNITY_ID);
        assert_eq!(off_prof.active_community.relay_url, DEFAULT_COMMUNITY_RELAY_URL);
    }

    #[test]
    fn live_mode_hydrating_persisted_vault_prunes_example_demos_and_activates_live_community() {
        let clock = Arc::new(VirtualClock::new(1_700_981_000));
        let rng = Arc::new(SeededDeterministicRng::new(9902));
        let sandbox = CleanStartSandbox::new("upgrade_prune");
        let msk_hex = "b2".repeat(32);
        let mut msk_bytes = Zeroizing::new([0u8; 32]);
        msk_bytes.copy_from_slice(&hex::decode(&msk_hex).unwrap());

        // Pre-seed encrypted SQLite DB simulating an upgrading user with
        // `[Local Community Hub (wss://relay.local.example), Circular Economy Hub (wss://relay.kijiji-live.org)]`
        // where `active_community_id` pointed to the legacy `.example` demo!
        {
            let store = SqlitePersistenceStore::open(
                &sandbox.dir.to_string_lossy(),
                &sandbox.db_path.to_string_lossy(),
                msk_bytes.clone(),
                clock.clone(),
                rng.clone(),
                "t-seed-legacy",
            )
            .unwrap();
            let legacy_state = PersistedCommunitiesState {
                active_community_id: "local-community-hub".to_string(),
                joined: vec![
                    CommunityStateDto {
                        community_id: "local-community-hub".to_string(),
                        name: "Local Community Hub".to_string(),
                        relay_url: "wss://relay.local.example".to_string(),
                        blossom_url: "https://media.local.example".to_string(),
                        lnurl_domain: DEFAULT_FALLBACK_LNURL_DOMAIN.to_string(),
                        address_rail_mode: CommunityLnurlMode::SharedFallbackDomain,
                        relay_pubkey: None,
                        authoritative_lnurl_nostr_pubkey: None,
                        fiat_currency: "KES".to_string(),
                        city_weather_code: CityWeatherCode::Rainy,
                        role: CommunityRole::Neighbor,
                        p2p_listing_expiry_days: DEFAULT_MARKET_P2P_EXPIRY_DAYS,
                        market_categories: default_market_listing_categories(),
                    },
                    CommunityStateDto {
                        community_id: "relay-kijiji-live-org".to_string(),
                        name: "Circular Economy Hub".to_string(),
                        relay_url: "wss://relay.kijiji-live.org".to_string(),
                        blossom_url: "https://media.kijiji-live.org".to_string(),
                        lnurl_domain: "kijiji-live.org".to_string(),
                        address_rail_mode: CommunityLnurlMode::SelfHostedCommunityLnurl,
                        relay_pubkey: None,
                        authoritative_lnurl_nostr_pubkey: None,
                        fiat_currency: "KES".to_string(),
                        city_weather_code: CityWeatherCode::Sunny,
                        role: CommunityRole::Neighbor,
                        p2p_listing_expiry_days: DEFAULT_MARKET_P2P_EXPIRY_DAYS,
                        market_categories: default_market_listing_categories(),
                    },
                ],
            };
            store
                .put(
                    NS_APP_STATE,
                    APP_STATE_KEY_COMMUNITIES,
                    serde_json::to_vec(&legacy_state).unwrap(),
                )
                .unwrap();
        }

        // Boot live runtime: MUST drop `relay.local.example`, activate `Circular Economy Hub`, and persist cleaned state!
        {
            let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(MockLiveEnabledTransport {
                    allow_live_join_for_host: None,
                }));
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: sandbox.dir.to_string_lossy().to_string(),
                        db_path: sandbox.db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk_hex.as_str()),
                    },
                    "t-prune-open-1"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let prof = rt.query_profile_state();
            assert_eq!(prof.communities.len(), 1);
            assert_eq!(prof.communities[0].relay_url, "wss://relay.kijiji-live.org");
            assert_eq!(prof.active_community.community_id, "relay-kijiji-live-org");
            assert_eq!(prof.active_community.name, "Circular Economy Hub");
        }

        // Verify cleaned registry was persisted back to SQLite (even when inspected directly)!
        {
            let store = SqlitePersistenceStore::open(
                &sandbox.dir.to_string_lossy(),
                &sandbox.db_path.to_string_lossy(),
                msk_bytes,
                clock.clone(),
                rng.clone(),
                "t-verify-persisted",
            )
            .unwrap();
            let raw = store.get(NS_APP_STATE, APP_STATE_KEY_COMMUNITIES).unwrap().unwrap();
            let persisted: PersistedCommunitiesState = serde_json::from_slice(&raw).unwrap();
            assert_eq!(persisted.joined.len(), 1);
            assert_eq!(persisted.joined[0].relay_url, "wss://relay.kijiji-live.org");
            assert_eq!(persisted.active_community_id, "relay-kijiji-live-org");
        }

        // Also test join_community_live pruning any stale `.example` entries when joining a real non-`.example` relay!
        let rt_join = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::new(MockLiveEnabledTransport {
                allow_live_join_for_host: Some("relay.livehub.org".to_string()),
            }));
        let _ = rt_join
            .provision_native_account(rng.as_ref(), "123456", "t-join-prov")
            .unwrap();
        // Inject a stale `.example` entry directly into RAM to verify join_community_live prunes it
        {
            let mut g = rt_join.communities.lock().unwrap();
            *g = CommunityRegistryState::seeded();
        }
        assert!(matches!(
            rt_join.execute_command(
                RuntimeCommand::JoinCommunityLive {
                    relay_url: "wss://relay.livehub.org".to_string(),
                    invite_code: None,
                    expected_blossom_url: None,
                },
                "t-join-live-prune"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let prof_after = rt_join.query_profile_state();
        assert_eq!(prof_after.communities.len(), 1);
        assert_eq!(prof_after.active_community.relay_url, "wss://relay.livehub.org");

        // Also verify pruning an `.example`-only persisted vault down to `joined = []`, `active = ""`
        // persists cleanly AND survives a second cold reopen without invariant errors!
        let only_ex_sandbox = CleanStartSandbox::new("only_example_prune");
        let only_ex_msk_hex = "c3".repeat(32);
        let mut only_ex_msk = Zeroizing::new([0u8; 32]);
        only_ex_msk.copy_from_slice(&hex::decode(&only_ex_msk_hex).unwrap());
        {
            let store = SqlitePersistenceStore::open(
                &only_ex_sandbox.dir.to_string_lossy(),
                &only_ex_sandbox.db_path.to_string_lossy(),
                only_ex_msk,
                Arc::new(VirtualClock::new(1_700_982_000)),
                rng.clone(),
                "t-seed-only-ex",
            )
            .unwrap();
            let seeded = CommunityRegistryState::seeded();
            let legacy = PersistedCommunitiesState {
                active_community_id: seeded.active_community_id,
                joined: seeded.joined,
            };
            store
                .put(
                    NS_APP_STATE,
                    APP_STATE_KEY_COMMUNITIES,
                    serde_json::to_vec(&legacy).unwrap(),
                )
                .unwrap();
        }
        for reopen_round in 0..2 {
            let rt_re = AppRuntime::new_with_entropy(
                false,
                Arc::new(VirtualClock::new(1_700_982_000)),
                rng.clone(),
            )
            .with_network_transport(Arc::new(MockLiveEnabledTransport {
                allow_live_join_for_host: None,
            }));
            assert!(
                matches!(
                    rt_re.execute_command(
                        RuntimeCommand::ConfigureNativeStorage {
                            storage_root_dir: only_ex_sandbox.dir.to_string_lossy().to_string(),
                            db_path: only_ex_sandbox.db_path.to_string_lossy().to_string(),
                            master_storage_key_hex: RedactedMskHex::from(only_ex_msk_hex.as_str()),
                        },
                        &format!("t-only-ex-{reopen_round}")
                    ),
                    RuntimeCommandResponse::Ok { .. }
                ),
                "reopen round {reopen_round} must hydrate empty pruned registry cleanly"
            );
            let prof_re = rt_re.query_profile_state();
            assert!(prof_re.communities.is_empty());
            assert_eq!(prof_re.active_community.community_id, "");
        }
    }

    fn sign_deterministic_test_event(
        sk_seed_byte: u8,
        created_at: i64,
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
    ) -> NostrEventEnvelope {
        let mut sk_bytes = [sk_seed_byte; 32];
        if sk_bytes.iter().all(|&b| b == 0) {
            sk_bytes[31] = 1;
        }
        let sk = SigningKey::from_bytes(&sk_bytes).expect("valid test secp256k1 key");
        let pubkey = hex::encode(sk.verifying_key().to_bytes());
        let serialized = serde_json::json!([0, pubkey, created_at, kind, tags, content]).to_string();
        let id_bytes: [u8; 32] = Sha256::digest(serialized.as_bytes()).into();
        let id = hex::encode(id_bytes);
        let aux = [0x42u8; 32];
        let sig = sk
            .sign_prehash_with_aux_rand(&id_bytes, &aux)
            .expect("schnorr sign");
        NostrEventEnvelope {
            id,
            pubkey,
            created_at,
            kind,
            tags,
            content,
            sig: hex::encode(sig.to_bytes()),
        }
    }

    struct MockKindRouterSyncTransport {
        inner: MockLiveEnabledTransport,
        batches: Mutex<std::collections::VecDeque<Vec<NostrEventEnvelope>>>,
    }

    impl LiveNetworkTransport for MockKindRouterSyncTransport {
        fn is_live_enabled(&self) -> bool {
            true
        }

        fn fetch_nip11<'a>(
            &'a self,
            relay_url: &'a str,
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::Nip11FetchedDocument>
        {
            self.inner.fetch_nip11(relay_url, cancel_rx, trace_id)
        }

        fn redeem_admission_invite<'a>(
            &'a self,
            relay_url: &'a str,
            invite_code: &'a str,
            x_nostr_auth_json: &'a str,
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::AdmissionRedeemWireResult>
        {
            DisabledLiveNetworkTransport.redeem_admission_invite(
                relay_url,
                invite_code,
                x_nostr_auth_json,
                cancel_rx,
                trace_id,
            )
        }

        fn sync_community_relay<'a>(
            &'a self,
            _canonical_relay_url: &'a str,
            _since_unix: Option<i64>,
            _sign_nip42: Nip42SignerFn,
            _cancel_rx: tokio::sync::watch::Receiver<u64>,
            _trace_id: &'a str,
        ) -> network::TransportFuture<'a, network::RelaySyncBatchResult> {
            let events = self
                .batches
                .lock()
                .ok()
                .and_then(|mut q| q.pop_front())
                .unwrap_or_default();
            Box::pin(async move {
                Ok(network::RelaySyncBatchResult {
                    events,
                    revoked_or_closed: false,
                })
            })
        }

        fn publish_community_event<'a>(
            &'a self,
            canonical_relay_url: &'a str,
            event: &'a NostrEventEnvelope,
            sign_nip42: Nip42SignerFn,
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, network::RelayPublishResult> {
            DisabledLiveNetworkTransport.publish_community_event(
                canonical_relay_url,
                event,
                sign_nip42,
                cancel_rx,
                trace_id,
            )
        }

        fn sync_public_relay<'a>(
            &'a self,
            public_relay_url: &'a str,
            since_unix: Option<i64>,
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, Vec<NostrEventEnvelope>> {
            DisabledLiveNetworkTransport.sync_public_relay(
                public_relay_url,
                since_unix,
                cancel_rx,
                trace_id,
            )
        }

        fn publish_public_event<'a>(
            &'a self,
            public_relay_url: &'a str,
            event: &'a NostrEventEnvelope,
            known_private_origins: &'a [String],
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, (bool, String)> {
            DisabledLiveNetworkTransport.publish_public_event(
                public_relay_url,
                event,
                known_private_origins,
                cancel_rx,
                trace_id,
            )
        }

        fn upload_blossom<'a>(
            &'a self,
            blossom_origin: &'a str,
            storage_class: MediaClass,
            mime: &'a str,
            stripped_bytes: &'a [u8],
            expected_sha256: &'a str,
            x_nostr_auth_json: &'a str,
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::BlossomUploadWireResult>
        {
            DisabledLiveNetworkTransport.upload_blossom(
                blossom_origin,
                storage_class,
                mime,
                stripped_bytes,
                expected_sha256,
                x_nostr_auth_json,
                cancel_rx,
                trace_id,
            )
        }

        fn fetch_blossom<'a>(
            &'a self,
            blossom_origin: &'a str,
            sha256: &'a str,
            storage_class: MediaClass,
            x_nostr_auth_json: Option<&'a str>,
            cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::BlossomFetchWireResult>
        {
            DisabledLiveNetworkTransport.fetch_blossom(
                blossom_origin,
                sha256,
                storage_class,
                x_nostr_auth_json,
                cancel_rx,
                trace_id,
            )
        }
    }

    #[test]
    fn inbound_kind_router_routes_kind0_blocks_kind1059_and_filters_townsquare_feed() {
        let now = 1_700_990_000i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(9910));

        // Batch 1 (join_community_live): [kind:0, kind:1, kind:1059, plain 30402, discount 30402, kind:9735]
        let ev_kind0 = sign_deterministic_test_event(
            0x11,
            now - 20,
            0,
            vec![vec!["-".to_string()]],
            serde_json::json!({
                "name": "samira",
                "display_name": "Samira\u{202E} Ochieng",
                "about": "Local honey & produce\u{0007}\nOpen Sat",
                "picture": "https://media.relay-live.org/blossom/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "banner": "https://media.relay-live.org/blossom/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "lud16": "samira@relay-live.org",
                "nip05": "samira@relay-live.org"
            })
            .to_string(),
        );
        let neighbor_pk = ev_kind0.pubkey.clone();
        let ev_kind1 = sign_deterministic_test_event(
            0x11,
            now - 10,
            1,
            vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
            "Fresh harvest at the town square!".to_string(),
        );
        let ev_kind1059 = sign_deterministic_test_event(
            0x22,
            now - 5,
            1059,
            vec![vec!["-".to_string()], vec!["p".to_string(), neighbor_pk.clone()]],
            "nip44_ciphertext_blob_never_in_townsquare".to_string(),
        );
        let ev_plain_30402 = sign_deterministic_test_event(
            0x11,
            now - 4,
            30402,
            vec![vec!["-".to_string()], vec!["d".to_string(), "item-1".to_string()]],
            "Plain marketplace item must not pollute Townsquare".to_string(),
        );
        let ev_discount_30402 = sign_deterministic_test_event(
            0x11,
            now - 3,
            30402,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "deal-1".to_string()],
                vec!["t".to_string(), "discount".to_string()],
            ],
            "15% off today with sats!".to_string(),
        );
        let ev_zap_9735 = sign_deterministic_test_event(
            0x33,
            now - 2,
            9735,
            vec![vec!["p".to_string(), neighbor_pk.clone()]],
            String::new(),
        );

        // Batch 2 (sync_active_community): older kind:0 replay MUST NOT overwrite newer profile,
        // and another neighbor's unsafe kind:0 picture/banner URLs MUST be dropped fail-closed!
        let ev_kind0_older_replay = sign_deterministic_test_event(
            0x11,
            now - 100,
            0,
            vec![vec!["-".to_string()]],
            serde_json::json!({
                "name": "spoofed_old",
                "display_name": "Stale Replay Name",
                "about": "Should never overwrite",
                "picture": "https://media.relay-live.org/blossom/cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
            })
            .to_string(),
        );
        let ev_kind0_unsafe_urls = sign_deterministic_test_event(
            0x44,
            now - 1,
            0,
            vec![vec!["-".to_string()]],
            serde_json::json!({
                "name": "bob",
                "display_name": "Bob Builder",
                "about": "Safe bio",
                "picture": "javascript:alert(1)",
                "banner": "http://insecure.relay-live.org/banner.jpg",
                "lud16": "not a valid lud16"
            })
            .to_string(),
        );
        let bob_pk = ev_kind0_unsafe_urls.pubkey.clone();
        let ev_kind0_private_ip = sign_deterministic_test_event(
            0x55,
            now - 1,
            0,
            vec![vec!["-".to_string()]],
            serde_json::json!({
                "name": "carol",
                "display_name": "Carol",
                "picture": "https://127.0.0.1/internal.png",
                "banner": "file:///etc/passwd"
            })
            .to_string(),
        );
        let carol_pk = ev_kind0_private_ip.pubkey.clone();

        let mut queue = std::collections::VecDeque::new();
        queue.push_back(vec![
            ev_kind0.clone(),
            ev_kind1.clone(),
            ev_kind1059.clone(),
            ev_plain_30402,
            ev_discount_30402.clone(),
            ev_zap_9735,
        ]);
        queue.push_back(vec![
            ev_kind0_older_replay,
            ev_kind0_unsafe_urls,
            ev_kind0_private_ip,
        ]);

        let transport = Arc::new(MockKindRouterSyncTransport {
            inner: MockLiveEnabledTransport {
                allow_live_join_for_host: Some("relay-live.org".to_string()),
            },
            batches: Mutex::new(queue),
        });
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(transport);
        let _ = rt
            .provision_native_account(rng.as_ref(), "123456", "t-kr-prov")
            .unwrap();

        // 1. JoinCommunityLive routes Batch 1 through kind-router
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::JoinCommunityLive {
                    relay_url: "wss://relay-live.org".to_string(),
                    invite_code: None,
                    expected_blossom_url: None,
                },
                "t-kr-join"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        let feed_after_join = rt.query_townsquare_feed(RelayScope::LocalCommunity);
        assert_eq!(feed_after_join.len(), 2);
        assert_eq!(feed_after_join[0].id, ev_kind1.id);
        assert_eq!(feed_after_join[0].kind, 1);
        assert_eq!(feed_after_join[1].id, ev_discount_30402.id);
        assert_eq!(feed_after_join[1].kind, 30402);
        assert!(feed_after_join.iter().all(|e| e.kind != 0 && e.kind != 1059 && e.kind != 9735));

        let prof_after_join = rt.query_profile_state();
        let samira = prof_after_join
            .synced_profiles
            .iter()
            .find(|p| p.pubkey == neighbor_pk)
            .expect("Samira kind:0 must populate synced_profiles");
        assert_eq!(samira.display_name, "Samira Ochieng");
        assert_eq!(samira.about, "Local honey & produce\nOpen Sat");
        assert_eq!(
            samira.picture.as_deref(),
            Some("https://media.relay-live.org/blossom/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            samira.banner.as_deref(),
            Some("https://media.relay-live.org/blossom/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert_eq!(samira.lud16.as_deref(), Some("samira@relay-live.org"));
        assert_eq!(samira.updated_at_unix, now - 20);

        // 2. SyncActiveCommunity routes Batch 2: NIP-01 anti-replay + fail-closed unsafe URL drop!
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::SyncActiveCommunity {
                    include_public_international: false,
                    flush_outbox_first: false,
                },
                "t-kr-sync"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        // Feed still contains ONLY the 2 valid Townsquare posts (0 kind:0 / 1059 leakage!)
        let feed_after_sync = rt.query_townsquare_feed(RelayScope::LocalCommunity);
        assert_eq!(feed_after_sync.len(), 2);

        let prof_after_sync = rt.query_profile_state();
        let samira_after = prof_after_sync
            .synced_profiles
            .iter()
            .find(|p| p.pubkey == neighbor_pk)
            .expect("Samira profile retained");
        assert_eq!(
            samira_after.display_name, "Samira Ochieng",
            "Older kind:0 replay MUST NOT overwrite newer profile"
        );
        assert_eq!(samira_after.updated_at_unix, now - 20);

        let bob = prof_after_sync
            .synced_profiles
            .iter()
            .find(|p| p.pubkey == bob_pk)
            .expect("Bob profile parsed with unsafe URLs dropped");
        assert_eq!(bob.display_name, "Bob Builder");
        assert!(bob.picture.is_none(), "javascript: picture URL must be dropped fail-closed");
        assert!(bob.banner.is_none(), "http:// banner URL must be dropped fail-closed");
        assert!(bob.lud16.is_none(), "invalid lud16 must be dropped fail-closed");

        let carol = prof_after_sync
            .synced_profiles
            .iter()
            .find(|p| p.pubkey == carol_pk)
            .expect("Carol profile parsed with private IP / file:// URLs dropped");
        assert!(carol.picture.is_none(), "private IP picture URL must be dropped fail-closed");
        assert!(carol.banner.is_none(), "file:// banner URL must be dropped fail-closed");

        // 3. Defensive read filter in query_townsquare_feed drops non-feed kinds even if injected directly
        {
            let mut raw_feed = rt.townsquare_feed.lock().unwrap();
            raw_feed.push((RelayScope::LocalCommunity, ev_kind0));
            raw_feed.push((RelayScope::LocalCommunity, ev_kind1059));
        }
        let filtered_feed = rt.query_townsquare_feed(RelayScope::LocalCommunity);
        assert_eq!(filtered_feed.len(), 2);
        assert!(filtered_feed.iter().all(|e| e.kind != 0 && e.kind != 1059));
    }

    #[test]
    fn inbound_kind_router_pins_blossom_origin_isolates_public_scope_and_purges_on_switch() {
        let now = 1_700_995_000i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(9922));

        let valid_sha = "1111111111111111111111111111111111111111111111111111111111111111";
        let ev_off_origin = sign_deterministic_test_event(
            0x41,
            now - 15,
            0,
            vec![vec!["-".to_string()]],
            serde_json::json!({
                "name": "tracker",
                "display_name": "Off Origin",
                "picture": format!("https://attacker.example/blossom/{valid_sha}"),
                "banner": "https://media.relay-live.org/not-a-sha256"
            })
            .to_string(),
        );
        let off_origin_pk = ev_off_origin.pubkey.clone();

        let ev_bad_port_query = sign_deterministic_test_event(
            0x42,
            now - 14,
            0,
            vec![vec!["-".to_string()]],
            serde_json::json!({
                "name": "qport",
                "display_name": "Query Port",
                "picture": format!("https://media.relay-live.org/blossom/{valid_sha}?pixel=1"),
                "banner": format!("https://media.relay-live.org:8443/blossom/{valid_sha}")
            })
            .to_string(),
        );
        let bad_port_pk = ev_bad_port_query.pubkey.clone();

        let ev_good_pinned = sign_deterministic_test_event(
            0x43,
            now - 13,
            0,
            vec![vec!["-".to_string()]],
            serde_json::json!({
                "name": "pinned",
                "display_name": "Pinned Neighbor",
                "picture": format!("https://media.relay-live.org/blossom/{valid_sha}"),
                "banner": format!("https://media.relay-live.org:443/blossom/{valid_sha}")
            })
            .to_string(),
        );
        let good_pinned_pk = ev_good_pinned.pubkey.clone();

        let mut queue = std::collections::VecDeque::new();
        queue.push_back(vec![ev_off_origin, ev_bad_port_query, ev_good_pinned]);

        let transport = Arc::new(MockKindRouterSyncTransport {
            inner: MockLiveEnabledTransport {
                allow_live_join_for_host: Some("relay-live.org".to_string()),
            },
            batches: Mutex::new(queue),
        });
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(transport);
        let own_pubkey = rt
            .provision_native_account(rng.as_ref(), "123456", "t-pin-prov")
            .unwrap();

        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::JoinCommunityLive {
                    relay_url: "wss://relay-live.org".to_string(),
                    invite_code: None,
                    expected_blossom_url: None,
                },
                "t-pin-join"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        // 1. SEC-B1-02 / BLOCKING-02: Strict Blossom origin + `/blossom/<64hex>` pinning
        let state = rt.query_profile_state();
        let off = state
            .synced_profiles
            .iter()
            .find(|p| p.pubkey == off_origin_pk)
            .expect("off-origin neighbor present");
        assert!(off.picture.is_none(), "off-origin tracker picture MUST be coerced to None");
        assert!(off.banner.is_none(), "non-SHA256 blossom path MUST be coerced to None");

        let qp = state
            .synced_profiles
            .iter()
            .find(|p| p.pubkey == bad_port_pk)
            .expect("query/port neighbor present");
        assert!(qp.picture.is_none(), "query string tracking URL MUST be coerced to None");
        assert!(qp.banner.is_none(), "non-443 port URL MUST be coerced to None");

        let good = state
            .synced_profiles
            .iter()
            .find(|p| p.pubkey == good_pinned_pk)
            .expect("pinned neighbor present");
        assert_eq!(
            good.picture.as_deref(),
            Some(format!("https://media.relay-live.org/blossom/{valid_sha}").as_str())
        );
        assert_eq!(
            good.banner.as_deref(),
            Some(format!("https://media.relay-live.org/blossom/{valid_sha}").as_str())
        );

        // 2. BLOCKING-03: Publish own LocalCommunity kind:0 with Blossom picture & ["-"], then
        // verify a newer PublicInternational kind:0 for own pubkey CANNOT overwrite local by_slot!
        let own_blossom_pic = format!("https://media.relay-live.org/blossom/{valid_sha}");
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::PublishProfileMetadata {
                    slot: ProfileSlot::Personal,
                    display_name: "Local Me".to_string(),
                    about: "Local bio".to_string(),
                    picture_url: Some(own_blossom_pic.clone()),
                    banner_url: None,
                    clear_picture: false,
                    clear_banner: false,
                    website: None,
                    neighborhood_label: Some("Market Square".to_string()),
                    linked_shop_pubkey: None,
                    linked_owner_pubkey: None,
                },
                "t-pin-own-pub"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        let spoofed_public_own_kind0 = NostrEventEnvelope {
            id: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string(),
            pubkey: own_pubkey.clone(),
            created_at: now + 500,
            kind: 0,
            tags: vec![], // no ["-"] tag!
            content: serde_json::json!({
                "name": "public_me",
                "display_name": "Public Hijack",
                "about": "External bio",
                "picture": "https://tracker.external.example/pixel.png"
            })
            .to_string(),
            sig: "00".repeat(64),
        };
        let accepted_public_own = rt
            .ingest_synced_event_bounded(
                RelayScope::PublicInternational,
                spoofed_public_own_kind0,
                "t-pin-pub-own",
            )
            .unwrap();
        assert!(
            accepted_public_own,
            "PublicInternational kind:0 is cached strictly inside isolated international_profiles"
        );

        let state_after_public = rt.query_profile_state();
        assert_eq!(state_after_public.personal_profile.display_name, "Local Me");
        assert_eq!(
            state_after_public.personal_profile.picture_url.as_deref(),
            Some(own_blossom_pic.as_str())
        );
        {
            let p_guard = rt.profiles.lock().unwrap();
            let (_, own_ev_opt) = p_guard
                .by_slot
                .get(&ProfileSlot::Personal)
                .expect("own local personal slot retained");
            let own_ev = own_ev_opt.as_ref().expect("own local envelope retained");
            assert!(
                own_ev.tags.iter().any(|t| t.first().map(String::as_str) == Some("-")),
                "LocalCommunity ['-'] envelope MUST remain intact after PublicInternational kind:0"
            );
            assert!(
                !p_guard.synced_by_pubkey.contains_key(&own_pubkey),
                "PublicInternational kind:0 MUST NOT write into LocalCommunity synced_by_pubkey"
            );
        }

        // Also ensure foreign PublicInternational kind:0 populates isolated international_profiles
        // while NEVER polluting local synced_by_pubkey
        let ev_public_foreign = sign_deterministic_test_event(
            0x44,
            now + 600,
            0,
            vec![],
            serde_json::json!({
                "name": "stranger",
                "display_name": "Global Stranger",
                "picture": "https://stranger.example/track.png"
            })
            .to_string(),
        );
        let foreign_pk = ev_public_foreign.pubkey.clone();
        assert!(rt
            .ingest_synced_event_bounded(
                RelayScope::PublicInternational,
                ev_public_foreign,
                "t-pin-pub-foreign"
            )
            .unwrap());
        assert!(
            rt.query_profile_state()
                .synced_profiles
                .iter()
                .all(|p| p.pubkey != foreign_pk),
            "PublicInternational kind:0 MUST NOT pollute synced_profiles"
        );
        {
            let p_guard = rt.profiles.lock().unwrap();
            let intl = p_guard
                .international_profiles
                .get(&foreign_pk)
                .expect("foreign PublicInternational kind:0 cached in isolated international_profiles");
            assert_eq!(intl.display_name, "Global Stranger");
            assert_eq!(
                intl.picture.as_deref(),
                Some("https://stranger.example/track.png")
            );
        }

        // 3. COND-01: Joining/switching to a different community clears & zeroizes synced_by_pubkey!
        assert!(!rt.query_profile_state().synced_profiles.is_empty());
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::JoinCommunityWithInvite {
                    relay_url: KILIFI_COMMUNITY_RELAY_URL.to_string(),
                    invite_code: DEMO_KILIFI_INVITE_CODE.to_string(),
                },
                "t-pin-switch-join"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(
            rt.query_profile_state().synced_profiles.is_empty(),
            "Community join MUST clear & zeroize prior community's synced_profiles"
        );

        // Re-seed synced_profiles on active community and verify SwitchActiveCommunity ALSO clears it
        let ev_kilifi_neighbor = sign_deterministic_test_event(
            0x45,
            now + 700,
            0,
            vec![vec!["-".to_string()]],
            serde_json::json!({
                "name": "kilifi_user",
                "display_name": "Kilifi Neighbor"
            })
            .to_string(),
        );
        assert!(rt
            .ingest_synced_event_bounded(
                RelayScope::LocalCommunity,
                ev_kilifi_neighbor,
                "t-pin-kilifi-k0"
            )
            .unwrap());
        assert_eq!(rt.query_profile_state().synced_profiles.len(), 1);
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::SwitchActiveCommunity {
                    community_id: "relay-live-org".to_string(),
                },
                "t-pin-switch-back"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(
            rt.query_profile_state().synced_profiles.is_empty(),
            "SwitchActiveCommunity MUST clear & zeroize prior community's synced_profiles"
        );
    }

    #[test]
    fn m23_t2_dual_active_platform_domain_shop_pin_72h_notice_and_automatic_safe_fallback() {
        let clock = Arc::new(VirtualClock::new(1_735_000_000));
        let rng = Arc::new(SeededDeterministicRng::new(2302));
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));

        // Provision Personal + Shop vaults and complete Decision A2 backup quiz on both
        let _p_pk = rt
            .provision_native_account(rng.as_ref(), "112233", "t-m23-p-prov")
            .unwrap();
        let p_words = rt
            .security()
            .wallet_words_for_backup("t-m23-p-words")
            .unwrap()
            .words()
            .to_vec();
        assert_eq!(
            rt.complete_backup_quiz(
                [0, 3, 7],
                [&p_words[0], &p_words[3], &p_words[7]],
                "t-m23-p-quiz"
            )
            .unwrap(),
            WalletBackupState::Active
        );

        let _s_pk = rt
            .provision_shop_account(rng.as_ref(), "445566", "t-m23-s-prov")
            .unwrap();
        let s_words = rt
            .security()
            .shop_wallet_words_for_backup("t-m23-s-words")
            .unwrap()
            .words()
            .to_vec();
        assert_eq!(
            rt.complete_shop_backup_quiz(
                [1, 4, 8],
                [&s_words[1], &s_words[4], &s_words[8]],
                "t-m23-s-quiz"
            )
            .unwrap(),
            WalletBackupState::Active
        );

        // Join Kilifi (Mode B optional alias domain: kilifi.circular.example)
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::JoinCommunityWithInvite {
                    relay_url: KILIFI_COMMUNITY_RELAY_URL.to_string(),
                    invite_code: DEFAULT_KILIFI_INVITE_CODE.to_string(),
                },
                "t-m23-join-kilifi"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        let prof_before = rt.query_profile_state();
        assert_eq!(prof_before.platform_lnurl_domain, DEFAULT_PLATFORM_LNURL_DOMAIN);
        assert_eq!(
            prof_before.optional_community_alias_domain.as_deref(),
            Some("kilifi.circular.example")
        );

        // 1. ReserveLightningHandle ALWAYS provisions permanent Kijiji address first even in Mode B community!
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ReserveLightningHandle {
                    slot: ProfileSlot::Personal,
                    handle: "grace".to_string(),
                },
                "t-m23-res-p"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let prof_p = rt.query_profile_state().personal_profile;
        assert_eq!(
            prof_p.permanent_lud16.as_deref(),
            Some("grace@rindingvijk.com")
        );
        assert_eq!(prof_p.lud16.as_deref(), Some("grace@rindingvijk.com"));
        assert_eq!(
            prof_p.active_address_source,
            ActiveLightningAddressSource::PermanentKijiji
        );

        // 2. Claim optional Community Alias while keeping Permanent Kijiji Address live simultaneously
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ClaimCommunityLnurlAlias {
                    slot: ProfileSlot::Personal,
                    handle: "grace".to_string(),
                    set_active: true,
                },
                "t-m23-claim-p"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let prof_p_alias = rt.query_profile_state().personal_profile;
        assert_eq!(
            prof_p_alias.permanent_lud16.as_deref(),
            Some("grace@rindingvijk.com")
        );
        assert_eq!(
            prof_p_alias.community_alias_lud16.as_deref(),
            Some("grace@kilifi.circular.example")
        );
        assert_eq!(
            prof_p_alias.lud16.as_deref(),
            Some("grace@kilifi.circular.example")
        );
        assert_eq!(
            prof_p_alias.active_address_source,
            ActiveLightningAddressSource::CommunityAlias
        );

        // 3. Shop alias switch requires Shop Spend PIN and sets 72h payout_target_changed_recently!
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::UnlockShopSpendPin {
                    pin: RedactedPin::from("445566"),
                },
                "t-m23-shop-pin-1"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ReserveLightningHandle {
                    slot: ProfileSlot::Shop,
                    handle: "mamagrace".to_string(),
                },
                "t-m23-res-s"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ClaimCommunityLnurlAlias {
                    slot: ProfileSlot::Shop,
                    handle: "mamagrace".to_string(),
                    set_active: false,
                },
                "t-m23-claim-s-inactive"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        // Expire Shop Spend PIN (advance > 300s) -> SelectActiveLightningAddress MUST fail closed!
        clock.advance_seconds(360);
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::SelectActiveLightningAddress {
                    slot: ProfileSlot::Shop,
                    source: ActiveLightningAddressSource::CommunityAlias,
                },
                "t-m23-sel-s-locked"
            ),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::PinLockedCooldown
        ));
        // Unlock Shop Spend PIN -> switch succeeds and sets 72h warning
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::UnlockShopSpendPin {
                    pin: RedactedPin::from("445566"),
                },
                "t-m23-shop-pin-2"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::SelectActiveLightningAddress {
                    slot: ProfileSlot::Shop,
                    source: ActiveLightningAddressSource::CommunityAlias,
                },
                "t-m23-sel-s-ok"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let shop_prof = rt.query_profile_state().shop_profile;
        assert_eq!(
            shop_prof.lud16.as_deref(),
            Some("mamagrace@kilifi.circular.example")
        );
        assert!(shop_prof.payout_target_changed_recently);

        // 4. Switching away to kijiji-local (no Kilifi alias domain) triggers Automatic Safe Fallback
        //    restoring permanent_kijiji and surfacing one calm fallback_notice!
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::SwitchActiveCommunity {
                    community_id: DEFAULT_COMMUNITY_ID.to_string(),
                },
                "t-m23-switch-fallback"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let prof_after = rt.query_profile_state();
        assert_eq!(
            prof_after.personal_profile.lud16.as_deref(),
            Some("grace@rindingvijk.com")
        );
        assert_eq!(
            prof_after.personal_profile.active_address_source,
            ActiveLightningAddressSource::PermanentKijiji
        );
        assert!(prof_after.personal_profile.fallback_notice.is_some());
        assert_eq!(
            prof_after.shop_profile.lud16.as_deref(),
            Some("mamagrace@rindingvijk.com")
        );
        assert_eq!(
            prof_after.shop_profile.active_address_source,
            ActiveLightningAddressSource::PermanentKijiji
        );
        assert!(prof_after.shop_profile.fallback_notice.is_some());
    }

    #[test]
    fn m23_t4_fiat_rates_int04_bands_ring_buffer_24_cap_and_currency_allowlist() {
        let clock = Arc::new(VirtualClock::new(1_735_000_000));
        let rng = Arc::new(SeededDeterministicRng::new(2304));
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng)
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));

        // 1. Unknown currency rejected fail-closed with ExchangeRateUnavailable
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ConfigureFiatPreferences {
                    preferred_currency: Some("DOGE".to_string()),
                },
                "t-m23-ccy-bad"
            ),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::ExchangeRateUnavailable
        ));

        // 2. Allowlisted EUR override works; SATS_ONLY suppresses fiat display cleanly
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ConfigureFiatPreferences {
                    preferred_currency: Some("eur".to_string()),
                },
                "t-m23-ccy-eur"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let snap_eur = rt.query_wallet_snapshot();
        assert_eq!(snap_eur.fiat_currency, "EUR");
        assert!(!snap_eur.fiat_display_suppressed_by_user);

        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ConfigureFiatPreferences {
                    preferred_currency: Some("SATS_ONLY".to_string()),
                },
                "t-m23-ccy-sats"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let snap_sats = rt.query_wallet_snapshot();
        assert!(snap_sats.fiat_display_suppressed_by_user);
        assert_eq!(snap_sats.rate_delta_bps, None);

        // Reset to community NIP-11 default (KES)
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ConfigureFiatPreferences {
                    preferred_currency: None,
                },
                "t-m23-ccy-default"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert_eq!(rt.query_wallet_snapshot().fiat_currency, "KES");

        // 3. Ring buffer enforces 300s min spacing, 24-point FIFO cap, and None delta when < 2 points
        let _ = rt.execute_command(RuntimeCommand::RefreshFiatRates, "t-m23-ref-1");
        assert_eq!(rt.query_wallet_snapshot().rate_history.len(), 1);
        assert_eq!(rt.query_wallet_snapshot().rate_delta_bps, None);

        // Advance only 120s (< 300s) -> no duplicate point appended
        clock.advance_seconds(120);
        let _ = rt.execute_command(RuntimeCommand::RefreshFiatRates, "t-m23-ref-spam");
        assert_eq!(rt.query_wallet_snapshot().rate_history.len(), 1);

        // Push 26 spaced samples (each 300s apart, with rate moving from 1000 -> 900)
        for step in 1..=26u64 {
            clock.advance_seconds(300);
            let now = clock.now_unix();
            let rate = if step == 26 { 900 } else { 1_000 };
            {
                let mut cache = rt.fiat_rates_cache.lock().unwrap();
                cache.insert(
                    "KES".to_string(),
                    ExchangeRateSnapshot {
                        currency_code: "KES".to_string(),
                        sats_per_major_unit_x100: rate,
                        fetched_at_unix: now,
                        divergence_guard_active: false,
                    },
                );
            }
            let _ = rt.execute_command(RuntimeCommand::RefreshFiatRates, "t-m23-ref-step");
        }
        let snap_24 = rt.query_wallet_snapshot();
        assert_eq!(snap_24.rate_history.len(), 24);
        // ((1000 - 900) * 10_000) / 900 = +1111 bps
        assert_eq!(snap_24.rate_delta_bps, Some(1_111));

        // 4. Advance > 24h -> INT-04 hard sats-only suppression sets rate_delta_bps = None
        clock.advance_seconds(86_401);
        let snap_suppressed = rt.query_wallet_snapshot();
        assert_eq!(snap_suppressed.rate_delta_bps, None);
    }

    #[test]
    fn m23_t5_modular_home_tiles_zero_plaintext_dm_privacy_clock_agenda_and_conditional_tiles() {
        let clock = Arc::new(VirtualClock::new(1_735_000_000));
        let rng = Arc::new(SeededDeterministicRng::new(2305));
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));

        let own_pk = rt
            .provision_native_account(rng.as_ref(), "112233", "t-m23-h-prov")
            .unwrap();
        let peer_pk = "e".repeat(64);
        let secret_dm_body = "TOP_SECRET_DM_BODY_CANARY_98765";

        // Seed an inbound DM from peer_pk containing a sensitive plaintext canary
        {
            let mut dms = rt.private_dms.lock().unwrap();
            dms.push(PrivateDmRecordDto {
                id: "1".repeat(64),
                sender_pubkey: peer_pk.clone(),
                recipient_pubkey: own_pk,
                peer_pubkey: peer_pk.clone(),
                is_outgoing: false,
                content: secret_dm_body.to_string(),
                created_at_unix: clock.now_unix(),
                timestamp_unix: clock.now_unix(),
                protocol: "nip17".to_string(),
                inner_kind: 14,
                wrap_kind: 1059,
                gift_wrap_event: NostrEventEnvelope {
                    id: "1".repeat(64),
                    pubkey: "f".repeat(64),
                    created_at: clock.now_unix(),
                    kind: 1059,
                    tags: vec![vec!["-".to_string()]],
                    content: "ciphertext".to_string(),
                    sig: "0".repeat(128),
                },
            });
        }

        // Seed 1 NIP-52 calendar event on day +2 anchored to VirtualClock
        let today_day = clock.now_unix().div_euclid(86_400);
        let ev_day2_ts = (today_day + 2) * 86_400 + 3_600;
        let cal_ev = sign_deterministic_test_event(
            0x52,
            clock.now_unix(),
            31923,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "market-day".to_string()],
                vec!["title".to_string(), "Saturday Bitcoin Market".to_string()],
                vec!["start".to_string(), ev_day2_ts.to_string()],
            ],
            "Bring local produce".to_string(),
        );
        assert!(rt
            .push_feed_event_bounded(RelayScope::LocalCommunity, cal_ev, "t-m23-cal")
            .unwrap());

        let home_json = match rt.execute_command(RuntimeCommand::QueryHomeTiles, "t-m23-home-1") {
            RuntimeCommandResponse::Ok { message } => message,
            other => panic!("expected QueryHomeTiles Ok, got {other:?}"),
        };

        // INV-M23-04: STRICT ZERO BYTES of DM body plaintext in HomeTilesSnapshotDto JSON!
        assert!(!home_json.contains(secret_dm_body));
        assert!(!home_json.contains("+2.4%"));

        let snap: HomeTilesSnapshotDto = serde_json::from_str(&home_json).unwrap();
        // BackupRequired present before quiz; UnreadDms present; BentoRow present; AgendaSevenDay present; NextClassroomLesson HIDDEN (0 lessons)!
        assert!(snap
            .tiles
            .iter()
            .any(|t| matches!(t, HomeTileDto::BackupRequired { .. })));
        assert!(snap.tiles.iter().any(|t| matches!(
            t,
            HomeTileDto::UnreadDms { unread_count: 1, senders } if senders.len() == 1 && senders[0].pubkey_hex64 == peer_pk
        )));
        assert!(snap.tiles.iter().any(|t| matches!(
            t,
            HomeTileDto::AgendaSevenDay { today_day_index, days }
                if *today_day_index == today_day
                    && days.len() == 7
                    && days[2].event_count == 1
                    && days[2].events[0].title == "Saturday Bitcoin Market"
        )));
        assert!(!snap
            .tiles
            .iter()
            .any(|t| matches!(t, HomeTileDto::NextClassroomLesson { .. })));

        // Complete 3-word quiz + add a real kind:30023 classroom lesson -> BackupRequired disappears, NextClassroomLesson appears!
        let words = rt
            .security()
            .wallet_words_for_backup("t-m23-h-words")
            .unwrap()
            .words()
            .to_vec();
        rt.complete_backup_quiz([0, 2, 5], [&words[0], &words[2], &words[5]], "t-m23-h-quiz")
            .unwrap();
        let lesson_ev = sign_deterministic_test_event(
            0x53,
            clock.now_unix(),
            30023,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "lesson-1".to_string()],
                vec!["title".to_string(), "Self-Custody Basics".to_string()],
                vec!["duration".to_string(), "6 min".to_string()],
            ],
            "Plaintext lesson body".to_string(),
        );
        assert!(rt
            .push_feed_event_bounded(RelayScope::LocalCommunity, lesson_ev, "t-m23-lesson")
            .unwrap());

        let home_json_2 = match rt.execute_command(RuntimeCommand::QueryHomeTiles, "t-m23-home-2") {
            RuntimeCommandResponse::Ok { message } => message,
            other => panic!("expected QueryHomeTiles Ok, got {other:?}"),
        };
        let snap2: HomeTilesSnapshotDto = serde_json::from_str(&home_json_2).unwrap();
        assert!(!snap2
            .tiles
            .iter()
            .any(|t| matches!(t, HomeTileDto::BackupRequired { .. })));
        assert!(snap2.tiles.iter().any(|t| matches!(
            t,
            HomeTileDto::NextClassroomLesson { title, total_count: 1, .. } if title == "Self-Custody Basics"
        )));
    }

    #[test]
    fn m23_t6_t7_shop_wallet_isolation_escpos_receipt_smart_send_receive_and_quick_zap() {
        let clock = Arc::new(VirtualClock::new(1_735_000_000));
        let rng = Arc::new(SeededDeterministicRng::new(2306));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));

        // Provision Personal + Shop vaults
        let _p_pk = rt
            .provision_native_account(rng.as_ref(), "112233", "t-m23-6-p")
            .unwrap();
        let _s_pk = rt
            .provision_shop_account(rng.as_ref(), "445566", "t-m23-6-s")
            .unwrap();

        // Decision A2 blocks CreateReceiveAddress while LockedUnbacked
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::CreateReceiveAddress {
                    slot: ProfileSlot::Personal,
                    rail: "bitcoin_l1".to_string(),
                },
                "t-m23-addr-locked"
            ),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletBackupRequired
        ));

        // Activate both vaults via 3-word quizzes
        let p_words = rt
            .security()
            .wallet_words_for_backup("t-m23-6-pw")
            .unwrap()
            .words()
            .to_vec();
        rt.complete_backup_quiz(
            [0, 1, 2],
            [&p_words[0], &p_words[1], &p_words[2]],
            "t-m23-6-pq",
        )
        .unwrap();
        let s_words = rt
            .security()
            .shop_wallet_words_for_backup("t-m23-6-sw")
            .unwrap()
            .words()
            .to_vec();
        rt.complete_shop_backup_quiz(
            [0, 1, 2],
            [&s_words[0], &s_words[1], &s_words[2]],
            "t-m23-6-sq",
        )
        .unwrap();

        // Receive addresses work after backup activation (L1 + Spark)
        let l1_addr_json = match rt.execute_command(
            RuntimeCommand::CreateReceiveAddress {
                slot: ProfileSlot::Personal,
                rail: "bitcoin_l1".to_string(),
            },
            "t-m23-addr-l1",
        ) {
            RuntimeCommandResponse::Ok { message } => {
                serde_json::from_str::<serde_json::Value>(&message).unwrap()
            }
            other => panic!("expected L1 receive address Ok, got {other:?}"),
        };
        assert!(l1_addr_json["address"].as_str().unwrap().starts_with("bc1q"));

        // Credit Shop wallet (isolated from Personal wallet!) and switch active wallet slot
        rt.credit_settled_receive_for_slot(
            ProfileSlot::Shop,
            "idem-shop-in-1",
            "POS Sale",
            5_000,
            "t-m23-shop-in",
        )
        .unwrap();
        assert_eq!(rt.query_wallet_snapshot().balance_sats, 0);
        let shop_snap_json = match rt.execute_command(
            RuntimeCommand::SetActiveWalletSlot {
                slot: ProfileSlot::Shop,
            },
            "t-m23-slot-shop",
        ) {
            RuntimeCommandResponse::Ok { message } => {
                serde_json::from_str::<WalletSnapshotDto>(&message).unwrap()
            }
            other => panic!("expected SetActiveWalletSlot Ok, got {other:?}"),
        };
        assert_eq!(shop_snap_json.slot, ProfileSlot::Shop);
        assert_eq!(shop_snap_json.active_wallet_slot, ProfileSlot::Shop);
        assert_eq!(shop_snap_json.balance_sats, 5_000);
        assert!(shop_snap_json.has_shop_vault);

        // Shop outbound send MUST fail closed without confirmed_shop_wallet == true AND without Shop PIN!
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ExecuteSendPayment {
                    idempotency_key: "idem-shop-send-unconfirmed".to_string(),
                    target: "grace@rindingvijk.com".to_string(),
                    amount_sats: 500,
                    label: "Supplier".to_string(),
                    merchant_pubkey: None,
                    confirmed_target_sha256: None,
                    relay_payout_target_updated_at_unix: None,
                    slot: ProfileSlot::Shop,
                    confirmed_shop_wallet: false,
                },
                "t-m23-shop-unconf"
            ),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::PinLockedCooldown
        ));
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ExecuteSendPayment {
                    idempotency_key: "idem-shop-send-nopin".to_string(),
                    target: "grace@rindingvijk.com".to_string(),
                    amount_sats: 500,
                    label: "Supplier".to_string(),
                    merchant_pubkey: None,
                    confirmed_target_sha256: None,
                    relay_payout_target_updated_at_unix: None,
                    slot: ProfileSlot::Shop,
                    confirmed_shop_wallet: true,
                },
                "t-m23-shop-nopin"
            ),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::PinLockedCooldown
        ));

        // Unlock Shop Spend PIN + confirmed_shop_wallet: true -> succeeds and debits ONLY Shop wallet!
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::UnlockShopSpendPin {
                    pin: RedactedPin::from("445566"),
                },
                "t-m23-shop-unlock"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ExecuteSendPayment {
                    idempotency_key: "idem-shop-send-ok".to_string(),
                    target: "grace@rindingvijk.com".to_string(),
                    amount_sats: 500,
                    label: "Supplier".to_string(),
                    merchant_pubkey: None,
                    confirmed_target_sha256: None,
                    relay_payout_target_updated_at_unix: None,
                    slot: ProfileSlot::Shop,
                    confirmed_shop_wallet: true,
                },
                "t-m23-shop-ok"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert_eq!(rt.query_wallet_snapshot_for_slot(ProfileSlot::Shop).balance_sats, 4_500);

        // FormatEscposReceipt accepts clean non-PII receipt and blocks ESC injection & PII
        let clean_rcpt = ReceiptDocument {
            shop_or_wallet_label: "Shop: Mama Grace".to_string(),
            community_name: "Kijiji Community".to_string(),
            receipt_ref_short: "rcpt-500sat".to_string(),
            settled_at_utc_bucket: "2026-12-20 13:00 UTC".to_string(),
            amount_sats: 500,
            fiat_currency: Some("KES".to_string()),
            fiat_major_label: Some("KES 50.00".to_string()),
            payment_method_label: "Lightning".to_string(),
            public_merchant_qr_text: Some("mamagrace@rindingvijk.com".to_string()),
            thank_you_line: "Thank you!".to_string(),
        };
        let rcpt_resp = match rt.execute_command(
            RuntimeCommand::FormatEscposReceipt {
                receipt: clean_rcpt.clone(),
            },
            "t-m23-rcpt-ok",
        ) {
            RuntimeCommandResponse::Ok { message } => {
                serde_json::from_str::<serde_json::Value>(&message).unwrap()
            }
            other => panic!("expected FormatEscposReceipt Ok, got {other:?}"),
        };
        assert!(rcpt_resp["byte_len"].as_u64().unwrap() > 40);
        assert!(!rcpt_resp["escpos_base64"].as_str().unwrap().is_empty());

        let mut bad_rcpt = clean_rcpt;
        bad_rcpt.thank_you_line = "ESC \x1B@ inject".to_string();
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::FormatEscposReceipt { receipt: bad_rcpt },
                "t-m23-rcpt-ctl"
            ),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::ReceiptPiiViolation
        ));

        // ClassifyPaymentTarget + ConfigureQuickZapDefault + DrainReceivedZapReceipts
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ClassifyPaymentTarget {
                    target: "http://rindingvijk.com/.well-known/lnurlp/grace".to_string(),
                },
                "t-m23-cls-http"
            ),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::WalletPlaintextHttpLnurlBlocked
        ));
        let qz_resp = match rt.execute_command(
            RuntimeCommand::ConfigureQuickZapDefault { amount_sats: 1_500 },
            "t-m23-qz-1500",
        ) {
            RuntimeCommandResponse::Ok { message } => {
                serde_json::from_str::<serde_json::Value>(&message).unwrap()
            }
            other => panic!("expected ConfigureQuickZapDefault Ok, got {other:?}"),
        };
        assert_eq!(qz_resp["quick_zap_default_sats"], 1_500);
        assert_eq!(qz_resp["requires_pin"], true);
        assert_eq!(rt.query_wallet_snapshot().quick_zap_default_sats, 1_500);

        let drain_resp = match rt.execute_command(
            RuntimeCommand::DrainReceivedZapReceipts {
                slot: ProfileSlot::Personal,
            },
            "t-m23-drain",
        ) {
            RuntimeCommandResponse::Ok { message } => {
                serde_json::from_str::<serde_json::Value>(&message).unwrap()
            }
            other => panic!("expected DrainReceivedZapReceipts Ok, got {other:?}"),
        };
        assert_eq!(drain_resp["relayed_count"], 0);
    }

    #[test]
    fn m23_sec01_execute_send_payment_blocks_unconfirmed_72h_and_swapped_merchant_before_wallet_dispatch() {
        let clock = Arc::new(VirtualClock::new(1_735_500_000));
        let rng = Arc::new(SeededDeterministicRng::new(2308));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let now = rt.security.now_unix();

        let _p_pk = rt
            .provision_native_account(rng.as_ref(), "135790", "t-sec01-prov")
            .unwrap();
        let p_words = rt
            .security()
            .wallet_words_for_backup("t-sec01-pw")
            .unwrap()
            .words()
            .to_vec();
        rt.complete_backup_quiz(
            [0, 1, 2],
            [&p_words[0], &p_words[1], &p_words[2]],
            "t-sec01-qok",
        )
        .unwrap();
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::UnlockSpendPin {
                    pin: RedactedPin::from("135790"),
                },
                "t-sec01-pin"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        rt.credit_settled_receive_for_slot(
            ProfileSlot::Personal,
            "idem-sec01-credit",
            "Seed",
            10_000,
            "t-sec01-credit",
        )
        .unwrap();

        let merchant_pk = "b".repeat(64);
        let target_a = "mamagrace@rindingvijk.com";
        let target_b = "attacker@rindingvijk.com";

        // 1. Recently updated merchant (< 72h) without explicit confirmed_target_sha256 MUST fail closed BEFORE debit!
        let err_72h = rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                slot: ProfileSlot::Personal,
                confirmed_shop_wallet: false,
                idempotency_key: "idem-sec01-72h".to_string(),
                target: target_a.to_string(),
                amount_sats: 500,
                label: "Coffee".to_string(),
                merchant_pubkey: Some(merchant_pk.clone()),
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: Some(now - 3_600),
            },
            "t-sec01-72h",
        );
        assert!(matches!(
            err_72h,
            RuntimeCommandResponse::Err { error }
                if error.code == ErrorCode::WalletPayoutTargetRecentlyChanged
        ));
        assert_eq!(rt.query_wallet_snapshot().balance_sats, 10_000);

        // 2. First confirmed/aged payment (> 72h old) pins target_a cleanly
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ExecuteSendPayment {
                    slot: ProfileSlot::Personal,
                    confirmed_shop_wallet: false,
                    idempotency_key: "idem-sec01-ok1".to_string(),
                    target: target_a.to_string(),
                    amount_sats: 500,
                    label: "Coffee".to_string(),
                    merchant_pubkey: Some(merchant_pk.clone()),
                    confirmed_target_sha256: None,
                    relay_payout_target_updated_at_unix: Some(now - 300_000),
                },
                "t-sec01-ok1"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert_eq!(rt.query_wallet_snapshot().balance_sats, 9_500);

        // 3. Swapped target_b for the SAME merchant without confirmation MUST fail closed BEFORE debit!
        let err_swap = rt.execute_command(
            RuntimeCommand::ExecuteSendPayment {
                slot: ProfileSlot::Personal,
                confirmed_shop_wallet: false,
                idempotency_key: "idem-sec01-swap".to_string(),
                target: target_b.to_string(),
                amount_sats: 500,
                label: "Swapped".to_string(),
                merchant_pubkey: Some(merchant_pk),
                confirmed_target_sha256: None,
                relay_payout_target_updated_at_unix: Some(now - 300_000),
            },
            "t-sec01-swap",
        );
        assert!(matches!(
            err_swap,
            RuntimeCommandResponse::Err { error }
                if error.code == ErrorCode::WalletPayoutTargetRecentlyChanged
        ));
        assert_eq!(rt.query_wallet_snapshot().balance_sats, 9_500);
    }

    #[test]
    fn m23_sec07_local_zap_receipt_protection_accepts_breez_inner_9734_and_rejects_unprotected() {
        let clock = Arc::new(VirtualClock::new(1_735_500_000));
        let rng = Arc::new(SeededDeterministicRng::new(2309));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let _p_pk = rt
            .provision_native_account(rng.as_ref(), "135790", "t-sec07-prov")
            .unwrap();
        let now = rt.security.now_unix();
        let active_relay = rt.query_profile_state().active_community.relay_url;
        let recip_pk = "c".repeat(64);
        let sender_pk = "d".repeat(64);

        // Build inner kind: 9734 WITH NIP-70 ["-"] and canonical community relays tag
        let inner_9734_protected = NostrEventEnvelope {
            id: "1".repeat(64),
            pubkey: sender_pk.clone(),
            created_at: now,
            kind: KIND_ZAP_REQUEST,
            tags: vec![
                vec!["-".to_string()],
                vec!["p".to_string(), recip_pk.clone()],
                vec!["relays".to_string(), active_relay.clone()],
                vec!["amount".to_string(), "21000".to_string()],
            ],
            content: "Asante!".to_string(),
            sig: "2".repeat(128),
        };
        let desc_protected = serde_json::to_string(&inner_9734_protected).unwrap();

        // 1. External Breez-signed kind: 9735 (NO outer ["-"], inner 9734 carries ["-"]) MUST pass!
        let signer_key = SigningKey::from_bytes(&[0x42u8; 32]).unwrap();
        let signer_pk = hex::encode(signer_key.verifying_key().to_bytes());
        let tags_9735 = vec![
            vec!["p".to_string(), recip_pk.clone()],
            vec!["description".to_string(), desc_protected],
            vec!["bolt11".to_string(), "lnbc210n1p3example".to_string()],
        ];
        let canonical_9735 =
            serde_json::json!([0, signer_pk, now, KIND_ZAP_RECEIPT, tags_9735, ""]).to_string();
        let id_bytes: [u8; 32] = Sha256::digest(canonical_9735.as_bytes()).into();
        let sig = signer_key
            .sign_raw(&id_bytes, &[0x11u8; 32])
            .unwrap()
            .to_bytes();
        let breez_9735 = NostrEventEnvelope {
            id: hex::encode(id_bytes),
            pubkey: signer_pk.clone(),
            created_at: now,
            kind: KIND_ZAP_RECEIPT,
            tags: tags_9735,
            content: String::new(),
            sig: hex::encode(sig),
        };
        assert!(!breez_9735.has_nip70_protected_tag());
        assert!(is_local_community_zap_receipt_protected(&breez_9735));
        assert!(rt
            .enqueue_signed_event_to_outbox(
                RelayScope::LocalCommunity,
                &active_relay,
                breez_9735,
                "t-sec07-enq"
            )
            .unwrap());

        // 2. Unprotected kind: 9735 (neither outer nor inner 9734 carries ["-"]) MUST be rejected!
        let inner_9734_unprotected = NostrEventEnvelope {
            id: "3".repeat(64),
            pubkey: sender_pk,
            created_at: now,
            kind: KIND_ZAP_REQUEST,
            tags: vec![
                vec!["p".to_string(), recip_pk.clone()],
                vec!["relays".to_string(), active_relay],
            ],
            content: String::new(),
            sig: "4".repeat(128),
        };
        let unprotected_9735 = NostrEventEnvelope {
            id: "5".repeat(64),
            pubkey: signer_pk,
            created_at: now,
            kind: KIND_ZAP_RECEIPT,
            tags: vec![
                vec!["p".to_string(), recip_pk],
                vec![
                    "description".to_string(),
                    serde_json::to_string(&inner_9734_unprotected).unwrap(),
                ],
            ],
            content: String::new(),
            sig: "6".repeat(128),
        };
        assert!(!is_local_community_zap_receipt_protected(&unprotected_9735));
    }

    #[test]
    fn market_query_visibility_owner_vs_other_sold_expired_and_foreign_mutation_denied() {
        let now = 1_700_800_000i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(7788));
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let _own_pk = rt
            .provision_native_account(rng.as_ref(), "123456", "t-own-prov")
            .unwrap();

        let make_foreign_listing =
            |d: &str, status: &str, exp: i64| -> NostrEventEnvelope {
                sign_deterministic_test_event(
                    0x55,
                    now - 100,
                    30402,
                    vec![
                        vec!["-".to_string()],
                        vec!["d".to_string(), d.to_string()],
                        vec!["listing_type".to_string(), "member_p2p".to_string()],
                        vec!["title".to_string(), format!("Foreign {d}")],
                        vec!["summary".to_string(), "Neighbor listing".to_string()],
                        vec!["price".to_string(), "500".to_string(), "SAT".to_string()],
                        vec!["sats".to_string(), "500".to_string()],
                        vec!["status".to_string(), status.to_string()],
                        vec!["expiration".to_string(), exp.to_string()],
                    ],
                    "Neighbor listing".to_string(),
                )
            };

        let f_avail = make_foreign_listing("lst_f_avail", "available", now + 86_400);
        let f_res = make_foreign_listing("lst_f_res", "reserved", now + 86_400);
        let f_sold = make_foreign_listing("lst_f_sold", "sold", now + 86_400);
        let f_exp = make_foreign_listing("lst_f_exp", "available", now - 1);
        let foreign_pk = f_avail.pubkey.clone();
        let f_avail_id = f_avail.id.clone();

        for ev in [f_avail, f_res, f_sold, f_exp] {
            assert!(rt
                .ingest_synced_event_bounded(RelayScope::LocalCommunity, ev, "t-ing-f")
                .unwrap());
        }

        // Caller publishes own listing, marks Sold, and lets it expire
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::PublishMarketListing {
                    listing_id: Some("lst_mine".to_string()),
                    slot: Some(ProfileSlot::Personal),
                    title: "My Solar Lamp".to_string(),
                    description: "Works well".to_string(),
                    price_sats: 1_500,
                    price_amount_str: Some("1500".to_string()),
                    currency: Some("SAT".to_string()),
                    category: Some("Electronics".to_string()),
                    discount_label: None,
                    image_ref: None,
                    image_refs: vec![],
                    tags: vec!["solar".to_string()],
                    stock_mode: None,
                    fulfillment_mode: None,
                    payment_preference: None,
                    pickup_area: Some("Central Stage".to_string()),
                },
                "t-pub-mine",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::UpdateMarketListingStatus {
                    listing_id: "lst_mine".to_string(),
                    status: MarketListingStatus::Sold,
                },
                "t-sold-mine",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        // Other users' Sold & expired listings are hidden; own Sold + other Available/Reserved are shown!
        let visible_ids: Vec<String> = rt
            .query_market_listings()
            .into_iter()
            .map(|l| l.listing_id)
            .collect();
        assert!(visible_ids.contains(&"lst_mine".to_string()));
        assert!(visible_ids.contains(&"lst_f_avail".to_string()));
        assert!(visible_ids.contains(&"lst_f_res".to_string()));
        assert!(!visible_ids.contains(&"lst_f_sold".to_string()));
        assert!(!visible_ids.contains(&"lst_f_exp".to_string()));

        // Foreign mutations MUST fail closed with RelayMembershipDenied!
        for cmd in [
            RuntimeCommand::UpdateMarketListingStatus {
                listing_id: "lst_f_avail".to_string(),
                status: MarketListingStatus::Sold,
            },
            RuntimeCommand::RenewMarketListing {
                listing_id: "lst_f_avail".to_string(),
            },
            RuntimeCommand::DeleteMarketListing {
                listing_id: "lst_f_avail".to_string(),
            },
        ] {
            match rt.execute_command(cmd, "t-foreign-deny") {
                RuntimeCommandResponse::Err { error } => {
                    assert_eq!(error.code, ErrorCode::RelayMembershipDenied)
                }
                other => panic!("expected RelayMembershipDenied for foreign listing, got {other:?}"),
            }
        }

        // Spoofed kind:5 from wrong author does NOT delete foreign listing
        let spoof_del = sign_deterministic_test_event(
            0x66,
            now + 5,
            5,
            vec![
                vec!["-".to_string()],
                vec!["e".to_string(), f_avail_id.clone()],
                vec![
                    "a".to_string(),
                    format!("30402:{foreign_pk}:lst_f_avail"),
                ],
            ],
            String::new(),
        );
        assert!(!rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, spoof_del, "t-spoof-del")
            .unwrap());
        assert!(rt
            .query_market_listings()
            .iter()
            .any(|l| l.listing_id == "lst_f_avail"));

        // Authentic kind:5 from the real author removes their listing cleanly
        let auth_del = sign_deterministic_test_event(
            0x55,
            now + 6,
            5,
            vec![
                vec!["-".to_string()],
                vec!["e".to_string(), f_avail_id],
            ],
            String::new(),
        );
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, auth_del, "t-auth-del")
            .unwrap());
        assert!(!rt
            .query_market_listings()
            .iter()
            .any(|l| l.listing_id == "lst_f_avail"));

        // SEC-MKT-L1: bounded RAM cache cap MAX_MARKET_LISTINGS_CACHE = 256 with FIFO eviction
        for i in 0..(MAX_MARKET_LISTINGS_CACHE + 12) {
            let ev = make_foreign_listing(&format!("lst_cap_{i}"), "available", now + 86_400);
            assert!(rt
                .ingest_synced_event_bounded(RelayScope::LocalCommunity, ev, "t-cap")
                .unwrap());
        }
        let cached_len = rt.market_listings.lock().unwrap().len();
        assert_eq!(cached_len, MAX_MARKET_LISTINGS_CACHE);
    }

    #[test]
    fn market_listing_mandatory_category_and_custom_nip11_categories_fail_closed() {
        let now = 1_700_850_000i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(8899));
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let _pk = rt
            .provision_native_account(rng.as_ref(), "123456", "t-cat-prov")
            .unwrap();

        // 1. Default seeded CommunityStateDto exposes all 12 canonical categories
        let profile_state = rt.query_profile_state();
        assert_eq!(
            profile_state.active_community.market_categories,
            default_market_listing_categories()
        );
        assert_eq!(profile_state.active_community.market_categories.len(), 12);

        // Legacy CommunityStateDto JSON without `market_categories` deserializes cleanly with all 12 defaults
        let legacy_comm_json = r#"{
            "community_id": "legacy-hub",
            "name": "Legacy Hub",
            "relay_url": "wss://relay.legacy.example",
            "blossom_url": "https://media.legacy.example",
            "lnurl_domain": "rindingvijk.com",
            "address_rail_mode": "shared_fallback_domain",
            "fiat_currency": "KES",
            "city_weather_code": "sunny",
            "role": "neighbor"
        }"#;
        let decoded_legacy: CommunityStateDto = serde_json::from_str(legacy_comm_json).unwrap();
        assert_eq!(
            decoded_legacy.market_categories,
            default_market_listing_categories()
        );

        // 2. PublishMarketListing rejects None, empty, whitespace, and unlisted category fail-closed
        for bad_cat in [
            None,
            Some(String::new()),
            Some("   ".to_string()),
            Some("Weapons & Explosives".to_string()),
        ] {
            let resp = rt.execute_command(
                RuntimeCommand::PublishMarketListing {
                    listing_id: Some("lst_bad_cat".to_string()),
                    slot: Some(ProfileSlot::Personal),
                    title: "Fresh Bananas".to_string(),
                    description: "Ripe sweet bananas".to_string(),
                    price_sats: 1_200,
                    price_amount_str: Some("1200".to_string()),
                    currency: Some("SAT".to_string()),
                    category: bad_cat.clone(),
                    discount_label: None,
                    image_ref: None,
                    image_refs: vec![],
                    tags: vec![],
                    stock_mode: None,
                    fulfillment_mode: None,
                    payment_preference: None,
                    pickup_area: None,
                },
                "t-pub-bad-cat",
            );
            match resp {
                RuntimeCommandResponse::Err { error } => assert_eq!(
                    error.code,
                    ErrorCode::MarketplaceListingTypeInvalid,
                    "expected MarketplaceListingTypeInvalid for category {bad_cat:?}"
                ),
                other => panic!("expected Err for category {bad_cat:?}, got {other:?}"),
            }
        }

        // 3. PublishMarketListing accepts newly added default category ("Bikes & Transport")
        let ok_resp = rt.execute_command(
            RuntimeCommand::PublishMarketListing {
                listing_id: Some("lst_bike".to_string()),
                slot: Some(ProfileSlot::Personal),
                title: "Commuter Bicycle".to_string(),
                description: "Well-maintained city bike".to_string(),
                price_sats: 25_000,
                price_amount_str: Some("25000".to_string()),
                currency: Some("SAT".to_string()),
                category: Some("Bikes & Transport".to_string()),
                discount_label: None,
                image_ref: None,
                image_refs: vec![],
                tags: vec!["bicycle".to_string()],
                stock_mode: None,
                fulfillment_mode: None,
                payment_preference: None,
                pickup_area: None,
            },
            "t-pub-bike",
        );
        let ok_dto: MarketListingDto = match ok_resp {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok for Bikes & Transport, got {other:?}"),
        };
        assert_eq!(ok_dto.category.as_deref(), Some("Bikes & Transport"));

        // 4. Community with custom NIP-11 `market_categories` propagates allowlist and rejects defaults not in list
        struct CustomCategoriesTransport {
            host: String,
            categories: Vec<String>,
        }
        impl LiveNetworkTransport for CustomCategoriesTransport {
            fn is_live_enabled(&self) -> bool {
                true
            }
            fn fetch_nip11<'a>(
                &'a self,
                relay_url: &'a str,
                _cancel_rx: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::Nip11FetchedDocument>
            {
                let host = self.host.clone();
                let cats = self.categories.clone();
                let url_owned = relay_url.to_string();
                let tid = trace_id.to_string();
                Box::pin(async move {
                    let (canonical_wss, parsed_host) =
                        validate_relay_origin_for_https(&url_owned, &tid)?;
                    assert_eq!(parsed_host, host);
                    let blossom = format!("https://media.{host}");
                    Ok(adapter_relay_sync::http_client::Nip11FetchedDocument {
                        canonical_wss_url: canonical_wss,
                        relay_host: host,
                        canonical_blossom_url: blossom.clone(),
                        pubkey: None,
                        p2p_listing_expiry_days: DEFAULT_MARKET_P2P_EXPIRY_DAYS,
                        market_categories: cats,
                        doc: core_types::CircularEconomyNip11V1 {
                            supported_nips: vec![1, 11, 29, 40, 42, 43, 56, 57, 59, 70, 99],
                            limitation: core_types::Nip11Limitation {
                                auth_required: true,
                                restricted_writes: true,
                            },
                            circular_economy_profile: core_types::CircularEconomyProfileV1 {
                                version: "1.0".to_string(),
                                relay_auth_mode: "closed_nip42".to_string(),
                                nip42_max_skew_seconds: 60,
                                admission_modes: vec!["invite_qr".to_string()],
                                blossom_url: blossom,
                                blossom_private_class: "B-1".to_string(),
                                steward_report_delivery: "nip59_steward".to_string(),
                                directory_card: DirectoryCard7Fields {
                                    name: "Solar Village Hub".to_string(),
                                    welcome_summary: "Custom category community.".to_string(),
                                    approx_member_count: 25,
                                    verified_merchant_count: 4,
                                    supported_languages: vec!["en".to_string()],
                                    local_currency: "KES".to_string(),
                                    public_classroom_preview_refs: vec![],
                                },
                                board_policy_summary: core_types::BoardPolicySummary {
                                    merchant_max_active_discounts: 3,
                                    merchant_broadcast_max_per_24h: 1,
                                    merchant_discount_max_expiry_seconds: 2_592_000,
                                },
                                lnurl_profile: None,
                            },
                        },
                    })
                })
            }
            fn redeem_admission_invite<'a>(
                &'a self,
                relay_url: &'a str,
                invite_code: &'a str,
                x_nostr_auth_json: &'a str,
                cancel_rx: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> network::TransportFuture<
                'a,
                adapter_relay_sync::http_client::AdmissionRedeemWireResult,
            > {
                DisabledLiveNetworkTransport.redeem_admission_invite(
                    relay_url,
                    invite_code,
                    x_nostr_auth_json,
                    cancel_rx,
                    trace_id,
                )
            }
            fn sync_community_relay<'a>(
                &'a self,
                _canonical_relay_url: &'a str,
                _since_unix: Option<i64>,
                _sign_nip42: Nip42SignerFn,
                _cancel_rx: tokio::sync::watch::Receiver<u64>,
                _trace_id: &'a str,
            ) -> network::TransportFuture<'a, network::RelaySyncBatchResult> {
                Box::pin(async move {
                    Ok(network::RelaySyncBatchResult {
                        events: vec![],
                        revoked_or_closed: false,
                    })
                })
            }
            fn publish_community_event<'a>(
                &'a self,
                _canonical_relay_url: &'a str,
                _event: &'a NostrEventEnvelope,
                _sign_nip42: Nip42SignerFn,
                _cancel_rx: tokio::sync::watch::Receiver<u64>,
                _trace_id: &'a str,
            ) -> network::TransportFuture<'a, network::RelayPublishResult> {
                Box::pin(async move {
                    Ok(network::RelayPublishResult {
                        accepted: true,
                        message: "ok".to_string(),
                        revoked_or_closed: false,
                    })
                })
            }
            fn sync_public_relay<'a>(
                &'a self,
                public_relay_url: &'a str,
                since_unix: Option<i64>,
                cancel_rx: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> network::TransportFuture<'a, Vec<NostrEventEnvelope>> {
                DisabledLiveNetworkTransport.sync_public_relay(
                    public_relay_url,
                    since_unix,
                    cancel_rx,
                    trace_id,
                )
            }
            fn publish_public_event<'a>(
                &'a self,
                public_relay_url: &'a str,
                event: &'a NostrEventEnvelope,
                known_private_origins: &'a [String],
                cancel_rx: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> network::TransportFuture<'a, (bool, String)> {
                DisabledLiveNetworkTransport.publish_public_event(
                    public_relay_url,
                    event,
                    known_private_origins,
                    cancel_rx,
                    trace_id,
                )
            }
            fn upload_blossom<'a>(
                &'a self,
                blossom_origin: &'a str,
                storage_class: MediaClass,
                mime: &'a str,
                stripped_bytes: &'a [u8],
                expected_sha256: &'a str,
                x_nostr_auth_json: &'a str,
                cancel_rx: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::BlossomUploadWireResult>
            {
                DisabledLiveNetworkTransport.upload_blossom(
                    blossom_origin,
                    storage_class,
                    mime,
                    stripped_bytes,
                    expected_sha256,
                    x_nostr_auth_json,
                    cancel_rx,
                    trace_id,
                )
            }
            fn fetch_blossom<'a>(
                &'a self,
                blossom_origin: &'a str,
                sha256: &'a str,
                storage_class: MediaClass,
                x_nostr_auth_json: Option<&'a str>,
                cancel_rx: tokio::sync::watch::Receiver<u64>,
                trace_id: &'a str,
            ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::BlossomFetchWireResult>
            {
                DisabledLiveNetworkTransport.fetch_blossom(
                    blossom_origin,
                    sha256,
                    storage_class,
                    x_nostr_auth_json,
                    cancel_rx,
                    trace_id,
                )
            }
        }

        let live_rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(Arc::new(CustomCategoriesTransport {
                host: "relay.solar-village.org".to_string(),
                categories: vec!["Solar & Energy".to_string(), "Livestock".to_string()],
            }));
        let _live_pk = live_rt
            .provision_native_account(rng.as_ref(), "123456", "t-live-prov")
            .unwrap();
        assert!(matches!(
            live_rt.execute_command(
                RuntimeCommand::JoinCommunityLive {
                    relay_url: "wss://relay.solar-village.org".to_string(),
                    invite_code: None,
                    expected_blossom_url: None,
                },
                "t-join-custom-cats",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let live_profile = live_rt.query_profile_state();
        assert_eq!(
            live_profile.active_community.market_categories,
            vec!["Solar & Energy".to_string(), "Livestock".to_string()]
        );

        // Custom category accepted
        let cust_ok = live_rt.execute_command(
            RuntimeCommand::PublishMarketListing {
                listing_id: Some("lst_solar_panel".to_string()),
                slot: Some(ProfileSlot::Personal),
                title: "100W Solar Kit".to_string(),
                description: "Includes charge controller".to_string(),
                price_sats: 40_000,
                price_amount_str: Some("40000".to_string()),
                currency: Some("SAT".to_string()),
                category: Some("Solar & Energy".to_string()),
                discount_label: None,
                image_ref: None,
                image_refs: vec![],
                tags: vec!["solar".to_string()],
                stock_mode: None,
                fulfillment_mode: None,
                payment_preference: None,
                pickup_area: None,
            },
            "t-pub-cust-ok",
        );
        let cust_dto: MarketListingDto = match cust_ok {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok for custom category, got {other:?}"),
        };
        assert_eq!(cust_dto.category.as_deref(), Some("Solar & Energy"));

        // Default category NOT in this community's custom list fails closed!
        match live_rt.execute_command(
            RuntimeCommand::PublishMarketListing {
                listing_id: Some("lst_default_denied".to_string()),
                slot: Some(ProfileSlot::Personal),
                title: "Fresh Mangoes".to_string(),
                description: "Sweet".to_string(),
                price_sats: 1_000,
                price_amount_str: Some("1000".to_string()),
                currency: Some("SAT".to_string()),
                category: Some("Food & Groceries".to_string()),
                discount_label: None,
                image_ref: None,
                image_refs: vec![],
                tags: vec![],
                stock_mode: None,
                fulfillment_mode: None,
                payment_preference: None,
                pickup_area: None,
            },
            "t-pub-cust-deny",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::MarketplaceListingTypeInvalid)
            }
            other => panic!("expected Err for unlisted default category, got {other:?}"),
        }
    }

    #[test]
    fn adr0006_s9_classroom_commands_role_gating_quiz_e2ee_progress_homework_and_certificates() {
        let now = 1_700_995_000i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(9609));

        // 1. Empty live community MUST return 0 mockup courses!
        let live_empty_rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(Arc::new(MockLiveEnabledTransport {
                allow_live_join_for_host: Some("relay.empty-live.org".to_string()),
            }));
        let _ = live_empty_rt
            .provision_native_account(rng.as_ref(), "123456", "t-cls-empty-prov")
            .unwrap();
        assert!(matches!(
            live_empty_rt.execute_command(
                RuntimeCommand::JoinCommunityLive {
                    relay_url: "wss://relay.empty-live.org".to_string(),
                    invite_code: None,
                    expected_blossom_url: None,
                },
                "t-cls-empty-join",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let empty_overview: ClassroomOverviewDto = match live_empty_rt.execute_command(
            RuntimeCommand::QueryClassroomOverview { caller_roles: None },
            "t-cls-empty-q",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok overview on empty live community, got {other:?}"),
        };
        assert!(empty_overview.courses.is_empty());
        assert!(empty_overview.certificates.is_empty());
        assert_eq!(empty_overview.educator_progress_receipts_queued, 0);

        // 2. Active community with cached real kind:30004 syllabi + kind:30023 lessons
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let learner_pk = rt
            .provision_native_account(rng.as_ref(), "123456", "t-cls-prov")
            .unwrap();
        let set_active_role = |role: CommunityRole| {
            let mut g = rt.communities.lock().unwrap();
            let active_id = g.active_community_id.clone();
            for c in &mut g.joined {
                if c.community_id == active_id {
                    c.role = role;
                }
            }
        };
        let local_educator_pk =
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".to_string();
        let untrusted_origin_pk = "f".repeat(64);

        let quiz_json = serde_json::json!({
            "schema_version": "1",
            "quiz_id": "quiz-tour-2",
            "pass_threshold_pct": 100,
            "questions": [
                {
                    "id": "q1",
                    "prompt_plain_text": "Do Lightning payments settle instantly?",
                    "choices": [
                        { "id": "yes", "text_plain_text": "Yes" },
                        { "id": "no", "text_plain_text": "No" }
                    ],
                    "correct_choice_id": "yes",
                    "explanation_plain_text": "Lightning settles within seconds."
                },
                {
                    "id": "q2",
                    "prompt_plain_text": "Should you share your 12-word recovery phrase?",
                    "choices": [
                        { "id": "never", "text_plain_text": "Never" },
                        { "id": "always", "text_plain_text": "Always" }
                    ],
                    "correct_choice_id": "never",
                    "explanation_plain_text": "Your seed phrase stays strictly private."
                }
            ]
        })
        .to_string();

        let tour_syllabus = sign_deterministic_test_event(
            0x61,
            now - 100,
            KIND_CLASSROOM_SYLLABUS,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "community-tour".to_string()],
                vec!["title".to_string(), "Community Tour".to_string()],
                vec![
                    "description".to_string(),
                    "Discover local merchants and Bitcoin basics".to_string(),
                ],
                vec!["role".to_string(), "tourist".to_string()],
                vec!["role".to_string(), "neighbor".to_string()],
                vec!["educator".to_string(), local_educator_pk.clone()],
                vec!["educator_name".to_string(), "Teacher Amina".to_string()],
                vec!["provenance".to_string(), "local".to_string()],
                vec!["reward_sats".to_string(), "500".to_string()],
                vec!["reward_max_spots".to_string(), "10".to_string()],
                vec!["reward_spots_claimed".to_string(), "2".to_string()],
                vec!["lesson".to_string(), "tour-l1".to_string()],
                vec!["lesson".to_string(), "tour-l2".to_string()],
            ],
            "Welcome to our community tour.".to_string(),
        );
        let tour_l1 = sign_deterministic_test_event(
            0x61,
            now - 90,
            KIND_CLASSROOM_LESSON,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "tour-l1".to_string()],
                vec!["course".to_string(), "community-tour".to_string()],
                vec!["title".to_string(), "Welcome & Local Shops".to_string()],
                vec!["summary".to_string(), "Meet verified shops".to_string()],
                vec!["duration".to_string(), "4 min".to_string()],
                vec!["has_assignment".to_string(), "true".to_string()],
            ],
            "# Welcome\nWatch: https://youtu.be/dQw4w9WgXcQ".to_string(),
        );
        let tour_l2 = sign_deterministic_test_event(
            0x61,
            now - 80,
            KIND_CLASSROOM_LESSON,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "tour-l2".to_string()],
                vec!["course".to_string(), "community-tour".to_string()],
                vec!["title".to_string(), "Self-Check Quiz".to_string()],
                vec!["duration".to_string(), "3 min".to_string()],
                vec!["quiz_json".to_string(), quiz_json],
            ],
            "Complete the self-check quiz below.".to_string(),
        );
        let cohort_syllabus = sign_deterministic_test_event(
            0x62,
            now - 70,
            KIND_CLASSROOM_SYLLABUS,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "mothers-cohort".to_string()],
                vec!["title".to_string(), "Program Cohort".to_string()],
                vec!["role".to_string(), "program_member".to_string()],
                vec!["role".to_string(), "verified_merchant".to_string()],
                vec!["educator".to_string(), local_educator_pk.clone()],
            ],
            "Restricted cohort syllabus.".to_string(),
        );

        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, tour_syllabus, "t-ing-1")
            .unwrap());
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, tour_l1, "t-ing-2")
            .unwrap());
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, tour_l2, "t-ing-3")
            .unwrap());
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, cohort_syllabus, "t-ing-4")
            .unwrap());

        // 3. Role gating (SEC-T3-02): authoritative active_comm.role enforces Tourist / ProgramMember / escalation denial!
        set_active_role(CommunityRole::Tourist);
        let tourist_overview: ClassroomOverviewDto = match rt.execute_command(
            RuntimeCommand::QueryClassroomOverview { caller_roles: None },
            "t-q-tourist",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok tourist overview, got {other:?}"),
        };
        assert_eq!(tourist_overview.courses.len(), 1);
        assert_eq!(tourist_overview.courses[0].id, "community-tour");
        assert_eq!(tourist_overview.courses[0].lessons.len(), 2);
        assert_eq!(
            tourist_overview.courses[0].reward_status,
            ClassroomRewardStatus::None
        );

        // Escalation attempt: Tourist claiming Owner/ProgramMember MUST NOT unlock restricted courses!
        let escalated_overview: ClassroomOverviewDto = match rt.execute_command(
            RuntimeCommand::QueryClassroomOverview {
                caller_roles: Some(vec![CommunityRole::Owner, CommunityRole::ProgramMember]),
            },
            "t-q-escalate",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok fail-closed escalated overview, got {other:?}"),
        };
        assert!(escalated_overview.courses.is_empty());

        // Direct command calls by Tourist on restricted ProgramMember course MUST fail closed with RelayChannelAclDenied!
        for denied_cmd in [
            RuntimeCommand::CompleteClassroomLesson {
                course_id: "mothers-cohort".to_string(),
                lesson_id: "l1".to_string(),
                quiz_answers: BTreeMap::new(),
                educator_pubkeys: vec![],
            },
            RuntimeCommand::SubmitClassroomHomework {
                course_id: "mothers-cohort".to_string(),
                lesson_id: "l1".to_string(),
                message_plain_text: "Attempted unauthorized submission".to_string(),
                attachment_sha256: None,
                educator_pubkeys: vec![],
            },
            RuntimeCommand::ToggleCourseOfflineSaved {
                course_id: "mothers-cohort".to_string(),
                saved_offline: true,
            },
        ] {
            match rt.execute_command(denied_cmd, "t-sec-t3-02") {
                RuntimeCommandResponse::Err { error } => {
                    assert_eq!(error.code, ErrorCode::RelayChannelAclDenied);
                }
                other => panic!("expected RelayChannelAclDenied for Tourist on cohort, got {other:?}"),
            }
        }

        // SEC-T3-01: Uncached course_id MUST fail closed with ClassroomCurriculumMissingLesson (zero self-allowlist bypass!)
        for uncached_cmd in [
            RuntimeCommand::CompleteClassroomLesson {
                course_id: "nonexistent-course".to_string(),
                lesson_id: "l1".to_string(),
                quiz_answers: BTreeMap::new(),
                educator_pubkeys: vec![untrusted_origin_pk.clone()],
            },
            RuntimeCommand::SubmitClassroomHomework {
                course_id: "nonexistent-course".to_string(),
                lesson_id: "l1".to_string(),
                message_plain_text: "Self-allowlist bypass attempt".to_string(),
                attachment_sha256: None,
                educator_pubkeys: vec![untrusted_origin_pk.clone()],
            },
            RuntimeCommand::ToggleCourseOfflineSaved {
                course_id: "nonexistent-course".to_string(),
                saved_offline: true,
            },
        ] {
            match rt.execute_command(uncached_cmd, "t-sec-t3-01") {
                RuntimeCommandResponse::Err { error } => {
                    assert_eq!(error.code, ErrorCode::ClassroomCurriculumMissingLesson);
                }
                other => panic!("expected ClassroomCurriculumMissingLesson for uncached course, got {other:?}"),
            }
        }

        // ProgramMember sees mothers-cohort
        set_active_role(CommunityRole::ProgramMember);
        let cohort_overview: ClassroomOverviewDto = match rt.execute_command(
            RuntimeCommand::QueryClassroomOverview { caller_roles: None },
            "t-q-cohort",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok cohort overview, got {other:?}"),
        };
        assert_eq!(cohort_overview.courses.len(), 1);
        assert_eq!(cohort_overview.courses[0].id, "mothers-cohort");

        // Restore Neighbor role for remaining Community Tour checks
        set_active_role(CommunityRole::Neighbor);
        let fail_closed_empty_roles: ClassroomOverviewDto = match rt.execute_command(
            RuntimeCommand::QueryClassroomOverview {
                caller_roles: Some(vec![]),
            },
            "t-q-empty-roles",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok fail-closed overview, got {other:?}"),
        };
        assert!(fail_closed_empty_roles.courses.is_empty());

        // 4. Multi-question quiz_schema_v1 fail -> completed=false, 0 receipts queued
        let mut wrong_answers = BTreeMap::new();
        wrong_answers.insert("q1".to_string(), "yes".to_string());
        wrong_answers.insert("q2".to_string(), "always".to_string());
        let quiz_fail: ClassroomLessonCompletionResultDto = match rt.execute_command(
            RuntimeCommand::CompleteClassroomLesson {
                course_id: "community-tour".to_string(),
                lesson_id: "tour-l2".to_string(),
                quiz_answers: wrong_answers,
                educator_pubkeys: vec![],
            },
            "t-quiz-fail",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok quiz_fail DTO, got {other:?}"),
        };
        assert!(!quiz_fail.completed);
        assert!(!quiz_fail.progress_receipt_encrypted);
        assert_eq!(quiz_fail.progress_recipient_count, 0);
        assert!(!quiz_fail.course_completed_now);
        assert!(quiz_fail.certificate.is_none());
        let qr = quiz_fail.quiz_result.unwrap();
        assert_eq!(qr.score_pct, 50);
        assert!(!qr.passed);
        assert!(rt.query_outbox_snapshot().entries.is_empty());

        // 5. Untrusted / Origin Community X educator pubkey rejected fail-closed!
        match rt.execute_command(
            RuntimeCommand::CompleteClassroomLesson {
                course_id: "community-tour".to_string(),
                lesson_id: "tour-l1".to_string(),
                quiz_answers: BTreeMap::new(),
                educator_pubkeys: vec![untrusted_origin_pk.clone()],
            },
            "t-untrusted-ed",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::ClassroomHomeworkRecipientInvalid);
            }
            other => panic!("expected ClassroomHomeworkRecipientInvalid, got {other:?}"),
        }
        assert!(rt.query_outbox_snapshot().entries.is_empty());

        // 6. Complete lesson 1 -> auto-queues encrypted NIP-17 kind:1059 progress receipt to local educator
        let l1_res: ClassroomLessonCompletionResultDto = match rt.execute_command(
            RuntimeCommand::CompleteClassroomLesson {
                course_id: "community-tour".to_string(),
                lesson_id: "tour-l1".to_string(),
                quiz_answers: BTreeMap::new(),
                educator_pubkeys: vec![],
            },
            "t-l1-ok",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok l1 completion, got {other:?}"),
        };
        assert!(l1_res.completed);
        assert!(l1_res.progress_receipt_encrypted);
        assert_eq!(l1_res.progress_recipient_count, 1);
        assert!(!l1_res.course_completed_now);
        assert!(l1_res.certificate.is_none());

        let ob1 = rt.query_outbox_snapshot();
        assert_eq!(ob1.entries.len(), 1);
        assert_eq!(ob1.entries[0].origin_scope, RelayScope::LocalCommunity);
        assert_eq!(ob1.entries[0].event.kind, KIND_GIFT_WRAP);
        assert!(ob1.entries[0].event.has_nip70_protected_tag());
        assert_eq!(
            ob1.entries[0].event.tag_values("p"),
            vec![local_educator_pk.as_str()]
        );
        assert_ne!(ob1.entries[0].event.pubkey, learner_pk);
        assert!(!ob1.entries[0].event.content.contains("nip44v2:sealed:"));
        assert!(verify_nostr_event_signature(&ob1.entries[0].event, "t-sig1").is_ok());

        // 7. Pass quiz on lesson 2 -> 100% completion unlocks certificate + PendingEducatorApproval!
        let mut right_answers = BTreeMap::new();
        right_answers.insert("q1".to_string(), "yes".to_string());
        right_answers.insert("q2".to_string(), "never".to_string());
        let l2_res: ClassroomLessonCompletionResultDto = match rt.execute_command(
            RuntimeCommand::CompleteClassroomLesson {
                course_id: "community-tour".to_string(),
                lesson_id: "tour-l2".to_string(),
                quiz_answers: right_answers,
                educator_pubkeys: vec![],
            },
            "t-l2-ok",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok l2 completion, got {other:?}"),
        };
        assert!(l2_res.completed);
        assert!(l2_res.quiz_result.as_ref().is_some_and(|q| q.passed && q.score_pct == 100));
        assert!(l2_res.progress_receipt_encrypted);
        assert_eq!(l2_res.progress_recipient_count, 1);
        assert!(l2_res.course_completed_now);
        let cert = l2_res.certificate.expect("certificate must unlock on 100% completion");
        assert_eq!(cert.course_id, "community-tour");
        assert_eq!(cert.educator_name, "Teacher Amina");
        assert_eq!(cert.reward_sats, 500);
        assert_eq!(
            cert.reward_status,
            ClassroomRewardStatus::PendingEducatorApproval
        );
        assert!(!cert.show_on_profile);

        // 8. Toggle offline saved + toggle certificate on profile
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ToggleCourseOfflineSaved {
                    course_id: "community-tour".to_string(),
                    saved_offline: true,
                },
                "t-offline-on",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ToggleCertificateOnProfile {
                    certificate_id: cert.certificate_id.clone(),
                    show_on_profile: true,
                },
                "t-cert-show",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        let post_overview: ClassroomOverviewDto = match rt.execute_command(
            RuntimeCommand::QueryClassroomOverview {
                caller_roles: Some(vec![CommunityRole::Neighbor]),
            },
            "t-q-post",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok post overview, got {other:?}"),
        };
        assert_eq!(post_overview.educator_progress_receipts_queued, 2);
        assert!(post_overview.courses[0].saved_offline);
        assert_eq!(
            post_overview.courses[0].reward_status,
            ClassroomRewardStatus::PendingEducatorApproval
        );
        assert_eq!(
            post_overview.courses[0].certificate_id.as_deref(),
            Some(cert.certificate_id.as_str())
        );
        assert!(post_overview.courses[0].certificate_show_on_profile);
        assert_eq!(post_overview.certificates.len(), 1);
        assert!(post_overview.certificates[0].show_on_profile);

        // 9. Homework submission: rejects raw HTML, bad sha256, and untrusted educator; queues E2EE kind:1059 for local educator!
        match rt.execute_command(
            RuntimeCommand::SubmitClassroomHomework {
                course_id: "community-tour".to_string(),
                lesson_id: "tour-l1".to_string(),
                message_plain_text: "<video src=x>hack</video>".to_string(),
                attachment_sha256: None,
                educator_pubkeys: vec![],
            },
            "t-hw-html",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::ClassroomRawHtmlRejected);
            }
            other => panic!("expected ClassroomRawHtmlRejected, got {other:?}"),
        }
        match rt.execute_command(
            RuntimeCommand::SubmitClassroomHomework {
                course_id: "community-tour".to_string(),
                lesson_id: "tour-l1".to_string(),
                message_plain_text: "Here is my shop visit note".to_string(),
                attachment_sha256: Some("not-a-sha256".to_string()),
                educator_pubkeys: vec![],
            },
            "t-hw-sha",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::BlossomHashMismatch);
            }
            other => panic!("expected BlossomHashMismatch, got {other:?}"),
        }
        match rt.execute_command(
            RuntimeCommand::SubmitClassroomHomework {
                course_id: "community-tour".to_string(),
                lesson_id: "tour-l1".to_string(),
                message_plain_text: "Here is my shop visit note".to_string(),
                attachment_sha256: None,
                educator_pubkeys: vec![untrusted_origin_pk.clone()],
            },
            "t-hw-untrusted",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::ClassroomHomeworkRecipientInvalid);
            }
            other => panic!("expected ClassroomHomeworkRecipientInvalid, got {other:?}"),
        }

        // CR-TAB3-03: Case-insensitive Zero-GPS enforcement on classroom homework!
        for gps_msg in [
            "Meet me at GEO:1.23,36.8 tomorrow",
            "Pin: https://MAPS.GOOGLE.COM/?q=Home",
        ] {
            match rt.execute_command(
                RuntimeCommand::SubmitClassroomHomework {
                    course_id: "community-tour".to_string(),
                    lesson_id: "tour-l1".to_string(),
                    message_plain_text: gps_msg.to_string(),
                    attachment_sha256: None,
                    educator_pubkeys: vec![],
                },
                "t-hw-gps",
            ) {
                RuntimeCommandResponse::Err { error } => {
                    assert_eq!(error.code, ErrorCode::ZeroGpsViolation);
                }
                other => panic!("expected ZeroGpsViolation for '{gps_msg}', got {other:?}"),
            }
        }

        let hw_ok: ClassroomHomeworkSubmissionResultDto = match rt.execute_command(
            RuntimeCommand::SubmitClassroomHomework {
                course_id: "community-tour".to_string(),
                lesson_id: "tour-l1".to_string(),
                message_plain_text: "I visited the bakery and paid 500 sats via Spark!".to_string(),
                attachment_sha256: Some("b".repeat(64)),
                educator_pubkeys: vec![],
            },
            "t-hw-ok",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok homework submission, got {other:?}"),
        };
        assert_eq!(hw_ok.encrypted_envelope_count, 1);
        assert_eq!(hw_ok.recipient_count, 1);

        let ob_final = rt.query_outbox_snapshot();
        assert_eq!(ob_final.entries.len(), 3);
        let hw_ev = &ob_final.entries[2].event;
        assert_eq!(hw_ev.kind, KIND_GIFT_WRAP);
        assert!(hw_ev.has_nip70_protected_tag());
        assert_eq!(hw_ev.tag_values("p"), vec![local_educator_pk.as_str()]);
        assert_ne!(hw_ev.pubkey, learner_pk);
        assert!(!hw_ev.content.contains("bakery"));
        assert!(verify_nostr_event_signature(hw_ev, "t-hw-sig").is_ok());

        // 9b. SEC-T3-05: LiveMirror course MUST NEVER leak progress/homework to Origin Community X!
        let mirror_syllabus = sign_deterministic_test_event(
            0x63,
            now - 50,
            KIND_CLASSROOM_SYLLABUS,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "mirrored-btc".to_string()],
                vec!["title".to_string(), "Mirrored Course".to_string()],
                vec!["provenance".to_string(), "live_mirror".to_string()],
                vec!["origin_community".to_string(), "Origin Community X".to_string()],
                vec!["role".to_string(), "neighbor".to_string()],
                vec!["educator".to_string(), untrusted_origin_pk.clone()],
                vec!["lesson".to_string(), "m-l1".to_string()],
            ],
            "Mirrored syllabus.".to_string(),
        );
        let mirror_l1 = sign_deterministic_test_event(
            0x63,
            now - 45,
            KIND_CLASSROOM_LESSON,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "m-l1".to_string()],
                vec!["course".to_string(), "mirrored-btc".to_string()],
                vec!["title".to_string(), "Mirrored Lesson 1".to_string()],
            ],
            "Clean mirrored text".to_string(),
        );
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, mirror_syllabus, "t-mir-s")
            .unwrap());
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, mirror_l1, "t-mir-l")
            .unwrap());

        // LiveMirror without local explicit_allowlist rejects caller-supplied origin educator AND homework!
        match rt.execute_command(
            RuntimeCommand::CompleteClassroomLesson {
                course_id: "mirrored-btc".to_string(),
                lesson_id: "m-l1".to_string(),
                quiz_answers: BTreeMap::new(),
                educator_pubkeys: vec![untrusted_origin_pk.clone()],
            },
            "t-mir-leak-block",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::ClassroomHomeworkRecipientInvalid);
            }
            other => panic!("expected ClassroomHomeworkRecipientInvalid on LiveMirror, got {other:?}"),
        }
        match rt.execute_command(
            RuntimeCommand::SubmitClassroomHomework {
                course_id: "mirrored-btc".to_string(),
                lesson_id: "m-l1".to_string(),
                message_plain_text: "Homework must not leak to Origin X".to_string(),
                attachment_sha256: None,
                educator_pubkeys: vec![],
            },
            "t-mir-hw-block",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::ClassroomHomeworkRecipientInvalid);
            }
            other => panic!("expected ClassroomHomeworkRecipientInvalid on LiveMirror hw, got {other:?}"),
        }
        // Completing with empty educator_pubkeys completes cleanly with ZERO outbox receipts to Origin X!
        let mir_done: ClassroomLessonCompletionResultDto = match rt.execute_command(
            RuntimeCommand::CompleteClassroomLesson {
                course_id: "mirrored-btc".to_string(),
                lesson_id: "m-l1".to_string(),
                quiz_answers: BTreeMap::new(),
                educator_pubkeys: vec![],
            },
            "t-mir-ok-no-leak",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok local completion with 0 receipts, got {other:?}"),
        };
        assert!(mir_done.completed);
        assert!(!mir_done.progress_receipt_encrypted);
        assert_eq!(mir_done.progress_recipient_count, 0);
        assert_eq!(rt.query_outbox_snapshot().entries.len(), 3);

        // 9c. CR-TAB3-02 & CR-TAB3-NB-05: Drip-locked lesson blocks early certificate + long course_id keeps cert_id <= 128!
        let long_course_id = format!("drip-{}", "x".repeat(115)); // 120 chars
        let unlock_at = now + (2 * SECONDS_PER_DAY as i64);
        let drip_syllabus = sign_deterministic_test_event(
            0x64,
            now - 40,
            KIND_CLASSROOM_SYLLABUS,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), long_course_id.clone()],
                vec!["title".to_string(), "Drip Paced Course".to_string()],
                vec!["role".to_string(), "neighbor".to_string()],
                vec!["educator".to_string(), local_educator_pk.clone()],
                vec!["reward_sats".to_string(), "250".to_string()],
                vec!["reward_max_spots".to_string(), "5".to_string()],
                vec!["lesson".to_string(), "d-l1".to_string()],
                vec!["lesson".to_string(), "d-l2".to_string()],
            ],
            "Drip syllabus".to_string(),
        );
        let drip_l1 = sign_deterministic_test_event(
            0x64,
            now - 35,
            KIND_CLASSROOM_LESSON,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "d-l1".to_string()],
                vec!["course".to_string(), long_course_id.clone()],
                vec!["title".to_string(), "Week 1".to_string()],
            ],
            "Week 1 unlocked".to_string(),
        );
        let drip_l2 = sign_deterministic_test_event(
            0x64,
            now - 30,
            KIND_CLASSROOM_LESSON,
            vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "d-l2".to_string()],
                vec!["course".to_string(), long_course_id.clone()],
                vec!["title".to_string(), "Week 2".to_string()],
                vec!["unlock_at".to_string(), unlock_at.to_string()],
            ],
            "Week 2 drip locked".to_string(),
        );
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, drip_syllabus, "t-dr-s")
            .unwrap());
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, drip_l1, "t-dr-l1")
            .unwrap());
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, drip_l2, "t-dr-l2")
            .unwrap());

        // Complete lesson 1 while lesson 2 is still drip-locked -> NO certificate & NO PendingEducatorApproval!
        let dr1: ClassroomLessonCompletionResultDto = match rt.execute_command(
            RuntimeCommand::CompleteClassroomLesson {
                course_id: long_course_id.clone(),
                lesson_id: "d-l1".to_string(),
                quiz_answers: BTreeMap::new(),
                educator_pubkeys: vec![],
            },
            "t-dr-1",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok drip l1, got {other:?}"),
        };
        assert!(dr1.completed);
        assert!(!dr1.course_completed_now);
        assert!(dr1.certificate.is_none());

        let mid_overview: ClassroomOverviewDto = match rt.execute_command(
            RuntimeCommand::QueryClassroomOverview { caller_roles: None },
            "t-dr-mid-q",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok mid overview, got {other:?}"),
        };
        let drip_mid = mid_overview
            .courses
            .iter()
            .find(|c| c.id == long_course_id)
            .unwrap();
        assert_eq!(drip_mid.reward_status, ClassroomRewardStatus::None);
        assert!(drip_mid.certificate_id.is_none());

        // Attempting lesson 2 before unlock fails closed with ClassroomDripLocked!
        match rt.execute_command(
            RuntimeCommand::CompleteClassroomLesson {
                course_id: long_course_id.clone(),
                lesson_id: "d-l2".to_string(),
                quiz_answers: BTreeMap::new(),
                educator_pubkeys: vec![],
            },
            "t-dr-2-early",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::ClassroomDripLocked);
            }
            other => panic!("expected ClassroomDripLocked, got {other:?}"),
        }

        // Advance VirtualClock past unlock_at -> lesson 2 completes -> certificate mints with len <= 128!
        clock.advance_seconds(3 * SECONDS_PER_DAY as i64);
        let dr2: ClassroomLessonCompletionResultDto = match rt.execute_command(
            RuntimeCommand::CompleteClassroomLesson {
                course_id: long_course_id,
                lesson_id: "d-l2".to_string(),
                quiz_answers: BTreeMap::new(),
                educator_pubkeys: vec![],
            },
            "t-dr-2-ok",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok drip l2 after unlock, got {other:?}"),
        };
        assert!(dr2.completed);
        assert!(dr2.course_completed_now);
        let drip_cert = dr2.certificate.expect("certificate must mint once all drip lessons complete");
        assert!(drip_cert.certificate_id.len() <= MAX_CLASSROOM_ID_LEN);
        assert_eq!(
            drip_cert.reward_status,
            ClassroomRewardStatus::PendingEducatorApproval
        );
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ToggleCertificateOnProfile {
                    certificate_id: drip_cert.certificate_id,
                    show_on_profile: true,
                },
                "t-dr-cert-toggle",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        // 10. LockAndWipeSession clears all volatile classroom state!
        assert!(matches!(
            rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-cls-wipe"),
            RuntimeCommandResponse::Ok { .. }
        ));
        let after_wipe: ClassroomOverviewDto = match rt.execute_command(
            RuntimeCommand::QueryClassroomOverview {
                caller_roles: Some(vec![CommunityRole::Neighbor]),
            },
            "t-q-after-wipe",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok after wipe, got {other:?}"),
        };
        assert!(after_wipe.courses.is_empty());
        assert!(after_wipe.certificates.is_empty());
        assert_eq!(after_wipe.educator_progress_receipts_queued, 0);
    }

    #[test]
    fn sec_s24r2_01_query_feed_and_profile_by_pubkey_require_authenticated_session() {
        let clock = Arc::new(VirtualClock::new(1_700_999_000));
        let rng = Arc::new(SeededDeterministicRng::new(2401));
        let sample_pk = "a".repeat(64);

        // 1. Web UnauthenticatedGate fails closed with KeystoreUnavailable
        let web_rt = AppRuntime::new_with_entropy(true, clock.clone(), rng.clone());
        match web_rt.execute_command(
            RuntimeCommand::QueryTownsquareFeed {
                scope: RelayScope::PublicInternational,
            },
            "t-web-unauth-feed",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
                assert_eq!(
                    error.safe_detail.as_deref(),
                    Some("operation requires an authenticated session")
                );
            }
            other => panic!("expected Web UnauthenticatedGate feed Err, got {other:?}"),
        }
        match web_rt.execute_command(
            RuntimeCommand::QueryProfileByPubkey {
                pubkey: sample_pk.clone(),
                scope: None,
            },
            "t-web-unauth-prof",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
                assert_eq!(
                    error.safe_detail.as_deref(),
                    Some("operation requires an authenticated session")
                );
            }
            other => panic!("expected Web UnauthenticatedGate profile Err, got {other:?}"),
        }

        // Web paired via NIP-44 v2 succeeds
        assert!(matches!(
            web_rt.execute_command(
                RuntimeCommand::PairWebNip46 {
                    encryption_scheme: "nip44_v2".to_string(),
                },
                "t-web-pair"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(matches!(
            web_rt.execute_command(
                RuntimeCommand::QueryTownsquareFeed {
                    scope: RelayScope::PublicInternational,
                },
                "t-web-auth-feed"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(matches!(
            web_rt.execute_command(
                RuntimeCommand::QueryProfileByPubkey {
                    pubkey: sample_pk.clone(),
                    scope: None,
                },
                "t-web-auth-prof"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        // 2. Unprovisioned Native handle fails closed with KeystoreUnavailable
        let native_rt = AppRuntime::new_with_entropy(false, clock, rng.clone());
        match native_rt.execute_command(
            RuntimeCommand::QueryTownsquareFeed {
                scope: RelayScope::LocalCommunity,
            },
            "t-nat-unprov-feed",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            }
            other => panic!("expected unprovisioned native feed Err, got {other:?}"),
        }
        match native_rt.execute_command(
            RuntimeCommand::QueryProfileByPubkey {
                pubkey: sample_pk.clone(),
                scope: None,
            },
            "t-nat-unprov-prof",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            }
            other => panic!("expected unprovisioned native profile Err, got {other:?}"),
        }

        // Provisioned Native handle succeeds
        let _ = native_rt
            .provision_native_account(rng.as_ref(), "123456", "t-nat-prov")
            .unwrap();
        assert!(matches!(
            native_rt.execute_command(
                RuntimeCommand::QueryTownsquareFeed {
                    scope: RelayScope::PublicInternational,
                },
                "t-nat-auth-feed"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(matches!(
            native_rt.execute_command(
                RuntimeCommand::QueryProfileByPubkey {
                    pubkey: sample_pk.clone(),
                    scope: None,
                },
                "t-nat-auth-prof"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        // 3. Post-LockAndWipeSession Native handle fails closed with KeystoreUnavailable
        assert!(matches!(
            native_rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-nat-wipe"),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(
            native_rt.profiles.lock().unwrap().international_profiles.is_empty(),
            "LockAndWipeSession must clear international_profiles"
        );
        match native_rt.execute_command(
            RuntimeCommand::QueryTownsquareFeed {
                scope: RelayScope::PublicInternational,
            },
            "t-nat-wiped-feed",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            }
            other => panic!("expected post-wipe native feed Err, got {other:?}"),
        }
        match native_rt.execute_command(
            RuntimeCommand::QueryProfileByPubkey {
                pubkey: sample_pk,
                scope: None,
            },
            "t-nat-wiped-prof",
        ) {
            RuntimeCommandResponse::Err { error } => {
                assert_eq!(error.code, ErrorCode::KeystoreUnavailable);
            }
            other => panic!("expected post-wipe native profile Err, got {other:?}"),
        }
    }

    #[test]
    fn sec_s24r2_02_import_sovereign_account_fields_redact_debug_and_zeroize() {
        let mut pin = RedactedPin::new("246810");
        let mut key = RedactedSecretString::new("nsec1secretkeymaterialdonotleak");
        let mut pass = RedactedSecretString::new("super-secret-nip49-passphrase");
        let mut mnemonic = RedactedSecretString::new(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        );

        assert_eq!(format!("{pin:?}"), "<REDACTED_PIN>");
        assert_eq!(format!("{key:?}"), "<REDACTED_SECRET>");
        assert_eq!(format!("{pass:?}"), "<REDACTED_SECRET>");
        assert_eq!(format!("{mnemonic:?}"), "<REDACTED_SECRET>");

        let cmd: RuntimeCommand = serde_json::from_value(serde_json::json!({
            "command": "import_sovereign_account",
            "spend_pin": "246810",
            "nostr_key": "nsec1secretkeymaterialdonotleak",
            "nostr_passphrase": "super-secret-nip49-passphrase",
            "wallet_mnemonic": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        }))
        .unwrap();
        let dbg_cmd = format!("{cmd:?}");
        assert!(dbg_cmd.contains("ImportSovereignAccount"));
        assert!(dbg_cmd.contains("<REDACTED_PIN>"));
        assert!(dbg_cmd.contains("<REDACTED_NOSTR_KEY>"));
        assert!(dbg_cmd.contains("has_nostr_passphrase: true"));
        assert!(dbg_cmd.contains("has_wallet_mnemonic: true"));
        assert!(!dbg_cmd.contains("246810"));
        assert!(!dbg_cmd.contains("nsec1secretkeymaterialdonotleak"));
        assert!(!dbg_cmd.contains("super-secret-nip49-passphrase"));
        assert!(!dbg_cmd.contains("abandon"));

        // Explicit zeroize wipes all 4 secret wrappers cleanly (also invoked unconditionally on Drop via ZeroizeOnDrop)
        pin.zeroize();
        key.zeroize();
        pass.zeroize();
        mnemonic.zeroize();
        assert!(pin.as_str().is_empty());
        assert!(key.as_str().is_empty());
        assert!(pass.as_str().is_empty());
        assert!(mnemonic.as_str().is_empty());
    }

    #[test]
    fn crit_01_live_network_refuses_synthetic_receive_addresses_when_spark_absent() {
        let clock = Arc::new(VirtualClock::new(1_799_000_000));
        let rng = Arc::new(SeededDeterministicRng::new(91_001));
        let rt_live = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(Arc::new(MockLiveEnabledTransport {
                allow_live_join_for_host: None,
            }));
        assert!(rt_live.is_live_network_enabled());

        let _p_pk = rt_live
            .provision_native_account(rng.as_ref(), "112233", "t-crit01-p")
            .unwrap();
        let _s_pk = rt_live
            .provision_shop_account(rng.as_ref(), "445566", "t-crit01-s")
            .unwrap();
        let p_words = rt_live
            .security()
            .wallet_words_for_backup("t-crit01-pw")
            .unwrap()
            .words()
            .to_vec();
        rt_live
            .complete_backup_quiz(
                [0, 1, 2],
                [&p_words[0], &p_words[1], &p_words[2]],
                "t-crit01-pq",
            )
            .unwrap();
        let s_words = rt_live
            .security()
            .shop_wallet_words_for_backup("t-crit01-sw")
            .unwrap()
            .words()
            .to_vec();
        rt_live
            .complete_shop_backup_quiz(
                [0, 1, 2],
                [&s_words[0], &s_words[1], &s_words[2]],
                "t-crit01-sq",
            )
            .unwrap();

        // Both bitcoin_l1 and spark MUST fail closed with WalletSspUnreachable (NEVER return burn addresses!)
        for slot in [ProfileSlot::Personal, ProfileSlot::Shop] {
            for rail in ["bitcoin_l1", "spark"] {
                match rt_live.execute_command(
                    RuntimeCommand::CreateReceiveAddress {
                        slot,
                        rail: rail.to_string(),
                    },
                    "t-crit01-deny",
                ) {
                    RuntimeCommandResponse::Err { error } => {
                        assert_eq!(
                            error.code,
                            ErrorCode::WalletSspUnreachable,
                            "expected WalletSspUnreachable for {slot:?}/{rail}"
                        );
                        assert!(
                            error
                                .safe_detail
                                .as_deref()
                                .unwrap_or("")
                                .contains("refusing unowned receive address"),
                            "unexpected detail: {:?}",
                            error.safe_detail
                        );
                    }
                    RuntimeCommandResponse::Ok { message } => {
                        panic!("CRIT-01 VIOLATION: live runtime returned synthetic address for {slot:?}/{rail}: {message}");
                    }
                }
            }
        }

        // Offline mock transport still yields deterministic receive addresses for offline dev/tests
        let rt_offline = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        assert!(!rt_offline.is_live_network_enabled());
        let _ = rt_offline
            .provision_native_account(rng.as_ref(), "112233", "t-crit01-off-p")
            .unwrap();
        let off_words = rt_offline
            .security()
            .wallet_words_for_backup("t-crit01-off-w")
            .unwrap()
            .words()
            .to_vec();
        rt_offline
            .complete_backup_quiz(
                [0, 1, 2],
                [&off_words[0], &off_words[1], &off_words[2]],
                "t-crit01-off-q",
            )
            .unwrap();
        assert!(matches!(
            rt_offline.execute_command(
                RuntimeCommand::CreateReceiveAddress {
                    slot: ProfileSlot::Personal,
                    rail: "bitcoin_l1".to_string(),
                },
                "t-crit01-off-ok",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
    }

    #[test]
    fn c3_profile_metadata_preserves_picture_banner_on_save_and_clears_explicitly() {
        let clock = Arc::new(VirtualClock::new(1_799_100_000));
        let rng = Arc::new(SeededDeterministicRng::new(91_002));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let _pk = rt
            .provision_native_account(rng.as_ref(), "123456", "t-c3-prof")
            .unwrap();

        let pic_url = format!("{DEFAULT_COMMUNITY_BLOSSOM_URL}/blossom/{}", "a".repeat(64));
        let ban_url = format!("{DEFAULT_COMMUNITY_BLOSSOM_URL}/blossom/{}", "b".repeat(64));

        // 1. Initial publish sets both picture & banner
        let cmd1: RuntimeCommand = serde_json::from_value(serde_json::json!({
            "command": "publish_profile_metadata",
            "slot": "personal",
            "display_name": "Amina K.",
            "about": "Initial bio",
            "picture_url": pic_url,
            "banner_url": ban_url,
        }))
        .unwrap();
        let ev1: NostrEventEnvelope = match rt.execute_command(cmd1, "t-c3-1") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok on initial profile save, got {other:?}"),
        };
        let meta1: NostrProfileMetadata = serde_json::from_str(&ev1.content).unwrap();
        assert_eq!(meta1.picture.as_deref(), Some(pic_url.as_str()));
        assert_eq!(meta1.banner.as_deref(), Some(ban_url.as_str()));

        // 2. Backwards-compatible Name/Bio save omitting picture_url/banner_url & clear_* MUST preserve BOTH!
        let cmd2: RuntimeCommand = serde_json::from_value(serde_json::json!({
            "command": "publish_profile_metadata",
            "slot": "personal",
            "display_name": "Amina Kamau",
            "about": "Updated bio without re-uploading photos"
        }))
        .unwrap();
        let ev2: NostrEventEnvelope = match rt.execute_command(cmd2, "t-c3-2") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok on bio save, got {other:?}"),
        };
        let meta2: NostrProfileMetadata = serde_json::from_str(&ev2.content).unwrap();
        assert_eq!(meta2.display_name, "Amina Kamau");
        assert_eq!(meta2.picture.as_deref(), Some(pic_url.as_str()));
        assert_eq!(meta2.banner.as_deref(), Some(ban_url.as_str()));

        // 3. Explicit clear_picture=true removes ONLY picture, preserving banner!
        let cmd3: RuntimeCommand = serde_json::from_value(serde_json::json!({
            "command": "publish_profile_metadata",
            "slot": "personal",
            "display_name": "Amina Kamau",
            "about": "Removed avatar only",
            "clear_picture": true
        }))
        .unwrap();
        let ev3: NostrEventEnvelope = match rt.execute_command(cmd3, "t-c3-3") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok on clear_picture, got {other:?}"),
        };
        let meta3: NostrProfileMetadata = serde_json::from_str(&ev3.content).unwrap();
        assert_eq!(meta3.picture, None);
        assert_eq!(meta3.banner.as_deref(), Some(ban_url.as_str()));

        // 4. Explicit clear_banner=true removes banner cleanly!
        let cmd4: RuntimeCommand = serde_json::from_value(serde_json::json!({
            "command": "publish_profile_metadata",
            "slot": "personal",
            "display_name": "Amina Kamau",
            "about": "Removed banner too",
            "clear_banner": true
        }))
        .unwrap();
        let ev4: NostrEventEnvelope = match rt.execute_command(cmd4, "t-c3-4") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok on clear_banner, got {other:?}"),
        };
        let meta4: NostrProfileMetadata = serde_json::from_str(&ev4.content).unwrap();
        assert_eq!(meta4.picture, None);
        assert_eq!(meta4.banner, None);
    }

    #[test]
    fn low_02_muted_pubkeys_excluded_from_home_unread_dms_replies_and_group_messages() {
        let now = 1_799_200_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(91_003));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let own_pk = rt
            .provision_native_account(rng.as_ref(), "123456", "t-low02-prov")
            .unwrap();

        let muted_vault = SeparatedKeyVault::generate_new(
            &SeededDeterministicRng::new(91_010),
            "123456",
            "t-low02-mv",
        )
        .unwrap();
        let muted_pk = muted_vault.nostr_pubkey_hex64().to_string();
        let friend_vault = SeparatedKeyVault::generate_new(
            &SeededDeterministicRng::new(91_011),
            "123456",
            "t-low02-fv",
        )
        .unwrap();
        let friend_pk = friend_vault.nostr_pubkey_hex64().to_string();

        // 1. Seed unread incoming DMs from BOTH muted_pk and friend_pk
        let dummy_env = muted_vault
            .sign_nostr_event(now, 1059, vec![vec!["-".to_string()]], "x".to_string(), "t-dm-ev")
            .unwrap();
        {
            let mut dms = rt.private_dms.lock().unwrap();
            dms.push(PrivateDmRecordDto {
                id: "dm-muted-1".to_string(),
                sender_pubkey: muted_pk.clone(),
                recipient_pubkey: own_pk.clone(),
                peer_pubkey: muted_pk.clone(),
                is_outgoing: false,
                content: "Spam from muted sender".to_string(),
                created_at_unix: now + 10,
                timestamp_unix: now + 10,
                protocol: "nip17".to_string(),
                inner_kind: 14,
                wrap_kind: 1059,
                gift_wrap_event: dummy_env.clone(),
            });
            dms.push(PrivateDmRecordDto {
                id: "dm-friend-1".to_string(),
                sender_pubkey: friend_pk.clone(),
                recipient_pubkey: own_pk.clone(),
                peer_pubkey: friend_pk.clone(),
                is_outgoing: false,
                content: "Hello from friend".to_string(),
                created_at_unix: now + 12,
                timestamp_unix: now + 12,
                protocol: "nip17".to_string(),
                inner_kind: 14,
                wrap_kind: 1059,
                gift_wrap_event: dummy_env,
            });
        }

        // 2. Seed a root post + replies from BOTH muted_pk and friend_pk + group messages in `#general`
        let root_post_ev: NostrEventEnvelope = match rt.execute_command(
            serde_json::from_value(serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "channel_h": "general",
                "content": "Community check-in"
            }))
            .unwrap(),
            "t-low02-root",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected root post Ok, got {other:?}"),
        };
        let muted_reply = muted_vault
            .sign_nostr_event(
                now + 20,
                1,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), "general".to_string()],
                    vec!["e".to_string(), root_post_ev.id.clone(), String::new(), "root".to_string()],
                ],
                "Muted reply".to_string(),
                "t-low02-mrep",
            )
            .unwrap();
        let friend_reply = friend_vault
            .sign_nostr_event(
                now + 21,
                1,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), "general".to_string()],
                    vec!["e".to_string(), root_post_ev.id.clone(), String::new(), "root".to_string()],
                ],
                "Friend reply".to_string(),
                "t-low02-frep",
            )
            .unwrap();
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, muted_reply, "t-ing-mrep")
            .unwrap());
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, friend_reply, "t-ing-frep")
            .unwrap());

        let created_grp: serde_json::Value = match rt.execute_command(
            serde_json::from_value(serde_json::json!({
                "command": "create_chat_group",
                "name": "Bakers Circle",
                "kind": "community_nip29",
                "slug": "group-bakers"
            }))
            .unwrap(),
            "t-low02-mkgrp",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected create_chat_group Ok, got {other:?}"),
        };
        let group_id = created_grp["group_id"].as_str().unwrap().to_string();

        // Also create a second group that ONLY receives messages from `muted_pk` (CR-A-03)
        let created_muted_only_grp: serde_json::Value = match rt.execute_command(
            serde_json::from_value(serde_json::json!({
                "command": "create_chat_group",
                "name": "Quiet Circle",
                "kind": "community_nip29",
                "slug": "group-quiet"
            }))
            .unwrap(),
            "t-low02-mkgrp2",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected create_chat_group Ok, got {other:?}"),
        };
        let quiet_group_id = created_muted_only_grp["group_id"]
            .as_str()
            .unwrap()
            .to_string();

        // In `group-bakers`, give `muted_grp` a NEWER timestamp than `friend_grp` to prove
        // `last_message_preview` / `last_message_at_unix` pick the latest NON-MUTED message!
        let friend_grp = friend_vault
            .sign_nostr_event(
                now + 31,
                9,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), group_id.clone()],
                ],
                "Friend group message".to_string(),
                "t-low02-fgrp",
            )
            .unwrap();
        let muted_grp = muted_vault
            .sign_nostr_event(
                now + 35,
                9,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), group_id.clone()],
                ],
                "Muted group message MUST NOT LEAK".to_string(),
                "t-low02-mgrp",
            )
            .unwrap();
        let quiet_muted_grp = muted_vault
            .sign_nostr_event(
                now + 36,
                9,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), quiet_group_id.clone()],
                ],
                "Quiet group muted text MUST NOT LEAK".to_string(),
                "t-low02-qmgrp",
            )
            .unwrap();
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, friend_grp, "t-ing-fgrp")
            .unwrap());
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, muted_grp, "t-ing-mgrp")
            .unwrap());
        assert!(rt
            .ingest_synced_event_bounded(
                RelayScope::LocalCommunity,
                quiet_muted_grp,
                "t-ing-qmgrp"
            )
            .unwrap());

        // 3. Mute `muted_pk`!
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ToggleMutePubkey {
                    pubkey: muted_pk.clone(),
                    muted: true,
                },
                "t-low02-mute",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));

        // SEC-SA-05: `query_private_dms()` MUST exclude muted DM peer from the DM inbox!
        let visible_dms = rt.query_private_dms();
        assert_eq!(visible_dms.len(), 1);
        assert_eq!(visible_dms[0].sender_pubkey, friend_pk);
        assert_eq!(visible_dms[0].peer_pubkey, friend_pk);
        assert!(visible_dms
            .iter()
            .all(|d| d.sender_pubkey != muted_pk && d.peer_pubkey != muted_pk));

        // Home UnreadDms tile MUST exclude `muted_pk` completely (unread_count == 1, only friend_pk chip!)
        let tiles_json: serde_json::Value = match rt.execute_command(RuntimeCommand::QueryHomeTiles, "t-low02-tiles") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected QueryHomeTiles Ok, got {other:?}"),
        };
        let dm_tile = tiles_json["tiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["tile_kind"] == "unread_dms")
            .expect("expected unread_dms tile for friend_pk");
        assert_eq!(dm_tile["unread_count"], 1);
        let senders = dm_tile["senders"].as_array().unwrap();
        assert_eq!(senders.len(), 1);
        assert_eq!(senders[0]["pubkey_hex64"], friend_pk);

        // Raw replies query (`load_townsquare_state`) MUST omit muted_pk's reply!
        let ts_state: serde_json::Value = match rt.execute_command(RuntimeCommand::LoadTownsquareState, "t-low02-ts") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected LoadTownsquareState Ok, got {other:?}"),
        };
        let replies = ts_state["replies"][&root_post_ev.id].as_array().unwrap();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0]["pubkey"], friend_pk);

        // Raw group messages query (`load_group_chat_messages`) MUST omit muted_pk's message!
        let grp_msgs: serde_json::Value = match rt.execute_command(
            RuntimeCommand::LoadGroupChatMessages {
                group_id: group_id.clone(),
            },
            "t-low02-grp",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected LoadGroupChatMessages Ok, got {other:?}"),
        };
        let msgs = grp_msgs["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0]["sender_pubkey"], friend_pk);

        // CR-A-03: `load_chat_groups` MUST align `groups[i].unread_count` with `unread_counts[gid]`
        // and NEVER leak muted text in `last_message_preview` or `last_message_at_unix`!
        let groups_json: serde_json::Value = match rt.execute_command(RuntimeCommand::LoadChatGroups, "t-low02-cg") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected LoadChatGroups Ok, got {other:?}"),
        };
        assert!(groups_json["unread_counts"].get(&muted_pk).is_none());
        assert!(groups_json["unread_counts"].get(&quiet_group_id).is_none());
        assert_eq!(groups_json["unread_counts"][&friend_pk], 1);
        assert_eq!(groups_json["unread_counts"][&group_id], 1);

        let groups_arr = groups_json["groups"].as_array().unwrap();
        let bakers_dto = groups_arr
            .iter()
            .find(|g| g["group_id"] == group_id)
            .expect("expected group-bakers DTO");
        assert_eq!(bakers_dto["unread_count"], 1);
        assert_eq!(bakers_dto["last_message_at_unix"], now + 31);
        assert_eq!(bakers_dto["last_message_preview"], "Friend group message");
        assert!(
            !bakers_dto["last_message_preview"]
                .as_str()
                .unwrap_or("")
                .contains("MUST NOT LEAK")
        );

        let quiet_dto = groups_arr
            .iter()
            .find(|g| g["group_id"] == quiet_group_id)
            .expect("expected group-quiet DTO");
        assert_eq!(quiet_dto["unread_count"], 0);
        assert!(quiet_dto["last_message_preview"].is_null());
        assert!(quiet_dto["last_message_at_unix"].is_null());

        // Unmuting `muted_pk` immediately restores DM inbox, Home unread counts & group projections
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ToggleMutePubkey {
                    pubkey: muted_pk,
                    muted: false,
                },
                "t-low02-unmute",
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert_eq!(rt.query_private_dms().len(), 2);
        let tiles_after: serde_json::Value = match rt.execute_command(RuntimeCommand::QueryHomeTiles, "t-low02-tiles2") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected QueryHomeTiles Ok, got {other:?}"),
        };
        let dm_tile_after = tiles_after["tiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["tile_kind"] == "unread_dms")
            .unwrap();
        assert_eq!(dm_tile_after["unread_count"], 2);
        let groups_after: serde_json::Value = match rt.execute_command(RuntimeCommand::LoadChatGroups, "t-low02-cg2") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected LoadChatGroups Ok, got {other:?}"),
        };
        let quiet_after = groups_after["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["group_id"] == quiet_group_id)
            .unwrap();
        assert_eq!(quiet_after["unread_count"], 1);
    }

    // =========================================================================
    // Sprint B2 Comprehensive Deterministic Unit & Integration Tests
    // =========================================================================

    fn seed_test_community(rt: &AppRuntime) {
        let mut cg = rt.communities.lock().unwrap();
        *cg = CommunityRegistryState::seeded();
    }

    #[test]
    fn sprint_b2_nip44_nip59_dm_send_self_copy_inbound_unwrap_and_tamper_impersonation_drop() {
        let now = 1_799_100_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let alice_rng = Arc::new(SeededDeterministicRng::new(91_001));
        let bob_rng = Arc::new(SeededDeterministicRng::new(91_002));
        let mallory_rng = Arc::new(SeededDeterministicRng::new(91_003));

        let alice = AppRuntime::new_with_entropy(false, clock.clone(), alice_rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let alice_pk = alice
            .provision_native_account(alice_rng.as_ref(), "123456", "t-b2-alice")
            .unwrap();
        seed_test_community(&alice);

        let bob = AppRuntime::new_with_entropy(false, clock.clone(), bob_rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let bob_pk = bob
            .provision_native_account(bob_rng.as_ref(), "654321", "t-b2-bob")
            .unwrap();
        seed_test_community(&bob);

        // 1. Alice sends 1-on-1 NIP-17 DM to Bob
        let dm_json = match alice.execute_command(
            RuntimeCommand::SendPrivateDm {
                recipient_pubkey: bob_pk.clone(),
                content: "Fresh coffee ready at East Stall!".to_string(),
                protocol: "nip17".to_string(),
            },
            "t-b2-dm-send",
        ) {
            RuntimeCommandResponse::Ok { message } => message,
            other => panic!("expected SendPrivateDm Ok, got {other:?}"),
        };
        let dm_dto: PrivateDmRecordDto = serde_json::from_str(&dm_json).unwrap();
        assert_eq!(dm_dto.sender_pubkey, alice_pk);
        assert_eq!(dm_dto.recipient_pubkey, bob_pk);
        assert!(dm_dto.is_outgoing);
        assert!(!dm_dto.gift_wrap_event.content.contains("nip44v2:sealed:"));
        assert!(!dm_dto.gift_wrap_event.content.contains("Fresh coffee"));

        // Verify 2 kind:1059 wraps queued in LocalCommunity outbox (recipient + self-copy)
        let outbox = alice.query_outbox_snapshot().entries;
        assert_eq!(outbox.len(), 2);
        let bob_wrap = outbox
            .iter()
            .find(|e| e.event.tag_values("p") == vec![bob_pk.as_str()])
            .expect("missing recipient kind:1059 wrap")
            .event
            .clone();
        let alice_self_wrap = outbox
            .iter()
            .find(|e| e.event.tag_values("p") == vec![alice_pk.as_str()])
            .expect("missing self-copy kind:1059 wrap")
            .event
            .clone();
        for w in [&bob_wrap, &alice_self_wrap] {
            assert_eq!(w.kind, KIND_GIFT_WRAP);
            assert!(w.has_nip70_protected_tag());
            assert_eq!(w.tag_values("p").len(), 1);
            assert!(w.created_at <= now);
            assert!(w.created_at >= now - 172_800);
            assert_ne!(w.pubkey, alice_pk);
            assert_ne!(w.pubkey, bob_pk);
            verify_nostr_event_signature(w, "t-b2-wrap-sig").unwrap();
        }

        // 2. Bob ingests Alice's wrap -> unwraps cleanly into Bob's DM inbox!
        assert!(bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, bob_wrap.clone(), "t-b2-bob-in")
            .unwrap());
        let bob_dms = bob.query_private_dms();
        assert_eq!(bob_dms.len(), 1);
        assert_eq!(bob_dms[0].sender_pubkey, alice_pk);
        assert_eq!(bob_dms[0].recipient_pubkey, bob_pk);
        assert_eq!(bob_dms[0].peer_pubkey, alice_pk);
        assert!(!bob_dms[0].is_outgoing);
        assert_eq!(bob_dms[0].content, "Fresh coffee ready at East Stall!");

        // Deduplicates cleanly on re-ingest
        assert!(!bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, bob_wrap.clone(), "t-b2-bob-dup")
            .unwrap());
        assert_eq!(bob.query_private_dms().len(), 1);

        // 3. Alice's self-copy wrap unwraps cleanly on a fresh runtime with Alice's key (simulating sync restore!)
        assert!(alice.query_private_dms().len() == 1);
        alice.wipe_private_dms_only();
        assert!(alice.query_private_dms().is_empty());
        assert!(alice
            .ingest_synced_event_bounded(
                RelayScope::LocalCommunity,
                alice_self_wrap.clone(),
                "t-b2-alice-self"
            )
            .unwrap());
        let alice_restored = alice.query_private_dms();
        assert_eq!(alice_restored.len(), 1);
        assert!(alice_restored[0].is_outgoing);
        assert_eq!(alice_restored[0].peer_pubkey, bob_pk);
        assert_eq!(alice_restored[0].content, "Fresh coffee ready at East Stall!");

        // 4. Wrong-recipient wrap & PublicInternational wrap silently dropped
        assert!(!bob
            .ingest_synced_event_bounded(
                RelayScope::LocalCommunity,
                alice_self_wrap.clone(),
                "t-b2-wrong-rcpt"
            )
            .unwrap());
        assert!(!bob
            .ingest_synced_event_bounded(
                RelayScope::PublicInternational,
                bob_wrap.clone(),
                "t-b2-pub-drop"
            )
            .unwrap());

        // 5. Tampered ciphertext wrap silently dropped (does NOT crash sync!)
        let mut tampered_wrap = bob_wrap.clone();
        tampered_wrap.content.push('A');
        assert!(!bob
            .ingest_synced_event_bounded(
                RelayScope::LocalCommunity,
                tampered_wrap,
                "t-b2-tampered"
            )
            .unwrap());

        // 6. Impersonation attack: Mallory seals a rumor claiming `rumor.pubkey == alice_pk`!
        let mallory_vault =
            SeparatedKeyVault::generate_new(mallory_rng.as_ref(), "123456", "t-b2-mal").unwrap();
        let forged_rumor = build_unsigned_nip59_rumor(
            &alice_pk,
            now,
            14,
            vec![vec!["p".to_string(), bob_pk.clone()]],
            "Impersonated message from Mallory!".to_string(),
        );
        // Encrypt forged rumor using Mallory's vault key -> Bob (seal.pubkey == mallory_pk != rumor.pubkey == alice_pk)
        let mallory_conv = core_custody::nip44_v2_conversation_key(
            &mallory_vault
                .to_persisted_record_with_trace("t-mal-rec")
                .unwrap()
                .nostr_secret_bytes,
            &bob_pk,
            "t-mal-conv",
        )
        .unwrap();
        let seal_ct = core_custody::nip44_v2_encrypt(
            &mallory_conv,
            &serde_json::to_string(&forged_rumor).unwrap(),
            &mallory_rng.random_32_bytes(),
            "t-mal-enc",
        )
        .unwrap();
        let forged_seal = mallory_vault
            .sign_nostr_event_with_aux(now - 50, 13, vec![], seal_ct, mallory_rng.as_ref(), "t-mal-s")
            .unwrap();
        let eph_sk = mallory_rng.random_32_bytes();
        let eph_signing = SigningKey::from_bytes(&eph_sk).unwrap();
        let eph_pk = hex::encode(eph_signing.verifying_key().to_bytes());
        let wrap_conv =
            core_custody::nip44_v2_conversation_key(&eph_sk, &bob_pk, "t-mal-wconv").unwrap();
        let wrap_ct = core_custody::nip44_v2_encrypt(
            &wrap_conv,
            &serde_json::to_string(&forged_seal).unwrap(),
            &mallory_rng.random_32_bytes(),
            "t-mal-wenc",
        )
        .unwrap();
        let wrap_tags = vec![vec!["-".to_string()], vec!["p".to_string(), bob_pk.clone()]];
        let wrap_ser = serde_json::json!([0, eph_pk, now - 10, 1059, wrap_tags, wrap_ct]).to_string();
        let wrap_id_bytes: [u8; 32] = Sha256::digest(wrap_ser.as_bytes()).into();
        let wrap_sig = eph_signing
            .sign_prehash_with_aux_rand(&wrap_id_bytes, &mallory_rng.random_32_bytes())
            .unwrap();
        let forged_wrap = NostrEventEnvelope {
            id: hex::encode(wrap_id_bytes),
            pubkey: eph_pk,
            created_at: now - 10,
            kind: 1059,
            tags: wrap_tags,
            content: wrap_ct,
            sig: hex::encode(wrap_sig.to_bytes()),
        };
        assert!(!bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, forged_wrap, "t-b2-imp")
            .unwrap());
        assert_eq!(bob.query_private_dms().len(), 1);
    }

    #[test]
    fn sprint_b2_nip44_nip59_private_e2ee_group_send_and_member_unwrap_projection() {
        let now = 1_799_200_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let alice_rng = Arc::new(SeededDeterministicRng::new(92_001));
        let bob_rng = Arc::new(SeededDeterministicRng::new(92_002));
        let carol_rng = Arc::new(SeededDeterministicRng::new(92_003));

        let alice = AppRuntime::new_with_entropy(false, clock.clone(), alice_rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let alice_pk = alice
            .provision_native_account(alice_rng.as_ref(), "123456", "t-grp-a")
            .unwrap();
        seed_test_community(&alice);
        let bob = AppRuntime::new_with_entropy(false, clock.clone(), bob_rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let bob_pk = bob
            .provision_native_account(bob_rng.as_ref(), "123456", "t-grp-b")
            .unwrap();
        seed_test_community(&bob);
        let carol_pk = SeparatedKeyVault::generate_new(carol_rng.as_ref(), "123456", "t-grp-c")
            .unwrap()
            .nostr_pubkey_hex64()
            .to_string();

        // Alice creates 3-person E2EE group and sends message
        let grp_val: serde_json::Value = match alice.execute_command(
            serde_json::from_value(serde_json::json!({
                "command": "create_chat_group",
                "name": "Market Organizers",
                "kind": "private_e2ee",
                "member_pubkeys": [bob_pk, carol_pk]
            }))
            .unwrap(),
            "t-grp-create",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected create_chat_group Ok, got {other:?}"),
        };
        let group_id = grp_val["group_id"].as_str().unwrap().to_string();

        let msg_val: serde_json::Value = match alice.execute_command(
            serde_json::from_value(serde_json::json!({
                "command": "send_group_chat_message",
                "group_id": group_id,
                "content": "Tables arrive at 7am Saturday!"
            }))
            .unwrap(),
            "t-grp-send",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected send_group_chat_message Ok, got {other:?}"),
        };
        let wraps = msg_val["gift_wraps"].as_array().unwrap();
        assert_eq!(wraps.len(), 3);
        let bob_wrap: NostrEventEnvelope = wraps
            .iter()
            .map(|v| serde_json::from_value::<NostrEventEnvelope>(v.clone()).unwrap())
            .find(|w| w.tag_values("p") == vec![bob_pk.as_str()])
            .expect("missing Bob's E2EE group wrap");
        assert!(!bob_wrap.content.contains("nip44v2:sealed"));
        assert!(!bob_wrap.content.contains("Tables arrive"));

        // Bob has NOT created the group locally -> ingesting wrap auto-creates group + projects message!
        assert!(bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, bob_wrap.clone(), "t-grp-bob")
            .unwrap());
        let bob_groups: serde_json::Value = match bob.execute_command(RuntimeCommand::LoadChatGroups, "t-grp-bload") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected LoadChatGroups Ok, got {other:?}"),
        };
        let found_grp = bob_groups["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["group_id"] == group_id)
            .expect("Bob should auto-create E2EE group from unwrapped rumor");
        assert_eq!(found_grp["name"], "Market Organizers");
        assert_eq!(found_grp["kind"], "private_e2ee");
        assert_eq!(found_grp["member_count"], 3);

        let bob_msgs: serde_json::Value = match bob.execute_command(
            RuntimeCommand::LoadGroupChatMessages {
                group_id: group_id.clone(),
            },
            "t-grp-bmsgs",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected LoadGroupChatMessages Ok, got {other:?}"),
        };
        let arr = bob_msgs["messages"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["sender_pubkey"], alice_pk);
        assert_eq!(arr[0]["content"], "Tables arrive at 7am Saturday!");

        // Re-ingest dedupes cleanly
        assert!(!bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, bob_wrap, "t-grp-bob-dup")
            .unwrap());

        // Muting Alice drops subsequent E2EE group messages from Alice
        assert!(matches!(
            bob.execute_command(
                RuntimeCommand::ToggleMutePubkey {
                    pubkey: alice_pk,
                    muted: true,
                },
                "t-grp-mute"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        clock.advance_seconds(10);
        let msg2_val: serde_json::Value = match alice.execute_command(
            serde_json::from_value(serde_json::json!({
                "command": "send_group_chat_message",
                "group_id": group_id,
                "content": "Should be ignored by Bob while muted"
            }))
            .unwrap(),
            "t-grp-send2",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected send_group_chat_message Ok, got {other:?}"),
        };
        let bob_wrap2: NostrEventEnvelope = msg2_val["gift_wraps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| serde_json::from_value::<NostrEventEnvelope>(v.clone()).unwrap())
            .find(|w| w.tag_values("p") == vec![bob_pk.as_str()])
            .unwrap();
        assert!(!bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, bob_wrap2, "t-grp-muted")
            .unwrap());
    }

    #[test]
    fn sprint_b2_confidential_report_double_ephemeral_outbox_steward_unwrap_and_acl() {
        let now = 1_799_300_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rep_rng = Arc::new(SeededDeterministicRng::new(93_001));
        let stw_rng = Arc::new(SeededDeterministicRng::new(93_002));

        let steward = AppRuntime::new_with_entropy(false, clock.clone(), stw_rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let steward_pk = steward
            .provision_native_account(stw_rng.as_ref(), "123456", "t-rep-stw")
            .unwrap();
        seed_test_community(&steward);
        {
            let mut cg = steward.communities.lock().unwrap();
            let aid = cg.active_community_id.clone();
            for c in &mut cg.joined {
                if c.community_id == aid {
                    c.role = CommunityRole::Moderator;
                    c.relay_pubkey = Some(steward_pk.clone());
                }
            }
        }

        let reporter = AppRuntime::new_with_entropy(false, clock.clone(), rep_rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let reporter_pk = reporter
            .provision_native_account(rep_rng.as_ref(), "123456", "t-rep-usr")
            .unwrap();
        seed_test_community(&reporter);
        {
            let mut cg = reporter.communities.lock().unwrap();
            let aid = cg.active_community_id.clone();
            for c in &mut cg.joined {
                if c.community_id == aid {
                    c.role = CommunityRole::Neighbor;
                    c.relay_pubkey = Some(steward_pk.clone());
                }
            }
        }

        // Reporter submits confidential report -> encrypted to steward_pk & queued in LocalCommunity outbox!
        let wire_json = match reporter.execute_command(
            RuntimeCommand::SubmitConfidentialReport {
                category: "scam_or_phishing".to_string(),
                target_ref: "ev_scam_target_42".to_string(),
            },
            "t-rep-sub",
        ) {
            RuntimeCommandResponse::Ok { message } => message,
            other => panic!("expected SubmitConfidentialReport Ok, got {other:?}"),
        };
        assert!(!wire_json.contains(&reporter_pk));
        let wire_val: serde_json::Value = serde_json::from_str(&wire_json).unwrap();
        assert_ne!(
            wire_val["ephemeral_outer_pubkey"],
            wire_val["ephemeral_seal_pubkey"]
        );
        let ob = reporter.query_outbox_snapshot().entries;
        assert_eq!(ob.len(), 1);
        let report_wrap = ob[0].event.clone();
        assert_eq!(report_wrap.kind, KIND_GIFT_WRAP);
        assert_eq!(report_wrap.tag_values("p"), vec![steward_pk.as_str()]);
        assert!(!serde_json::to_string(&report_wrap).unwrap().contains(&reporter_pk));

        // Non-steward (Neighbor) DENIED `query_received_confidential_reports`!
        assert!(matches!(
            reporter.execute_command(RuntimeCommand::QueryReceivedConfidentialReports, "t-rep-deny"),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayChannelAclDenied
        ));

        // Steward unwraps report_wrap -> lands in `query_received_confidential_reports` with ZERO reporter_pk!
        let unwrapped_raw = steward
            .security
            .unwrap_nip59_gift_wrap(&report_wrap, "t-rep-raw")
            .unwrap();
        assert!(!serde_json::to_string(&unwrapped_raw.rumor)
            .unwrap()
            .contains(&reporter_pk));
        assert_ne!(unwrapped_raw.seal_pubkey, reporter_pk);
        assert_ne!(unwrapped_raw.outer_pubkey, reporter_pk);
        assert_ne!(unwrapped_raw.seal_pubkey, unwrapped_raw.outer_pubkey);

        assert!(steward
            .ingest_synced_event_bounded(
                RelayScope::LocalCommunity,
                report_wrap,
                "t-rep-stw-ingest"
            )
            .unwrap());
        let stw_json = match steward.execute_command(
            RuntimeCommand::QueryReceivedConfidentialReports,
            "t-rep-stw-q",
        ) {
            RuntimeCommandResponse::Ok { message } => message,
            other => panic!("expected QueryReceivedConfidentialReports Ok, got {other:?}"),
        };
        assert!(!stw_json.contains(&reporter_pk));
        let stw_val: serde_json::Value = serde_json::from_str(&stw_json).unwrap();
        let reports = stw_val["reports"].as_array().unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0]["target_ref"], "ev_scam_target_42");
        assert_eq!(reports[0]["category"], "scam_payment");
        assert_eq!(reports[0]["is_p0_urgent"], true);

        // LockAndWipeSession wipes confidential reports cleanly
        assert!(matches!(
            steward.execute_command(RuntimeCommand::LockAndWipeSession, "t-rep-wipe"),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(steward.received_confidential_reports.lock().unwrap().is_empty());
    }

    #[test]
    fn sprint_b2_nip29_group_metadata_and_steward_moderation_30078_broadcast_ingest_and_anti_spoof() {
        let now = 1_799_400_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let alice_rng = Arc::new(SeededDeterministicRng::new(94_001));
        let bob_rng = Arc::new(SeededDeterministicRng::new(94_002));
        let steward_rng = Arc::new(SeededDeterministicRng::new(94_003));
        let spoof_rng = Arc::new(SeededDeterministicRng::new(94_004));

        let steward = AppRuntime::new_with_entropy(false, clock.clone(), steward_rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let steward_pk = steward
            .provision_native_account(steward_rng.as_ref(), "123456", "t-c6-stw")
            .unwrap();
        let alice = AppRuntime::new_with_entropy(false, clock.clone(), alice_rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let alice_pk = alice
            .provision_native_account(alice_rng.as_ref(), "123456", "t-c6-a")
            .unwrap();
        let bob = AppRuntime::new_with_entropy(false, clock.clone(), bob_rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let _bob_pk = bob
            .provision_native_account(bob_rng.as_ref(), "123456", "t-c6-b")
            .unwrap();
        let spoofer = SeparatedKeyVault::generate_new(spoof_rng.as_ref(), "123456", "t-c6-sp").unwrap();

        for (rt, role) in [
            (&steward, CommunityRole::Owner),
            (&alice, CommunityRole::Neighbor),
            (&bob, CommunityRole::Neighbor),
        ] {
            seed_test_community(rt);
            let mut cg = rt.communities.lock().unwrap();
            let aid = cg.active_community_id.clone();
            for c in &mut cg.joined {
                if c.community_id == aid {
                    c.role = role;
                    c.relay_pubkey = Some(steward_pk.clone());
                }
            }
        }

        // 1. Alice (non-steward Neighbor) creates NIP-29 group -> creator-bound slug
        //    `group-solar-<20hex>` and `kind:30078` (`d = kijiji/group/<slug>/<alice_pk>`) queued!
        let created_solar: serde_json::Value = match alice.execute_command(
            serde_json::from_value(serde_json::json!({
                "command": "create_chat_group",
                "name": "Solar Co-op",
                "kind": "community_nip29",
                "description": "Neighborhood solar installs",
                "slug": "group-solar"
            }))
            .unwrap(),
            "t-c6-grp",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected create_chat_group Ok, got {other:?}"),
        };
        let solar_slug = created_solar["group_id"].as_str().unwrap().to_string();
        let expected_solar_slug = format!(
            "group-solar-{}",
            townsquare_chat::creator_slug_tag(&alice_pk)
        );
        assert_eq!(solar_slug, expected_solar_slug);

        let grp_ev = alice
            .query_outbox_snapshot()
            .entries
            .into_iter()
            .find(|e| e.event.kind == 30078)
            .expect("expected kind:30078 group metadata in outbox")
            .event;
        let expected_d_tag = format!("kijiji/group/{solar_slug}/{alice_pk}");
        assert_eq!(grp_ev.first_tag_value("d"), Some(expected_d_tag.as_str()));
        assert!(grp_ev.has_nip70_protected_tag());

        // Bob ingests group metadata -> sees Alice's creator-bound `solar_slug`!
        assert!(bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, grp_ev, "t-c6-bob-grp")
            .unwrap());

        // Spoofer attempts to archive Alice's group -> REJECTED!
        let spoof_archive = spoofer
            .sign_nostr_event_with_aux(
                now + 5,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("kijiji/group/{solar_slug}")],
                ],
                serde_json::json!({
                    "slug": solar_slug,
                    "name": "Hijacked",
                    "access_mode": "open_community",
                    "archived": true,
                    "archive_reason": "Malicious takeover"
                })
                .to_string(),
                spoof_rng.as_ref(),
                "t-c6-sp-arch",
            )
            .unwrap();
        assert!(!bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, spoof_archive, "t-c6-sp-drop")
            .unwrap());

        // Creator Alice archives group -> Bob accepts archive!
        clock.advance_seconds(10);
        assert!(matches!(
            alice.execute_command(
                RuntimeCommand::ArchiveChatGroup {
                    group_id: solar_slug.clone(),
                    reason: "Completed seasonal install".to_string(),
                },
                "t-c6-arch"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let arch_ev = alice
            .query_outbox_snapshot()
            .entries
            .into_iter()
            .rev()
            .find(|e| e.event.kind == 30078)
            .unwrap()
            .event;
        assert!(bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, arch_ev, "t-c6-bob-arch")
            .unwrap());
        let bob_groups: serde_json::Value = match bob.execute_command(RuntimeCommand::LoadChatGroups, "t-c6-bg") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected LoadChatGroups Ok, got {other:?}"),
        };
        let solar = bob_groups["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["group_id"] == solar_slug)
            .unwrap();
        assert_eq!(solar["is_archived"], true);

        // 2. Steward publishes post & moderates (pin + hide) -> kind:30078 (`d = kijiji/townsquare-moderation`)!
        let post1: NostrEventEnvelope = match steward.execute_command(
            serde_json::from_value(serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "channel_h": "general",
                "content": "Pinned community update"
            }))
            .unwrap(),
            "t-c6-p1",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected post1 Ok, got {other:?}"),
        };
        let post2: NostrEventEnvelope = match steward.execute_command(
            serde_json::from_value(serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "local_community",
                "channel_h": "general",
                "content": "Spam post to hide"
            }))
            .unwrap(),
            "t-c6-p2",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected post2 Ok, got {other:?}"),
        };
        assert!(matches!(
            steward.execute_command(
                RuntimeCommand::ModerateTownsquarePost {
                    post_id: post1.id.clone(),
                    action: "pin".to_string(),
                    reason: None,
                },
                "t-c6-pin"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        clock.advance_seconds(2);
        assert!(matches!(
            steward.execute_command(
                RuntimeCommand::ModerateTownsquarePost {
                    post_id: post2.id.clone(),
                    action: "hide".to_string(),
                    reason: Some("Off-topic spam".to_string()),
                },
                "t-c6-hide"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let mod_ev = steward
            .query_outbox_snapshot()
            .entries
            .into_iter()
            .rev()
            .find(|e| {
                e.event.kind == 30078
                    && e.event.first_tag_value("d") == Some("kijiji/townsquare-moderation")
            })
            .expect("expected steward moderation kind:30078 in outbox")
            .event;

        // Spoofer attempts to broadcast `kijiji/townsquare-moderation` -> REJECTED!
        let spoof_mod = spoofer
            .sign_nostr_event_with_aux(
                now + 50,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "kijiji/townsquare-moderation".to_string()],
                ],
                serde_json::json!({
                    "pinned_post_ids": [post2.id],
                    "hidden_post_ids": [post1.id],
                    "updated_at_unix": now + 50
                })
                .to_string(),
                spoof_rng.as_ref(),
                "t-c6-sp-mod",
            )
            .unwrap();
        assert!(!bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, spoof_mod, "t-c6-sp-mod-drop")
            .unwrap());

        // Authoritative steward moderation event accepted on Bob!
        assert!(bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, mod_ev, "t-c6-bob-mod")
            .unwrap());
        let bob_ts: TownsquareStateDto = match bob.execute_command(RuntimeCommand::LoadTownsquareState, "t-c6-ts") {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected LoadTownsquareState Ok, got {other:?}"),
        };
        assert_eq!(bob_ts.pinned_post_ids, vec![post1.id]);
        assert!(bob_ts.hidden_post_ids.contains(&post2.id));
    }

    #[test]
    fn sprint_b2_sqlite_persistence_follows_contacts_ui_prefs_dms_local_events_and_wipes() {
        let now = 1_799_500_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(95_001));
        let peer_pk = SeparatedKeyVault::generate_new(
            &SeededDeterministicRng::new(95_002),
            "123456",
            "t-b2-p1",
        )
        .unwrap()
        .nostr_pubkey_hex64()
        .to_string();
        let peer2_pk = SeparatedKeyVault::generate_new(
            &SeededDeterministicRng::new(95_003),
            "123456",
            "t-b2-p2",
        )
        .unwrap()
        .nostr_pubkey_hex64()
        .to_string();

        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join(format!("pca_b2_sqlite_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("kijiji_vault.db");
        let msk = "a7".repeat(32);

        let (post_id, contact_id, s1_react_id, s1_repost_id) = {
            let rt1 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt1.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-s5-cfg1",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let _pk = rt1
                .provision_native_account(rng.as_ref(), "123456", "t-s5-prov")
                .unwrap();
            seed_test_community(&rt1);
            // Seed communities into SQLite
            rt1.persist_communities_state_if_configured("t-s5-comm")
                .unwrap();

            // 1. Toggle follow -> persists & queues kind:3 strictly on LocalCommunity!
            let f_resp: serde_json::Value = match rt1.execute_command(
                RuntimeCommand::ToggleFollowPubkey {
                    pubkey: peer_pk.clone(),
                },
                "t-s5-fol",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected ToggleFollowPubkey Ok, got {other:?}"),
            };
            assert_eq!(f_resp["following"], true);
            assert!(rt1.query_outbox_snapshot().entries.iter().any(|e| {
                e.origin_scope == RelayScope::LocalCommunity
                    && e.event.kind == 3
                    && e.event.has_nip70_protected_tag()
                    && e.event.tag_values("p").contains(&peer_pk.as_str())
            }));

            // 2. Wallet contacts: GPS rejected, valid contact persisted!
            assert!(matches!(
                rt1.execute_command(
                    RuntimeCommand::AddWalletContact {
                        display_name: "Shop -1.2921, 36.8219".to_string(),
                        lud16: "mama@kijiji.app".to_string(),
                        role_badge: None,
                        pubkey: None,
                    },
                    "t-s5-wc-gps"
                ),
                RuntimeCommandResponse::Err { error } if error.code == ErrorCode::ZeroGpsViolation
            ));
            let wc: WalletContactDto = match rt1.execute_command(
                RuntimeCommand::AddWalletContact {
                    display_name: "Mama Njeri".to_string(),
                    lud16: "mama@kijiji.app".to_string(),
                    role_badge: Some("Verified Merchant".to_string()),
                    pubkey: Some(peer_pk.clone()),
                },
                "t-s5-wc-ok",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected AddWalletContact Ok, got {other:?}"),
            };
            assert_eq!(wc.lud16, "mama@kijiji.app");

            // 3. UI Prefs (`language_code`, `show_dock_labels`): defaults are `"en"` + `false` (Pubky icon-only dock),
            // unknown language rejected fail-closed, update to `"sw"` + `true` persists!
            let prefs_init: SettingsPreferencesDto =
                match rt1.execute_command(RuntimeCommand::LoadSettingsPreferences, "t-s5-sp-init") {
                    RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                    other => panic!("expected initial LoadSettingsPreferences Ok, got {other:?}"),
                };
            assert_eq!(prefs_init.language_code, "en");
            assert!(!prefs_init.show_dock_labels);
            assert!(matches!(
                rt1.execute_command(
                    serde_json::from_value(serde_json::json!({
                        "command": "update_settings_preferences",
                        "language_code": "xx"
                    }))
                    .unwrap(),
                    "t-s5-lang-bad",
                ),
                RuntimeCommandResponse::Err { error } if error.code == ErrorCode::ProfileMetadataInvalid
            ));
            let prefs_ok: SettingsPreferencesDto = match rt1.execute_command(
                serde_json::from_value(serde_json::json!({
                    "command": "update_settings_preferences",
                    "language_code": "sw",
                    "show_dock_labels": true
                }))
                .unwrap(),
                "t-s5-lang-ok",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected UpdateSettingsPreferences Ok, got {other:?}"),
            };
            assert_eq!(prefs_ok.language_code, "sw");
            assert!(prefs_ok.show_dock_labels);

            // 4. Local post, M3 like+repost tracking, & 1-on-1 DM persisted for offline cold-restart hydration!
            let post_ev: NostrEventEnvelope = match rt1.execute_command(
                serde_json::from_value(serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "channel_h": "general",
                    "content": "Offline-cached community announcement"
                }))
                .unwrap(),
                "t-s5-post",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected post Ok, got {other:?}"),
            };
            let s1_like: serde_json::Value = match rt1.execute_command(
                serde_json::from_value(serde_json::json!({
                    "command": "toggle_like_townsquare_post",
                    "scope": "local_community",
                    "post_id": post_ev.id
                }))
                .unwrap(),
                "t-s5-like",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected like Ok, got {other:?}"),
            };
            let s1_react_id = s1_like["reaction_event"]["id"].as_str().unwrap().to_string();
            let s1_repost: serde_json::Value = match rt1.execute_command(
                serde_json::from_value(serde_json::json!({
                    "command": "repost_townsquare_post",
                    "scope": "local_community",
                    "post_id": post_ev.id
                }))
                .unwrap(),
                "t-s5-repost",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected repost Ok, got {other:?}"),
            };
            let s1_repost_id = s1_repost["repost_event"]["id"].as_str().unwrap().to_string();
            assert!(matches!(
                rt1.execute_command(
                    RuntimeCommand::SendPrivateDm {
                        recipient_pubkey: peer_pk.clone(),
                        content: "Encrypted cached DM".to_string(),
                        protocol: "nip17".to_string(),
                    },
                    "t-s5-dm"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));

            // LockAndWipeSession clears RAM while keeping encrypted SQLite intact!
            assert!(matches!(
                rt1.execute_command(RuntimeCommand::LockAndWipeSession, "t-s5-lock"),
                RuntimeCommandResponse::Ok { .. }
            ));
            assert!(rt1.query_private_dms().is_empty());
            assert!(rt1.query_townsquare_feed(RelayScope::LocalCommunity).is_empty());
            assert!(rt1.followed_pubkeys.lock().unwrap().pubkeys.is_empty());
            assert!(rt1.wallet_contacts.lock().unwrap().is_empty());
            rt1.wal_checkpoint_full_if_configured("t-s5-ckpt").unwrap();
            (post_ev.id, wc.id, s1_react_id, s1_repost_id)
        };

        // Session 2 (Cold Restart!): ALL persisted state hydrates immediately offline!
        {
            let rt2 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-s5-cfg2",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let fol_q: serde_json::Value = match rt2.execute_command(RuntimeCommand::QueryFollowedPubkeys, "t-s5-fq") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected QueryFollowedPubkeys Ok, got {other:?}"),
            };
            assert_eq!(fol_q["pubkeys"], serde_json::json!([peer_pk]));

            // Inbound newer kind:3 authored by self hydrates followed_pubkeys!
            clock.advance_seconds(30);
            let newer_k3_real = rt2
                .security
                .sign_and_validate_egress_event(
                    RelayScope::LocalCommunity,
                    RelayScope::LocalCommunity,
                    &[],
                    3,
                    vec![
                        vec!["-".to_string()],
                        vec!["p".to_string(), peer_pk.clone()],
                        vec!["p".to_string(), peer2_pk.clone()],
                    ],
                    String::new(),
                    rng.as_ref(),
                    "t-s5-k3-2",
                )
                .unwrap();
            assert!(rt2
                .ingest_synced_event_bounded(RelayScope::LocalCommunity, newer_k3_real, "t-s5-k3-in")
                .unwrap());
            let fol_q2: serde_json::Value = match rt2.execute_command(RuntimeCommand::QueryFollowedPubkeys, "t-s5-fq2") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected QueryFollowedPubkeys Ok, got {other:?}"),
            };
            assert_eq!(fol_q2["pubkeys"].as_array().unwrap().len(), 2);

            let wc_q: serde_json::Value = match rt2.execute_command(RuntimeCommand::QueryWalletContacts, "t-s5-wcq") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected QueryWalletContacts Ok, got {other:?}"),
            };
            assert_eq!(wc_q["contacts"].as_array().unwrap().len(), 1);
            assert_eq!(wc_q["contacts"][0]["id"], contact_id);

            let prefs2: SettingsPreferencesDto = match rt2.execute_command(RuntimeCommand::LoadSettingsPreferences, "t-s5-sp2") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected LoadSettingsPreferences Ok, got {other:?}"),
            };
            assert_eq!(prefs2.language_code, "sw");
            assert!(prefs2.show_dock_labels);

            // Offline local event cache, M3 like/repost event IDs, & DM cache hydrated cleanly
            // while `hydrated_relays_this_session` stays empty!
            assert!(rt2.hydrated_relays_this_session.lock().unwrap().is_empty());
            assert!(rt2
                .query_townsquare_feed(RelayScope::LocalCommunity)
                .iter()
                .any(|e| e.id == post_id));
            let s2_unlike: serde_json::Value = match rt2.execute_command(
                serde_json::from_value(serde_json::json!({
                    "command": "toggle_like_townsquare_post",
                    "scope": "local_community",
                    "post_id": post_id
                }))
                .unwrap(),
                "t-s5-s2-unlike",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected post-restart unlike Ok, got {other:?}"),
            };
            assert_eq!(s2_unlike["liked"], false);
            assert_eq!(s2_unlike["deletion_event"]["kind"], 5);
            assert_eq!(
                s2_unlike["deletion_event"]["tags"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|t| t[0] == "e")
                    .unwrap()[1],
                s1_react_id
            );
            let s2_unrepost: serde_json::Value = match rt2.execute_command(
                serde_json::from_value(serde_json::json!({
                    "command": "repost_townsquare_post",
                    "scope": "local_community",
                    "post_id": post_id
                }))
                .unwrap(),
                "t-s5-s2-unrepost",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected post-restart unrepost Ok, got {other:?}"),
            };
            assert_eq!(s2_unrepost["reposted"], false);
            assert_eq!(s2_unrepost["deletion_event"]["kind"], 5);
            assert_eq!(
                s2_unrepost["deletion_event"]["tags"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|t| t[0] == "e")
                    .unwrap()[1],
                s1_repost_id
            );
            let dms2 = rt2.query_private_dms();
            assert_eq!(dms2.len(), 1);
            assert_eq!(dms2[0].content, "Encrypted cached DM");

            // Remove wallet contact persists
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::RemoveWalletContact {
                        contact_id: contact_id.clone(),
                    },
                    "t-s5-wcdel"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));

            // Switching to a 2nd joined community unconditionally wipes `synced_local_events_v1` & `private_dms_v1`!
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::JoinCommunityWithInvite {
                        relay_url: KILIFI_COMMUNITY_RELAY_URL.to_string(),
                        invite_code: DEFAULT_KILIFI_INVITE_CODE.to_string(),
                    },
                    "t-s5-join2"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            assert!(rt2.query_townsquare_feed(RelayScope::LocalCommunity).is_empty());
            assert!(rt2.query_private_dms().is_empty());
            rt2.wal_checkpoint_full_if_configured("t-s5-ckpt2").unwrap();
        }

        // Session 3: Verify community switch wiped persisted community caches & contact removal persisted!
        {
            let rt3 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt3.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-s5-cfg3",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            assert!(rt3.query_townsquare_feed(RelayScope::LocalCommunity).is_empty());
            assert!(rt3.query_private_dms().is_empty());
            let wc_q3: serde_json::Value = match rt3.execute_command(RuntimeCommand::QueryWalletContacts, "t-s5-wcq3") {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected QueryWalletContacts Ok, got {other:?}"),
            };
            assert!(wc_q3["contacts"].as_array().unwrap().is_empty());

            // ResetDeviceToOnboarding wipes EVERYTHING cleanly!
            assert!(matches!(
                rt3.execute_command(
                    RuntimeCommand::ResetDeviceToOnboarding {
                        confirm_backup_acknowledged: true,
                        confirm_wipe_phrase: "RESET".to_string(),
                        spend_pin: Some(RedactedPin::new("123456")),
                    },
                    "t-s5-reset"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sprint_b2_map_merchants_shop_kind0_multi_relay_fanout_and_m3_unlike_unrepost_kind5() {
        let now = 1_799_600_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(96_001));
        let merchant_pk = SeparatedKeyVault::generate_new(
            &SeededDeterministicRng::new(96_002),
            "123456",
            "t-b2-merch",
        )
        .unwrap()
        .nostr_pubkey_hex64()
        .to_string();
        let fake_badge_pk = SeparatedKeyVault::generate_new(
            &SeededDeterministicRng::new(96_003),
            "123456",
            "t-b2-fake",
        )
        .unwrap()
        .nostr_pubkey_hex64()
        .to_string();

        struct MockMapTransport {
            response: MapMerchantsWireResponse,
            captured_auth: Mutex<Option<String>>,
        }
        impl LiveNetworkTransport for MockMapTransport {
            fn is_live_enabled(&self) -> bool {
                true
            }
            fn fetch_nip11<'a>(
                &'a self,
                _r: &'a str,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::Nip11FetchedDocument> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn redeem_admission_invite<'a>(
                &'a self,
                _r: &'a str,
                _i: &'a str,
                _a: &'a str,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::AdmissionRedeemWireResult> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn sync_community_relay<'a>(
                &'a self,
                _r: &'a str,
                _s: Option<i64>,
                _sn: Nip42SignerFn,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, network::RelaySyncBatchResult> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn publish_community_event<'a>(
                &'a self,
                _r: &'a str,
                _e: &'a NostrEventEnvelope,
                _sn: Nip42SignerFn,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, network::RelayPublishResult> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn sync_public_relay<'a>(
                &'a self,
                _p: &'a str,
                _s: Option<i64>,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, Vec<NostrEventEnvelope>> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn publish_public_event<'a>(
                &'a self,
                _p: &'a str,
                _e: &'a NostrEventEnvelope,
                _kp: &'a [String],
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, (bool, String)> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn upload_blossom<'a>(
                &'a self,
                _o: &'a str,
                _sc: MediaClass,
                _m: &'a str,
                _b: &'a [u8],
                _sha: &'a str,
                _a: &'a str,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::BlossomUploadWireResult> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn fetch_blossom<'a>(
                &'a self,
                _o: &'a str,
                _sha: &'a str,
                _sc: MediaClass,
                _a: Option<&'a str>,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::BlossomFetchWireResult> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn fetch_map_merchants<'a>(
                &'a self,
                _relay_wss_url: &'a str,
                nip98_auth_json: &'a str,
                _cancel_rx: tokio::sync::watch::Receiver<u64>,
                _trace_id: &'a str,
            ) -> network::TransportFuture<'a, MapMerchantsWireResponse> {
                if let Ok(mut g) = self.captured_auth.lock() {
                    *g = Some(nip98_auth_json.to_string());
                }
                let resp = self.response.clone();
                Box::pin(async move { Ok(resp) })
            }
        }

        let map_wire = MapMerchantsWireResponse {
            tile_proxy_enabled: true,
            bbox: Some(MapBoundingBoxWire {
                min_lat: -4.1,
                min_lon: 39.6,
                max_lat: -3.5,
                max_lon: 40.0,
                center_lat: -3.63,
                center_lon: 39.85,
                min_zoom: 11,
                max_zoom: 16,
            }),
            merchants: vec![MapMerchantPinWire {
                id: "pin-coffee-1".to_string(),
                name: "Kilifi Coffee Co-op".to_string(),
                category: "cafe".to_string(),
                landmark_label: "Old Ferry Road".to_string(),
                lat: -3.631,
                lon: 39.851,
                source: "community_verified".to_string(),
                verified_by_community: true,
                merchant_pubkey: Some(merchant_pk.clone()),
                osm_node_id: None,
                updated_at_unix: now,
            }],
        };
        let transport = Arc::new(MockMapTransport {
            response: map_wire,
            captured_auth: Mutex::new(None),
        });
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(transport.clone());
        let owner_pk = rt
            .provision_native_account(rng.as_ref(), "123456", "t-m-own")
            .unwrap();
        let shop_pk = rt
            .provision_shop_account(rng.as_ref(), "654321", "t-m-shop")
            .unwrap();
        {
            let mut cg = rt.communities.lock().unwrap();
            *cg = CommunityRegistryState::seeded();
        }

        // 1. QueryCachedMapMerchants returns "null" initially, then FetchMapMerchants caches & omits tile_url_template!
        let cached_before = match rt.execute_command(RuntimeCommand::QueryCachedMapMerchants, "t-map-0") {
            RuntimeCommandResponse::Ok { message } => message,
            other => panic!("expected QueryCachedMapMerchants Ok, got {other:?}"),
        };
        assert_eq!(cached_before, "null");

        let fetched_json = match rt.execute_command(RuntimeCommand::FetchMapMerchants, "t-map-1") {
            RuntimeCommandResponse::Ok { message } => message,
            other => panic!("expected FetchMapMerchants Ok, got {other:?}"),
        };
        assert!(!fetched_json.contains("tile_url_template"));
        let auth_raw = transport.captured_auth.lock().unwrap().clone().unwrap();
        let auth_ev: NostrEventEnvelope = serde_json::from_str(&auth_raw).unwrap();
        assert_eq!(auth_ev.kind, 27235);
        assert_eq!(auth_ev.first_tag_value("method"), Some("GET"));
        assert_eq!(
            auth_ev.first_tag_value("u"),
            Some("https://relay.kijiji.example/api/v1/map/merchants")
        );
        verify_nostr_event_signature(&auth_ev, "t-map-auth-sig").unwrap();

        let cached_after = match rt.execute_command(RuntimeCommand::QueryCachedMapMerchants, "t-map-2") {
            RuntimeCommandResponse::Ok { message } => message,
            other => panic!("expected QueryCachedMapMerchants Ok, got {other:?}"),
        };
        assert_eq!(cached_after, fetched_json);

        // 2. Synced Shop kind:0 metadata propagation (`H2`) + anti-spoof role_badge check!
        let shop_ev: NostrEventEnvelope = match rt.execute_command(
            serde_json::from_value(serde_json::json!({
                "command": "publish_profile_metadata",
                "slot": "shop",
                "display_name": "Sunrise Bakery",
                "about": "Fresh sourdough daily",
                "neighborhood_label": "Kilifi Town"
            }))
            .unwrap(),
            "t-shop-k0",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Shop publish_profile_metadata Ok, got {other:?}"),
        };
        assert!(shop_ev.content.contains("\"kijiji_slot\":\"shop\""));
        assert!(shop_ev.content.contains("\"is_shop_profile\":true"));
        assert!(shop_ev.content.contains(&owner_pk));
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, shop_ev, "t-shop-in")
            .unwrap());
        let prof_snap = rt.query_profile_state();
        let synced_shop = prof_snap
            .synced_profiles
            .iter()
            .find(|p| p.pubkey == shop_pk)
            .expect("expected synced shop profile");
        assert!(synced_shop.is_shop_profile);
        assert_eq!(synced_shop.linked_owner_pubkey.as_deref(), Some(owner_pk.as_str()));
        assert_eq!(synced_shop.neighborhood_label.as_deref(), Some("Kilifi Town"));

        // Self-asserted `role_badge: "verified_merchant"` in kind:0 MUST NOT grant Tourist DM authorization!
        let fake_vault = SeparatedKeyVault::generate_new(
            &SeededDeterministicRng::new(96_003),
            "123456",
            "t-fake-v",
        )
        .unwrap();
        let fake_k0 = fake_vault
            .sign_nostr_event_with_aux(
                now + 5,
                0,
                vec![vec!["-".to_string()]],
                serde_json::json!({
                    "name": "imposter",
                    "display_name": "Fake Merchant",
                    "role_badge": "verified_merchant",
                    "neighborhood_label": "-1.2921, 36.8219"
                })
                .to_string(),
                rng.as_ref(),
                "t-fake-k0",
            )
            .unwrap();
        assert!(rt
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, fake_k0, "t-fake-in")
            .unwrap());
        let synced_fake = rt
            .query_profile_state()
            .synced_profiles
            .into_iter()
            .find(|p| p.pubkey == fake_badge_pk)
            .unwrap();
        assert!(
            synced_fake.role_badge.is_none(),
            "SEC-SB-01: reserved trust role_badge from untrusted kind:0 MUST be stripped to None"
        );
        assert!(!synced_fake.is_verified_merchant);
        assert!(!synced_fake.is_community_steward);
        assert!(synced_fake.neighborhood_label.is_none(), "Zero-GPS must strip GPS neighborhood_label");

        // Switch role to Tourist -> verified map_merchants_cache pin ALLOWED for DM, fake kind:0 role_badge DENIED!
        {
            let mut cg = rt.communities.lock().unwrap();
            let aid = cg.active_community_id.clone();
            for c in &mut cg.joined {
                if c.community_id == aid {
                    c.role = CommunityRole::Tourist;
                }
            }
        }
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::SendPrivateDm {
                    recipient_pubkey: merchant_pk,
                    content: "Are you open today?".to_string(),
                    protocol: "nip17".to_string(),
                },
                "t-tour-ok"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::SendPrivateDm {
                    recipient_pubkey: fake_badge_pk,
                    content: "Must fail closed!".to_string(),
                    protocol: "nip17".to_string(),
                },
                "t-tour-deny"
            ),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayChannelAclDenied
        ));

        // Restore Neighbor role for M2 & M3 tests
        {
            let mut cg = rt.communities.lock().unwrap();
            let aid = cg.active_community_id.clone();
            for c in &mut cg.joined {
                if c.community_id == aid {
                    c.role = CommunityRole::Neighbor;
                }
            }
        }

        // 3. Multi-relay International publish fan-out (`M2`) + unlike/un-repost kind:5 (`M3`)!
        rt.configure_public_relays(
            vec![
                "wss://pub1.global.example".to_string(),
                "wss://pub2.global.example".to_string(),
                "wss://pub3.global.example".to_string(),
            ],
            "t-m2-rel",
        )
        .unwrap();
        let pub_note: NostrEventEnvelope = match rt.execute_command(
            serde_json::from_value(serde_json::json!({
                "command": "publish_townsquare_post",
                "scope": "public_international",
                "channel_h": "general",
                "content": "Hello Bitcoin world across 3 public relays!"
            }))
            .unwrap(),
            "t-m2-post",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected public post Ok, got {other:?}"),
        };
        let pub_note_entries: Vec<_> = rt
            .query_outbox_snapshot()
            .entries
            .into_iter()
            .filter(|e| e.event.id == pub_note.id)
            .collect();
        assert_eq!(pub_note_entries.len(), 3, "M2: public note MUST fan out to all 3 public relays");

        // Like ON -> 3 kind:7 entries; Like OFF -> 3 kind:5 deletion entries targeting prior kind:7!
        let like_on: serde_json::Value = match rt.execute_command(
            serde_json::from_value(serde_json::json!({
                "command": "toggle_like_townsquare_post",
                "scope": "public_international",
                "post_id": pub_note.id
            }))
            .unwrap(),
            "t-m3-like-on",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected like ON Ok, got {other:?}"),
        };
        let react_id = like_on["reaction_event"]["id"].as_str().unwrap().to_string();
        assert_eq!(
            rt.query_outbox_snapshot()
                .entries
                .iter()
                .filter(|e| e.event.id == react_id)
                .count(),
            3
        );
        let like_off: serde_json::Value = match rt.execute_command(
            serde_json::from_value(serde_json::json!({
                "command": "toggle_like_townsquare_post",
                "scope": "public_international",
                "post_id": pub_note.id
            }))
            .unwrap(),
            "t-m3-like-off",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected like OFF Ok, got {other:?}"),
        };
        let unlike_del_id = like_off["deletion_event"]["id"].as_str().unwrap().to_string();
        let del_entries: Vec<_> = rt
            .query_outbox_snapshot()
            .entries
            .into_iter()
            .filter(|e| e.event.id == unlike_del_id)
            .collect();
        assert_eq!(del_entries.len(), 3, "M2+M3: unlike kind:5 MUST fan out to all 3 public relays");
        assert_eq!(del_entries[0].event.kind, 5);
        assert_eq!(del_entries[0].event.first_tag_value("e"), Some(react_id.as_str()));
        assert_eq!(del_entries[0].event.first_tag_value("k"), Some("7"));

        // LockAndWipeSession clears map_merchants_cache cleanly
        assert!(matches!(
            rt.execute_command(RuntimeCommand::LockAndWipeSession, "t-map-wipe"),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(rt.map_merchants_cache.lock().unwrap().is_none());
    }

    #[test]
    fn sprint_b2_nip59_sync_filters_separate_giftwraps_with_48h_plus_600s_lookback() {
        let pk = "c".repeat(64);
        let since = 1_799_600_000_i64;
        let (primary, gw) = network::build_community_sync_filters(Some(since), Some(&pk));
        let p_kinds = primary["kinds"].as_array().unwrap();
        assert!(!p_kinds.contains(&serde_json::json!(1059)));
        assert!(p_kinds.contains(&serde_json::json!(3)));
        assert_eq!(primary["since"], since);
        assert_eq!(gw["kinds"], serde_json::json!([1059]));
        assert_eq!(gw["#p"], serde_json::json!([pk]));
        assert_eq!(gw["since"], since - 173_400);
        assert_eq!(gw["limit"], 100);
    }

    // =========================================================================
    // Sprint B Independent Security & Code-Review Remediation Tests
    // (`SEC-SB-01`..`06`, `CR-SB-01`, `CR-SB-03`, `CR-SB-04`, `CR-SB-08`)
    // =========================================================================

    #[test]
    fn sec_sb_01_forged_kind0_role_badge_stripped_and_authoritative_trust_flags_enforced() {
        let now = 1_800_100_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(97_001));
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let own_pk = rt
            .provision_native_account(rng.as_ref(), "123456", "t-sb01-own")
            .unwrap();
        seed_test_community(&rt);

        let steward_vault =
            SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(97_002), "123456", "t-sb01-s")
                .unwrap();
        let steward_pk = steward_vault.nostr_pubkey_hex64().to_string();
        let attacker_vault =
            SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(97_003), "123456", "t-sb01-a")
                .unwrap();
        let attacker_pk = attacker_vault.nostr_pubkey_hex64().to_string();
        let merchant_vault =
            SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(97_004), "123456", "t-sb01-m")
                .unwrap();
        let merchant_pk = merchant_vault.nostr_pubkey_hex64().to_string();

        {
            let mut cg = rt.communities.lock().unwrap();
            let aid = cg.active_community_id.clone();
            for c in &mut cg.joined {
                if c.community_id == aid {
                    c.relay_pubkey = Some(steward_pk.clone());
                }
            }
        }
        // Populate authoritative map pin for `merchant_pk`
        {
            let mut mc = rt.map_merchants_cache.lock().unwrap();
            *mc = Some(MapMerchantsWireResponse {
                tile_proxy_enabled: true,
                bbox: None,
                merchants: vec![MapMerchantPinWire {
                    id: "pin-auth-1".to_string(),
                    name: "Verified Roastery".to_string(),
                    category: "cafe".to_string(),
                    landmark_label: "Market Square".to_string(),
                    lat: -3.63,
                    lon: 39.85,
                    source: "community_verified".to_string(),
                    verified_by_community: true,
                    merchant_pubkey: Some(merchant_pk.clone()),
                    osm_node_id: None,
                    updated_at_unix: now,
                }],
            });
        }

        // Attacker broadcasts forged `kind:0` claiming `is_shop_profile: true` & reserved trust titles
        for (idx, bad_badge) in ["Verified Merchant", "Owner", "Board_Admin", "Community Steward"].iter().enumerate() {
            let forged_k0 = attacker_vault
                .sign_nostr_event_with_aux(
                    now + i64::try_from(idx).unwrap() + 1,
                    0,
                    vec![vec!["-".to_string()]],
                    serde_json::json!({
                        "name": "imposter",
                        "display_name": "Imposter Shop",
                        "is_shop_profile": true,
                        "role_badge": bad_badge
                    })
                    .to_string(),
                    rng.as_ref(),
                    "t-sb01-forge",
                )
                .unwrap();
            assert!(rt
                .ingest_synced_event_bounded(RelayScope::LocalCommunity, forged_k0, "t-sb01-ing")
                .unwrap());
            let snap = rt.query_profile_state();
            let att = snap
                .synced_profiles
                .iter()
                .find(|p| p.pubkey == attacker_pk)
                .unwrap();
            assert!(
                att.role_badge.is_none(),
                "reserved trust title `{bad_badge}` MUST be stripped to None"
            );
            assert!(!att.is_verified_merchant);
            assert!(!att.is_community_steward);
        }

        // QueryProfileByPubkey ALSO reports authoritative flags = false for attacker!
        let att_q: QueryProfileByPubkeyResponseDto = match rt.execute_command(
            RuntimeCommand::QueryProfileByPubkey {
                pubkey: attacker_pk.clone(),
                scope: Some(RelayScope::LocalCommunity),
            },
            "t-sb01-qatt",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok, got {other:?}"),
        };
        let att_prof = att_q.profile.unwrap();
        assert!(!att_prof.is_verified_merchant);
        assert!(!att_prof.is_community_steward);

        // Authoritative merchant & steward profiles get `is_verified_merchant` / `is_community_steward` = true!
        let merch_k0 = merchant_vault
            .sign_nostr_event_with_aux(
                now + 10,
                0,
                vec![vec!["-".to_string()]],
                serde_json::json!({"name": "roastery", "display_name": "Roastery", "role_badge": "Coffee Artisan"}).to_string(),
                rng.as_ref(),
                "t-sb01-mk0",
            )
            .unwrap();
        let stw_k0 = steward_vault
            .sign_nostr_event_with_aux(
                now + 11,
                0,
                vec![vec!["-".to_string()]],
                serde_json::json!({"name": "steward", "display_name": "Relay Steward"}).to_string(),
                rng.as_ref(),
                "t-sb01-sk0",
            )
            .unwrap();
        assert!(rt.ingest_synced_event_bounded(RelayScope::LocalCommunity, merch_k0, "t-sb01-mi").unwrap());
        assert!(rt.ingest_synced_event_bounded(RelayScope::LocalCommunity, stw_k0, "t-sb01-si").unwrap());

        let snap2 = rt.query_profile_state();
        let m_dto = snap2.synced_profiles.iter().find(|p| p.pubkey == merchant_pk).unwrap();
        assert!(m_dto.is_verified_merchant);
        assert!(!m_dto.is_community_steward);
        assert_eq!(m_dto.role_badge.as_deref(), Some("Coffee Artisan"));

        let s_dto = snap2.synced_profiles.iter().find(|p| p.pubkey == steward_pk).unwrap();
        assert!(s_dto.is_community_steward);
        assert!(!s_dto.is_verified_merchant);

        // On PublicInternational scope, flags are ALWAYS forced false even for a verified local merchant!
        let pub_k0 = merchant_vault
            .sign_nostr_event_with_aux(
                now + 12,
                0,
                vec![],
                serde_json::json!({"name": "global_roaster", "display_name": "Global Roaster"}).to_string(),
                rng.as_ref(),
                "t-sb01-pubk0",
            )
            .unwrap();
        assert!(rt.ingest_synced_event_bounded(RelayScope::PublicInternational, pub_k0, "t-sb01-pi").unwrap());
        let pub_q: QueryProfileByPubkeyResponseDto = match rt.execute_command(
            RuntimeCommand::QueryProfileByPubkey {
                pubkey: merchant_pk,
                scope: Some(RelayScope::PublicInternational),
            },
            "t-sb01-qpub",
        ) {
            RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
            other => panic!("expected Ok, got {other:?}"),
        };
        let pub_prof = pub_q.profile.unwrap();
        assert!(pub_prof.is_international);
        assert!(!pub_prof.is_verified_merchant);
        assert!(!pub_prof.is_community_steward);
        assert_ne!(own_pk, attacker_pk);
    }

    #[test]
    fn sec_sb_02_nip29_group_30078_rejects_newest_first_and_backdated_hijacks_and_preserves_creator_on_steward_archive() {
        let now = 1_800_200_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(97_101));

        let victim_vault =
            SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(97_102), "123456", "t-sb02-v")
                .unwrap();
        let victim_pk = victim_vault.nostr_pubkey_hex64().to_string();
        let attacker_vault =
            SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(97_103), "123456", "t-sb02-a")
                .unwrap();
        let steward_vault =
            SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(97_104), "123456", "t-sb02-s")
                .unwrap();
        let steward_pk = steward_vault.nostr_pubkey_hex64().to_string();

        let bob = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let _bob_pk = bob.provision_native_account(rng.as_ref(), "123456", "t-sb02-b").unwrap();
        seed_test_community(&bob);
        {
            let mut cg = bob.communities.lock().unwrap();
            let aid = cg.active_community_id.clone();
            for c in &mut cg.joined {
                if c.community_id == aid {
                    c.relay_pubkey = Some(steward_pk.clone());
                }
            }
        }

        // 1. Non-owner attacker tries BOTH newest-first (`now + 100`) AND backdated (`created_at = 1`)
        //    forged bound `kijiji/group/group-bikes/<victim_pk>` AND legacy unbound `kijiji/group/group-bikes`:
        //    ALL MUST fail closed!
        for (ts, d_tag) in [
            (now + 100, format!("kijiji/group/group-bikes/{victim_pk}")),
            (1_i64, format!("kijiji/group/group-bikes/{victim_pk}")),
            (now + 100, "kijiji/group/group-bikes".to_string()),
            (1_i64, "kijiji/group/group-bikes".to_string()),
        ] {
            let forged = attacker_vault
                .sign_nostr_event_with_aux(
                    ts,
                    30078,
                    vec![vec!["-".to_string()], vec!["d".to_string(), d_tag]],
                    serde_json::json!({
                        "slug": "group-bikes",
                        "name": "Hijacked Bikes",
                        "access_mode": "open_community",
                        "archived": false
                    })
                    .to_string(),
                    rng.as_ref(),
                    "t-sb02-forge",
                )
                .unwrap();
            assert!(
                !bob.ingest_synced_event_bounded(RelayScope::LocalCommunity, forged, "t-sb02-drop")
                    .unwrap(),
                "SEC-SB-02: forged group metadata MUST be rejected fail-closed"
            );
        }

        // 2. Steward archives victim's bound group BEFORE victim's create event is even seen:
        //    `creator_pubkey` MUST remain `victim_pk` (NOT overwritten with `steward_pk`!)
        let steward_arch = steward_vault
            .sign_nostr_event_with_aux(
                now + 20,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("kijiji/group/group-bikes/{victim_pk}")],
                ],
                serde_json::json!({
                    "slug": "group-bikes",
                    "name": "Community Bikes",
                    "access_mode": "open_community",
                    "archived": true,
                    "archive_reason": "Seasonal pause"
                })
                .to_string(),
                rng.as_ref(),
                "t-sb02-stw-arch",
            )
            .unwrap();
        assert!(bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, steward_arch, "t-sb02-stw-in")
            .unwrap());
        let st = bob.townsquare_chat.lock().unwrap();
        let grp = st.groups.get("group-bikes").expect("group must exist");
        assert_eq!(grp.creator_pubkey, victim_pk);
        assert!(grp.is_archived);
        drop(st);

        // 3. Attacker trying to mint their OWN bound d-tag `kijiji/group/group-bikes/<attacker_pk>`
        //    with a newer timestamp CANNOT overwrite victim's existing group!
        let attacker_pk = attacker_vault.nostr_pubkey_hex64().to_string();
        let cross_owner_hijack = attacker_vault
            .sign_nostr_event_with_aux(
                now + 50,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("kijiji/group/group-bikes/{attacker_pk}")],
                ],
                serde_json::json!({
                    "slug": "group-bikes",
                    "name": "Stolen Bikes",
                    "access_mode": "open_community",
                    "archived": false
                })
                .to_string(),
                rng.as_ref(),
                "t-sb02-cross",
            )
            .unwrap();
        assert!(!bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, cross_owner_hijack, "t-sb02-cdrop")
            .unwrap());
    }

    #[test]
    fn sec_sb_03_followed_pubkeys_community_scoped_and_wiped_across_switch() {
        let now = 1_800_300_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(97_201));
        let peer_a = SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(97_202), "123456", "t-sb03-a")
            .unwrap()
            .nostr_pubkey_hex64()
            .to_string();
        let peer_b = SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(97_203), "123456", "t-sb03-b")
            .unwrap()
            .nostr_pubkey_hex64()
            .to_string();

        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join(format!("pca_sb03_follows_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sb03.db");
        let msk = "b3".repeat(32);

        {
            let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-sb03-cfg1",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let _ = rt.provision_native_account(rng.as_ref(), "123456", "t-sb03-p").unwrap();
            seed_test_community(&rt);
            rt.persist_communities_state_if_configured("t-sb03-pc").unwrap();

            // Follow `peer_a` in Community A
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::ToggleFollowPubkey { pubkey: peer_a.clone() },
                    "t-sb03-fa",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));

            // Join/switch to Community B (Kilifi) -> RAM & SQLite follows from Community A MUST be wiped!
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::JoinCommunityWithInvite {
                        relay_url: KILIFI_COMMUNITY_RELAY_URL.to_string(),
                        invite_code: DEFAULT_KILIFI_INVITE_CODE.to_string(),
                    },
                    "t-sb03-joinb",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let fol_after_switch: serde_json::Value = match rt.execute_command(
                RuntimeCommand::QueryFollowedPubkeys,
                "t-sb03-qb",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok, got {other:?}"),
            };
            assert!(
                fol_after_switch["pubkeys"].as_array().unwrap().is_empty(),
                "SEC-SB-03: Community A follows MUST be empty after switching to Community B"
            );

            // Follow `peer_b` in Community B -> outbound kind:3 for Community B MUST contain ZERO pubkeys from Community A!
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::ToggleFollowPubkey { pubkey: peer_b.clone() },
                    "t-sb03-fb",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let k3_b = rt
                .query_outbox_snapshot()
                .entries
                .into_iter()
                .find(|e| e.origin_relay_url == KILIFI_COMMUNITY_RELAY_URL && e.event.kind == 3)
                .expect("expected kind:3 for Community B")
                .event;
            assert_eq!(k3_b.tag_values("p"), vec![peer_b.as_str()]);
            assert!(!k3_b.tag_values("p").contains(&peer_a.as_str()));
            rt.wal_checkpoint_full_if_configured("t-sb03-ck").unwrap();
        }

        // Cold restart verifies Community B persists ONLY `peer_b` (ZERO leak of `peer_a`)
        {
            let rt2 = AppRuntime::new_with_entropy(false, clock, rng)
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-sb03-cfg2",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let fol2: serde_json::Value = match rt2.execute_command(
                RuntimeCommand::QueryFollowedPubkeys,
                "t-sb03-q2",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok, got {other:?}"),
            };
            assert_eq!(fol2["pubkeys"], serde_json::json!([peer_b]));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec_sb_04_nip59_future_rumor_rejected_and_mark_chat_read_clamped() {
        let now = 1_800_400_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let alice_rng = Arc::new(SeededDeterministicRng::new(97_301));
        let bob_rng = Arc::new(SeededDeterministicRng::new(97_302));

        let alice = AppRuntime::new_with_entropy(false, clock.clone(), alice_rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let alice_pk = alice.provision_native_account(alice_rng.as_ref(), "123456", "t-sb04-a").unwrap();
        seed_test_community(&alice);

        let bob = AppRuntime::new_with_entropy(false, clock, bob_rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let bob_pk = bob.provision_native_account(bob_rng.as_ref(), "123456", "t-sb04-b").unwrap();
        seed_test_community(&bob);

        // Malicious inner rumor with `created_at = i64::MAX` wrapped inside a valid `kind:1059`
        let bad_rumor = build_unsigned_nip59_rumor(
            &alice_pk,
            i64::MAX,
            14,
            vec![vec!["p".to_string(), bob_pk.clone()]],
            "Future timestamp DoS".to_string(),
        );
        let bad_wrap = alice
            .security
            .create_nip59_gift_wrap(&bad_rumor, &bob_pk, now, alice_rng.as_ref(), "t-sb04-wrap")
            .unwrap();
        assert!(
            !bob.ingest_synced_event_bounded(RelayScope::LocalCommunity, bad_wrap, "t-sb04-in")
                .unwrap(),
            "SEC-SB-04: inner rumor with created_at > now + 600 MUST be rejected"
        );
        assert!(bob.query_private_dms().is_empty());

        // Even if a future timestamp existed in RAM, `mark_chat_read_inner` clamps `chat_last_read_unix <= now + 600`!
        {
            let mut dms = bob.private_dms.lock().unwrap();
            dms.push(PrivateDmRecordDto {
                id: "synthetic-future".to_string(),
                sender_pubkey: alice_pk.clone(),
                recipient_pubkey: bob_pk,
                peer_pubkey: alice_pk.clone(),
                is_outgoing: false,
                content: "Skew test".to_string(),
                created_at_unix: i64::MAX,
                timestamp_unix: i64::MAX,
                protocol: "nip17".to_string(),
                inner_kind: 14,
                wrap_kind: KIND_GIFT_WRAP,
                gift_wrap_event: bad_rumor,
            });
        }
        assert!(matches!(
            bob.execute_command(
                RuntimeCommand::MarkChatRead {
                    thread_id: alice_pk.clone(),
                    read_at_unix: None,
                },
                "t-sb04-read"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let clamped_cursor = bob
            .townsquare_chat
            .lock()
            .unwrap()
            .chat_last_read_unix
            .get(&alice_pk)
            .copied()
            .unwrap();
        assert!(
            clamped_cursor <= now + outbox::MAX_SYNC_WATERMARK_FUTURE_SKEW_SECS,
            "SEC-SB-04: chat_last_read_unix MUST be clamped <= now + 600, got {clamped_cursor}"
        );
    }

    #[test]
    fn sec_sb_05_closed_revocation_scrubs_townsquare_chat_v1_in_sqlite() {
        let now = 1_800_500_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(97_401));

        struct RevokingSyncTransport;
        impl LiveNetworkTransport for RevokingSyncTransport {
            fn is_live_enabled(&self) -> bool {
                true
            }
            fn fetch_nip11<'a>(
                &'a self,
                _r: &'a str,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::Nip11FetchedDocument> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn redeem_admission_invite<'a>(
                &'a self,
                _r: &'a str,
                _i: &'a str,
                _a: &'a str,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::AdmissionRedeemWireResult> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn sync_community_relay<'a>(
                &'a self,
                _r: &'a str,
                _s: Option<i64>,
                _sn: Nip42SignerFn,
                _c: tokio::sync::watch::Receiver<u64>,
                _t: &'a str,
            ) -> network::TransportFuture<'a, network::RelaySyncBatchResult> {
                Box::pin(async move {
                    Ok(network::RelaySyncBatchResult {
                        events: Vec::new(),
                        revoked_or_closed: true,
                    })
                })
            }
            fn publish_community_event<'a>(
                &'a self,
                _r: &'a str,
                _e: &'a NostrEventEnvelope,
                _sn: Nip42SignerFn,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, network::RelayPublishResult> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn sync_public_relay<'a>(
                &'a self,
                _p: &'a str,
                _s: Option<i64>,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, Vec<NostrEventEnvelope>> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn publish_public_event<'a>(
                &'a self,
                _p: &'a str,
                _e: &'a NostrEventEnvelope,
                _kp: &'a [String],
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, (bool, String)> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn upload_blossom<'a>(
                &'a self,
                _o: &'a str,
                _sc: MediaClass,
                _m: &'a str,
                _b: &'a [u8],
                _sha: &'a str,
                _a: &'a str,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::BlossomUploadWireResult> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
            fn fetch_blossom<'a>(
                &'a self,
                _o: &'a str,
                _sha: &'a str,
                _sc: MediaClass,
                _a: Option<&'a str>,
                _c: tokio::sync::watch::Receiver<u64>,
                t: &'a str,
            ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::BlossomFetchWireResult> {
                Box::pin(async move { Err(DomainError::new(ErrorCode::RelayUnreachable, "mock", t)) })
            }
        }

        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join(format!("pca_sb05_closed_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sb05.db");
        let msk = "c5".repeat(32);

        {
            let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(RevokingSyncTransport));
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-sb05-cfg1",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let _ = rt.provision_native_account(rng.as_ref(), "123456", "t-sb05-p").unwrap();
            seed_test_community(&rt);
            {
                let mut cg = rt.communities.lock().unwrap();
                let aid = cg.active_community_id.clone();
                for c in &mut cg.joined {
                    if c.community_id == aid {
                        c.relay_url = "wss://relay.revoked-hub.org".to_string();
                        c.blossom_url = "https://media.revoked-hub.org".to_string();
                        c.role = CommunityRole::Owner;
                    }
                }
            }
            rt.persist_communities_state_if_configured("t-sb05-pc").unwrap();

            // Create group + pin post so `townsquare_chat_v1` in SQLite holds active community state
            assert!(matches!(
                rt.execute_command(
                    serde_json::from_value(serde_json::json!({
                        "command": "create_chat_group",
                        "name": "Revoked Group",
                        "kind": "community_nip29",
                        "slug": "group-revoked"
                    }))
                    .unwrap(),
                    "t-sb05-grp"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let post_ev: NostrEventEnvelope = match rt.execute_command(
                serde_json::from_value(serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "channel_h": "announcements",
                    "post_kind": "announcement",
                    "content": "Pinned before revocation",
                    "pin_announcement": true
                }))
                .unwrap(),
                "t-sb05-post",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok, got {other:?}"),
            };
            assert!(rt.townsquare_chat.lock().unwrap().pinned_post_ids.contains(&post_ev.id));

            // Sync hits `CLOSED` revocation -> MUST scrub `townsquare_chat_v1` in SQLite!
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::SyncActiveCommunity {
                        include_public_international: false,
                        flush_outbox_first: false,
                    },
                    "t-sb05-sync",
                ),
                RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayChannelAclDenied
            ));
            rt.wal_checkpoint_full_if_configured("t-sb05-ck").unwrap();
        }

        // Reopen SQLite -> revoked groups & pins MUST NOT re-hydrate!
        {
            let rt2 = AppRuntime::new_with_entropy(false, clock, rng)
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-sb05-cfg2",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let st2 = rt2.townsquare_chat.lock().unwrap();
            assert!(st2.groups.is_empty(), "SEC-SB-05: revoked groups MUST NOT re-hydrate from SQLite");
            assert!(st2.pinned_post_ids.is_empty(), "SEC-SB-05: revoked pins MUST NOT re-hydrate from SQLite");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cr_sb_03_deleted_posts_listings_unlikes_unreposts_do_not_resurrect_after_cold_restart() {
        let now = 1_800_600_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(97_501));

        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join(format!("pca_crsb03_del_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("crsb03.db");
        let msk = "d4".repeat(32);

        let (kept_post_id, deleted_post_id, deleted_listing_id) = {
            let rt1 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt1.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-cr03-cfg1",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let _ = rt1.provision_native_account(rng.as_ref(), "123456", "t-cr03-p").unwrap();
            seed_test_community(&rt1);
            rt1.persist_communities_state_if_configured("t-cr03-pc").unwrap();

            // 1. Publish two Townsquare posts: delete one, keep one (and like+unlike & repost+unrepost kept post)
            let kept_post: NostrEventEnvelope = match rt1.execute_command(
                serde_json::from_value(serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "channel_h": "general",
                    "content": "Kept post for interaction deletion test"
                }))
                .unwrap(),
                "t-cr03-p1",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok, got {other:?}"),
            };
            let del_post: NostrEventEnvelope = match rt1.execute_command(
                serde_json::from_value(serde_json::json!({
                    "command": "publish_townsquare_post",
                    "scope": "local_community",
                    "channel_h": "general",
                    "content": "Post that will be deleted before cold restart"
                }))
                .unwrap(),
                "t-cr03-p2",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok, got {other:?}"),
            };

            // Like ON -> also insert reaction into cached_local_events (simulating relay echo) -> Like OFF!
            let like_on: serde_json::Value = match rt1.execute_command(
                serde_json::from_value(serde_json::json!({
                    "command": "toggle_like_townsquare_post",
                    "scope": "local_community",
                    "post_id": kept_post.id
                }))
                .unwrap(),
                "t-cr03-lon",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok, got {other:?}"),
            };
            let react_ev: NostrEventEnvelope =
                serde_json::from_value(like_on["reaction_event"].clone()).unwrap();
            rt1.record_and_persist_local_event_cache(&react_ev, "t-cr03-rcache")
                .unwrap();
            assert!(matches!(
                rt1.execute_command(
                    serde_json::from_value(serde_json::json!({
                        "command": "toggle_like_townsquare_post",
                        "scope": "local_community",
                        "post_id": kept_post.id
                    }))
                    .unwrap(),
                    "t-cr03-loff",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));

            // Repost ON -> simulate relay echo in cached_local_events -> Repost OFF!
            let rep_on: serde_json::Value = match rt1.execute_command(
                serde_json::from_value(serde_json::json!({
                    "command": "repost_townsquare_post",
                    "scope": "local_community",
                    "post_id": kept_post.id
                }))
                .unwrap(),
                "t-cr03-ron",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok, got {other:?}"),
            };
            let rep_ev: NostrEventEnvelope =
                serde_json::from_value(rep_on["repost_event"].clone()).unwrap();
            rt1.record_and_persist_local_event_cache(&rep_ev, "t-cr03-rpcache")
                .unwrap();
            assert!(matches!(
                rt1.execute_command(
                    serde_json::from_value(serde_json::json!({
                        "command": "repost_townsquare_post",
                        "scope": "local_community",
                        "post_id": kept_post.id
                    }))
                    .unwrap(),
                    "t-cr03-roff",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));

            // Delete second Townsquare post!
            assert!(matches!(
                rt1.execute_command(
                    RuntimeCommand::DeleteTownsquarePost {
                        scope: RelayScope::LocalCommunity,
                        post_id: del_post.id.clone(),
                    },
                    "t-cr03-delp",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));

            // 2. Publish and delete a local Market listing (`kind:30402`)!
            let listing: MarketListingDto = match rt1.execute_command(
                serde_json::from_value(serde_json::json!({
                    "command": "publish_market_listing",
                    "listing_id": "item-del-1",
                    "author_slot": "personal",
                    "title": "Used Bicycle",
                    "description": "Good condition commuter bike",
                    "price_sats": 15000,
                    "category": "Electronics"
                }))
                .unwrap(),
                "t-cr03-mlist",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok, got {other:?}"),
            };
            assert!(matches!(
                rt1.execute_command(
                    RuntimeCommand::DeleteMarketListing {
                        listing_id: listing.listing_id.clone(),
                    },
                    "t-cr03-mdel",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));

            rt1.wal_checkpoint_full_if_configured("t-cr03-ck").unwrap();
            (kept_post.id, del_post.id, listing.listing_id)
        };

        // Cold restart: deleted post, deleted listing, unliked reaction, and un-reposted repost MUST NOT resurrect!
        {
            let rt2 = AppRuntime::new_with_entropy(false, clock, rng)
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: dir.to_string_lossy().to_string(),
                        db_path: db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-cr03-cfg2",
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let feed = rt2.query_townsquare_feed(RelayScope::LocalCommunity);
            assert!(feed.iter().any(|e| e.id == kept_post_id));
            assert!(
                !feed.iter().any(|e| e.id == deleted_post_id),
                "CR-SB-03: deleted Townsquare post MUST NOT resurrect after cold restart"
            );
            assert!(
                !rt2.query_market_listings()
                    .iter()
                    .any(|l| l.listing_id == deleted_listing_id),
                "CR-SB-03: deleted Market listing MUST NOT resurrect after cold restart"
            );
            let ts: TownsquareStateDto = match rt2.execute_command(
                RuntimeCommand::LoadTownsquareState,
                "t-cr03-ts2",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok, got {other:?}"),
            };
            assert!(
                !ts.liked_post_ids.contains(&kept_post_id),
                "CR-SB-03: unliked reaction MUST NOT resurrect after cold restart"
            );
            assert_eq!(ts.like_counts.get(&kept_post_id).copied().unwrap_or(0), 0);
            assert!(
                !ts.reposted_post_ids.contains(&kept_post_id),
                "CR-SB-03: un-reposted repost MUST NOT resurrect after cold restart"
            );
            assert_eq!(ts.repost_counts.get(&kept_post_id).copied().unwrap_or(0), 0);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec_sb_02a_backdated_cross_owner_slug_hijack_fails_closed_in_sorted_sync_batch() {
        let now = 1_800_700_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(98_001));

        let alice_vault =
            SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(98_002), "123456", "t-02a-a")
                .unwrap();
        let alice_pk = alice_vault.nostr_pubkey_hex64().to_string();
        let mallory_vault =
            SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(98_003), "123456", "t-02a-m")
                .unwrap();
        let mallory_pk = mallory_vault.nostr_pubkey_hex64().to_string();
        let steward_pk =
            SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(98_004), "123456", "t-02a-s")
                .unwrap()
                .nostr_pubkey_hex64()
                .to_string();

        let bob = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let _bob_pk = bob.provision_native_account(rng.as_ref(), "123456", "t-02a-b").unwrap();
        seed_test_community(&bob);
        {
            let mut cg = bob.communities.lock().unwrap();
            let aid = cg.active_community_id.clone();
            for c in &mut cg.joined {
                if c.community_id == aid {
                    c.relay_pubkey = Some(steward_pk.clone());
                }
            }
        }

        let alice_slug = format!("group-solar-{}", townsquare_chat::creator_slug_tag(&alice_pk));
        let alice_ev = alice_vault
            .sign_nostr_event_with_aux(
                now,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("kijiji/group/{alice_slug}/{alice_pk}")],
                ],
                serde_json::json!({
                    "slug": alice_slug,
                    "name": "Alice Solar Co-op",
                    "access_mode": "open_community",
                    "archived": false,
                    "creator_pubkey": alice_pk
                })
                .to_string(),
                rng.as_ref(),
                "t-02a-alice-ev",
            )
            .unwrap();
        // Mallory publishes a backdated (`created_at = 1`) cross-owner hijack attempting to claim
        // Alice's creator-bound slug under `d = kijiji/group/<alice_slug>/<mallory_pk>`!
        let mallory_ev = mallory_vault
            .sign_nostr_event_with_aux(
                1,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("kijiji/group/{alice_slug}/{mallory_pk}")],
                ],
                serde_json::json!({
                    "slug": alice_slug,
                    "name": "Mallory Hijack",
                    "access_mode": "open_community",
                    "archived": false,
                    "creator_pubkey": mallory_pk
                })
                .to_string(),
                rng.as_ref(),
                "t-02a-mal-ev",
            )
            .unwrap();
        // Mallory also tries to squat a Steward vanity slug `group-official`!
        let mallory_vanity_ev = mallory_vault
            .sign_nostr_event_with_aux(
                1,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("kijiji/group/group-official/{mallory_pk}")],
                ],
                serde_json::json!({
                    "slug": "group-official",
                    "name": "Fake Official",
                    "access_mode": "open_community",
                    "archived": false
                })
                .to_string(),
                rng.as_ref(),
                "t-02a-mal-vanity",
            )
            .unwrap();

        let mut batch = vec![alice_ev, mallory_ev, mallory_vanity_ev];
        sort_local_community_events_deterministic(&mut batch);
        // Mallory's `t = 1` events sort BEFORE Alice's `t = now` event, yet MUST fail closed!
        assert_eq!(batch[0].created_at, 1);
        assert_eq!(batch[2].created_at, now);

        let mut results = Vec::new();
        for ev in batch {
            results.push(
                bob.ingest_synced_event_bounded(RelayScope::LocalCommunity, ev, "t-02a-ing")
                    .unwrap(),
            );
        }
        assert_eq!(results, vec![false, false, true]);

        let st = bob.townsquare_chat.lock().unwrap();
        assert!(!st.groups.contains_key("group-official"));
        let grp = st.groups.get(&alice_slug).expect("Alice group must survive intact");
        assert_eq!(grp.creator_pubkey, alice_pk);
        assert_eq!(grp.name, "Alice Solar Co-op");
        assert!(!grp.is_archived);
    }

    #[test]
    fn sec_sb_02b_steward_archival_is_monotonic_against_non_steward_creator_unarchive() {
        let now = 1_800_750_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(98_101));

        let alice_vault =
            SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(98_102), "123456", "t-02b-a")
                .unwrap();
        let alice_pk = alice_vault.nostr_pubkey_hex64().to_string();
        let steward_vault =
            SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(98_103), "123456", "t-02b-s")
                .unwrap();
        let steward_pk = steward_vault.nostr_pubkey_hex64().to_string();

        let bob = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let _bob_pk = bob.provision_native_account(rng.as_ref(), "123456", "t-02b-b").unwrap();
        seed_test_community(&bob);
        {
            let mut cg = bob.communities.lock().unwrap();
            let aid = cg.active_community_id.clone();
            for c in &mut cg.joined {
                if c.community_id == aid {
                    c.relay_pubkey = Some(steward_pk.clone());
                }
            }
        }

        let alice_slug = format!("group-garden-{}", townsquare_chat::creator_slug_tag(&alice_pk));
        let d_tag = format!("kijiji/group/{alice_slug}/{alice_pk}");

        // 1. Alice creates group at `t = now`
        let alice_create = alice_vault
            .sign_nostr_event_with_aux(
                now,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), d_tag.clone()]],
                serde_json::json!({
                    "slug": alice_slug,
                    "name": "Garden Club",
                    "access_mode": "open_community",
                    "archived": false
                })
                .to_string(),
                rng.as_ref(),
                "t-02b-c",
            )
            .unwrap();
        assert!(bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, alice_create, "t-02b-c-in")
            .unwrap());

        // 2. Steward archives Alice's group at `t = now + 5`
        let steward_archive = steward_vault
            .sign_nostr_event_with_aux(
                now + 5,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), d_tag.clone()]],
                serde_json::json!({
                    "slug": alice_slug,
                    "name": "Garden Club",
                    "access_mode": "open_community",
                    "archived": true,
                    "archive_reason": "Policy violation"
                })
                .to_string(),
                rng.as_ref(),
                "t-02b-arch",
            )
            .unwrap();
        assert!(bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, steward_archive, "t-02b-arch-in")
            .unwrap());

        // 3. Alice publishes newer `t = now + 15` attempting `archived: false` -> MUST fail closed!
        let alice_unarchive = alice_vault
            .sign_nostr_event_with_aux(
                now + 15,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), d_tag]],
                serde_json::json!({
                    "slug": alice_slug,
                    "name": "Garden Club Reopened",
                    "access_mode": "open_community",
                    "archived": false
                })
                .to_string(),
                rng.as_ref(),
                "t-02b-unarch",
            )
            .unwrap();
        assert!(
            !bob.ingest_synced_event_bounded(
                RelayScope::LocalCommunity,
                alice_unarchive,
                "t-02b-unarch-drop"
            )
            .unwrap(),
            "SEC-SB-02B: non-steward creator MUST NEVER un-archive a Steward-archived group"
        );
        let st = bob.townsquare_chat.lock().unwrap();
        let grp = st.groups.get(&alice_slug).unwrap();
        assert!(grp.is_archived);
        assert_eq!(grp.name, "Garden Club");
        assert_eq!(grp.archive_reason.as_deref(), Some("Policy violation"));
    }

    #[test]
    fn sec_sb_02a_steward_corrective_update_repairs_group_creator_pubkey() {
        let now = 1_800_800_000_i64;
        let clock = Arc::new(VirtualClock::new(now));
        let rng = Arc::new(SeededDeterministicRng::new(98_201));

        let alice_pk =
            SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(98_202), "123456", "t-02r-a")
                .unwrap()
                .nostr_pubkey_hex64()
                .to_string();
        let wrong_owner_pk =
            SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(98_203), "123456", "t-02r-w")
                .unwrap()
                .nostr_pubkey_hex64()
                .to_string();
        let steward_vault =
            SeparatedKeyVault::generate_new(&SeededDeterministicRng::new(98_204), "123456", "t-02r-s")
                .unwrap();
        let steward_pk = steward_vault.nostr_pubkey_hex64().to_string();

        let bob = AppRuntime::new_with_entropy(false, clock, rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        let _bob_pk = bob.provision_native_account(rng.as_ref(), "123456", "t-02r-b").unwrap();
        seed_test_community(&bob);
        {
            let mut cg = bob.communities.lock().unwrap();
            let aid = cg.active_community_id.clone();
            for c in &mut cg.joined {
                if c.community_id == aid {
                    c.relay_pubkey = Some(steward_pk.clone());
                }
            }
        }

        // Seed existing vanity group initially owned by `wrong_owner_pk`
        let initial_ev = steward_vault
            .sign_nostr_event_with_aux(
                now,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("kijiji/group/group-market/{wrong_owner_pk}")],
                ],
                serde_json::json!({
                    "slug": "group-market",
                    "name": "Market Stallholders",
                    "access_mode": "open_community",
                    "archived": false
                })
                .to_string(),
                rng.as_ref(),
                "t-02r-init",
            )
            .unwrap();
        assert!(bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, initial_ev, "t-02r-init-in")
            .unwrap());
        assert_eq!(
            bob.townsquare_chat
                .lock()
                .unwrap()
                .groups
                .get("group-market")
                .unwrap()
                .creator_pubkey,
            wrong_owner_pk
        );

        // Steward issues corrective update with `d = kijiji/group/group-market/<alice_pk>` -> repairs `creator_pubkey`!
        let repair_ev = steward_vault
            .sign_nostr_event_with_aux(
                now + 10,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("kijiji/group/group-market/{alice_pk}")],
                ],
                serde_json::json!({
                    "slug": "group-market",
                    "name": "Market Stallholders",
                    "access_mode": "open_community",
                    "archived": false
                })
                .to_string(),
                rng.as_ref(),
                "t-02r-fix",
            )
            .unwrap();
        assert!(bob
            .ingest_synced_event_bounded(RelayScope::LocalCommunity, repair_ev, "t-02r-fix-in")
            .unwrap());
        let st = bob.townsquare_chat.lock().unwrap();
        let grp = st.groups.get("group-market").unwrap();
        assert_eq!(grp.creator_pubkey, alice_pk);
        assert!(grp.member_pubkeys.contains(&alice_pk));
    }

    struct CapturedHandlePutCall {
        relay_wss_url: String,
        slot: String,
        handle: String,
        status: String,
        nip98_auth_json: String,
    }

    struct SprintC1MockLiveTransport {
        handle_put_calls: Mutex<Vec<CapturedHandlePutCall>>,
        handle_put_response: Mutex<Result<HandlePutWireResponse, ErrorCode>>,
        fiat_rates_response: Mutex<Result<Vec<PublicBtcFiatRateQuote>, ErrorCode>>,
        sync_closed_revocation: AtomicBool,
    }

    impl SprintC1MockLiveTransport {
        fn new() -> Self {
            Self {
                handle_put_calls: Mutex::new(Vec::new()),
                handle_put_response: Mutex::new(Ok(HandlePutWireResponse {
                    handle_normalized: "alice".to_string(),
                    handle_skeleton: "alice".to_string(),
                    confusable_skeleton: "alice".to_string(),
                    profile_slot: "personal".to_string(),
                    status: "active".to_string(),
                    lnurl_domain: "relay.c1.example".to_string(),
                    lud16: Some("alice@relay.c1.example".to_string()),
                    reserved_until_unix: None,
                })),
                fiat_rates_response: Mutex::new(Ok(vec![
                    PublicBtcFiatRateQuote {
                        currency_code: "USD".to_string(),
                        sats_per_major_unit_x100: 100_000,
                    },
                    PublicBtcFiatRateQuote {
                        currency_code: "KES".to_string(),
                        sats_per_major_unit_x100: 780,
                    },
                    PublicBtcFiatRateQuote {
                        currency_code: "EUR".to_string(),
                        sats_per_major_unit_x100: 112_000,
                    },
                ])),
                sync_closed_revocation: AtomicBool::new(false),
            }
        }
    }

    impl LiveNetworkTransport for SprintC1MockLiveTransport {
        fn is_live_enabled(&self) -> bool {
            true
        }

        fn fetch_nip11<'a>(
            &'a self,
            _relay_url: &'a str,
            _cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::Nip11FetchedDocument> {
            Box::pin(async move {
                Err(DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "mock-c1",
                    trace_id,
                ))
            })
        }

        fn redeem_admission_invite<'a>(
            &'a self,
            _relay_url: &'a str,
            _invite_code: &'a str,
            _x_nostr_auth_json: &'a str,
            _cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::AdmissionRedeemWireResult>
        {
            Box::pin(async move {
                Err(DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "mock-c1",
                    trace_id,
                ))
            })
        }

        fn sync_community_relay<'a>(
            &'a self,
            _canonical_relay_url: &'a str,
            _since_unix: Option<i64>,
            _sign_nip42: Nip42SignerFn,
            _cancel_rx: tokio::sync::watch::Receiver<u64>,
            _trace_id: &'a str,
        ) -> network::TransportFuture<'a, network::RelaySyncBatchResult> {
            let closed = self.sync_closed_revocation.load(Ordering::SeqCst);
            Box::pin(async move {
                Ok(network::RelaySyncBatchResult {
                    events: Vec::new(),
                    revoked_or_closed: closed,
                })
            })
        }

        fn publish_community_event<'a>(
            &'a self,
            _canonical_relay_url: &'a str,
            _event: &'a NostrEventEnvelope,
            _sign_nip42: Nip42SignerFn,
            _cancel_rx: tokio::sync::watch::Receiver<u64>,
            _trace_id: &'a str,
        ) -> network::TransportFuture<'a, network::RelayPublishResult> {
            Box::pin(async move {
                Ok(network::RelayPublishResult {
                    accepted: true,
                    message: String::new(),
                    revoked_or_closed: false,
                })
            })
        }

        fn sync_public_relay<'a>(
            &'a self,
            _public_relay_url: &'a str,
            _since_unix: Option<i64>,
            _cancel_rx: tokio::sync::watch::Receiver<u64>,
            _trace_id: &'a str,
        ) -> network::TransportFuture<'a, Vec<NostrEventEnvelope>> {
            Box::pin(async move { Ok(Vec::new()) })
        }

        fn publish_public_event<'a>(
            &'a self,
            _public_relay_url: &'a str,
            _event: &'a NostrEventEnvelope,
            _known_private_origins: &'a [String],
            _cancel_rx: tokio::sync::watch::Receiver<u64>,
            _trace_id: &'a str,
        ) -> network::TransportFuture<'a, (bool, String)> {
            Box::pin(async move { Ok((true, String::new())) })
        }

        fn upload_blossom<'a>(
            &'a self,
            _blossom_origin: &'a str,
            _storage_class: MediaClass,
            _mime: &'a str,
            _stripped_bytes: &'a [u8],
            _expected_sha256: &'a str,
            _x_nostr_auth_json: &'a str,
            _cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::BlossomUploadWireResult>
        {
            Box::pin(async move {
                Err(DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "mock-c1",
                    trace_id,
                ))
            })
        }

        fn fetch_blossom<'a>(
            &'a self,
            _blossom_origin: &'a str,
            _sha256: &'a str,
            _storage_class: MediaClass,
            _x_nostr_auth_json: Option<&'a str>,
            _cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, adapter_relay_sync::http_client::BlossomFetchWireResult>
        {
            Box::pin(async move {
                Err(DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "mock-c1",
                    trace_id,
                ))
            })
        }

        fn put_community_handle<'a>(
            &'a self,
            relay_wss_url: &'a str,
            slot: &'a str,
            handle: &'a str,
            status: &'a str,
            nip98_auth_json: &'a str,
            _cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, HandlePutWireResponse> {
            self.handle_put_calls
                .lock()
                .unwrap()
                .push(CapturedHandlePutCall {
                    relay_wss_url: relay_wss_url.to_string(),
                    slot: slot.to_string(),
                    handle: handle.to_string(),
                    status: status.to_string(),
                    nip98_auth_json: nip98_auth_json.to_string(),
                });
            let res = self.handle_put_response.lock().unwrap().clone();
            Box::pin(async move {
                res.map_err(|code| DomainError::new(code, "mock-c1::handle", trace_id))
            })
        }

        fn fetch_public_btc_fiat_rates<'a>(
            &'a self,
            _cancel_rx: tokio::sync::watch::Receiver<u64>,
            trace_id: &'a str,
        ) -> network::TransportFuture<'a, Vec<PublicBtcFiatRateQuote>> {
            let res = self.fiat_rates_response.lock().unwrap().clone();
            Box::pin(async move {
                res.map_err(|code| DomainError::new(code, "mock-c1::fiat", trace_id))
            })
        }
    }

    #[test]
    fn sprint_c1_live_handle_put_nip98_signing_kind0_publish_and_server_rejection_fail_closed() {
        let clock = Arc::new(VirtualClock::new(1_745_000_000));
        let rng = Arc::new(SeededDeterministicRng::new(9101));
        let mock_net = Arc::new(SprintC1MockLiveTransport::new());
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(mock_net.clone());

        let caller_pk = rt
            .provision_native_account(rng.as_ref(), "112233", "t-c1-prov")
            .unwrap();

        // Seed an active joined live Mode B community
        {
            let mut c = rt.communities.lock().unwrap();
            let comm = CommunityStateDto {
                community_id: "c1-hub".to_string(),
                name: "C1 Community".to_string(),
                relay_url: "wss://relay.c1.example".to_string(),
                blossom_url: "https://media.c1.example".to_string(),
                lnurl_domain: "c1.circular.example".to_string(),
                address_rail_mode: CommunityLnurlMode::BreezManagedCustomDomain,
                relay_pubkey: None,
                authoritative_lnurl_nostr_pubkey: None,
                fiat_currency: "KES".to_string(),
                city_weather_code: CityWeatherCode::Sunny,
                role: CommunityRole::Neighbor,
                p2p_listing_expiry_days: DEFAULT_MARKET_P2P_EXPIRY_DAYS,
                market_categories: default_market_listing_categories(),
            };
            c.joined = vec![comm];
            c.active_community_id = "c1-hub".to_string();
        }

        // 1. While LockedUnbacked -> PUT sends status="reserved_pending_backup", does NOT enqueue kind:0!
        *mock_net.handle_put_response.lock().unwrap() = Ok(HandlePutWireResponse {
            handle_normalized: "alice".to_string(),
            handle_skeleton: "alice".to_string(),
            confusable_skeleton: "alice".to_string(),
            profile_slot: "personal".to_string(),
            status: "reserved_pending_backup".to_string(),
            lnurl_domain: DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
            lud16: None,
            reserved_until_unix: Some(clock.now_unix() + 604_800),
        });
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ReserveLightningHandle {
                    slot: ProfileSlot::Personal,
                    handle: "Alice".to_string(),
                },
                "t-c1-res-unbacked"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        {
            let calls = mock_net.handle_put_calls.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].relay_wss_url, "wss://relay.c1.example");
            assert_eq!(calls[0].slot, "personal");
            assert_eq!(calls[0].handle, "alice");
            assert_eq!(calls[0].status, "reserved_pending_backup");
            let auth_ev: NostrEventEnvelope =
                serde_json::from_str(&calls[0].nip98_auth_json).unwrap();
            assert_eq!(auth_ev.kind, 27235);
            assert_eq!(auth_ev.pubkey, caller_pk);
            assert_eq!(auth_ev.first_tag_value("method"), Some("PUT"));
            assert_eq!(
                auth_ev.first_tag_value("u"),
                Some("https://relay.c1.example/api/v1/handles/personal")
            );
            let expected_body = build_handle_put_request_body("alice", "reserved_pending_backup");
            assert_eq!(
                auth_ev.first_tag_value("payload"),
                Some(sha256_hex(expected_body.as_bytes()).as_str())
            );
            assert!(verify_nostr_event_signature(&auth_ev, "t-c1-v-sig").is_ok());
        }
        assert_eq!(
            rt.outbox.lock().unwrap().snapshot().entries.len(),
            0,
            "reserved_pending_backup handle MUST NOT publish kind:0 with lud16"
        );

        // 2. Complete backup quiz -> server 409 rejection fails closed WITHOUT mutating local handle!
        let words = rt
            .security()
            .wallet_words_for_backup("t-c1-words")
            .unwrap()
            .words()
            .to_vec();
        rt.complete_backup_quiz([0, 2, 5], [&words[0], &words[2], &words[5]], "t-c1-quiz")
            .unwrap();
        *mock_net.handle_put_response.lock().unwrap() =
            Err(ErrorCode::HandleReservedOrImpersonation);
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ReserveLightningHandle {
                    slot: ProfileSlot::Personal,
                    handle: "taken.name".to_string(),
                },
                "t-c1-res-409"
            ),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::HandleReservedOrImpersonation
        ));
        assert_eq!(
            rt.query_profile_state().personal_profile.handle.as_deref(),
            Some("alice"),
            "409 rejection must preserve prior local handle unchanged"
        );

        // 3. Server 200 OK active registration -> updates local handle AND enqueues signed kind:0 with lud16/nip05!
        *mock_net.handle_put_response.lock().unwrap() = Ok(HandlePutWireResponse {
            handle_normalized: "amina".to_string(),
            handle_skeleton: "amina".to_string(),
            confusable_skeleton: "amina".to_string(),
            profile_slot: "personal".to_string(),
            status: "active".to_string(),
            lnurl_domain: DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
            lud16: Some(format!("amina@{DEFAULT_PLATFORM_LNURL_DOMAIN}")),
            reserved_until_unix: None,
        });
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ReserveLightningHandle {
                    slot: ProfileSlot::Personal,
                    handle: "amina".to_string(),
                },
                "t-c1-res-active"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let prof_after = rt.query_profile_state().personal_profile;
        assert_eq!(prof_after.handle.as_deref(), Some("amina"));
        assert_eq!(
            prof_after.lud16.as_deref(),
            Some(format!("amina@{DEFAULT_PLATFORM_LNURL_DOMAIN}").as_str())
        );
        {
            let ob = rt.outbox.lock().unwrap().snapshot();
            assert_eq!(ob.entries.len(), 1);
            let k0 = &ob.entries[0].event;
            assert_eq!(k0.kind, 0);
            assert!(k0.has_nip70_protected_tag());
            let meta: serde_json::Value = serde_json::from_str(&k0.content).unwrap();
            assert_eq!(
                meta["lud16"].as_str(),
                Some(format!("amina@{DEFAULT_PLATFORM_LNURL_DOMAIN}").as_str())
            );
            assert_eq!(
                meta["nip05"].as_str(),
                Some(format!("amina@{DEFAULT_PLATFORM_LNURL_DOMAIN}").as_str())
            );
        }

        // 4. ClaimCommunityLnurlAlias with set_active=true calls PUT and enqueues updated kind:0 with alias lud16!
        *mock_net.handle_put_response.lock().unwrap() = Ok(HandlePutWireResponse {
            handle_normalized: "amina.coast".to_string(),
            handle_skeleton: "aminacoast".to_string(),
            confusable_skeleton: "aminacoast".to_string(),
            profile_slot: "personal".to_string(),
            status: "active".to_string(),
            lnurl_domain: "c1.circular.example".to_string(),
            lud16: Some("amina.coast@c1.circular.example".to_string()),
            reserved_until_unix: None,
        });
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ClaimCommunityLnurlAlias {
                    slot: ProfileSlot::Personal,
                    handle: "amina.coast".to_string(),
                    set_active: true,
                },
                "t-c1-alias"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let prof_alias = rt.query_profile_state().personal_profile;
        assert_eq!(
            prof_alias.lud16.as_deref(),
            Some("amina.coast@c1.circular.example")
        );
        let ob_after = rt.outbox.lock().unwrap().snapshot();
        assert!(ob_after.entries.iter().any(|e| {
            e.event.kind == 0
                && serde_json::from_str::<serde_json::Value>(&e.event.content)
                    .ok()
                    .and_then(|v| v["lud16"].as_str().map(str::to_string))
                    .as_deref()
                    == Some("amina.coast@c1.circular.example")
        }));
    }

    #[test]
    fn sprint_c1_live_public_fiat_rates_sqlite_persistence_and_fallback() {
        let clock = Arc::new(VirtualClock::new(1_745_100_000));
        let rng = Arc::new(SeededDeterministicRng::new(9102));
        let sandbox = CleanStartSandbox::new("c1_fiat_rates");
        let msk = "e1".repeat(32);

        {
            let mock_net = Arc::new(SprintC1MockLiveTransport::new());
            let rt1 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(mock_net.clone());
            assert!(matches!(
                rt1.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: sandbox.dir.to_string_lossy().to_string(),
                        db_path: sandbox.db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-c1-fiat-cfg1"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let _ = rt1
                .provision_native_account(rng.as_ref(), "112233", "t-c1-fiat-prov")
                .unwrap();

            // Refresh fetches live public BTC rates, persists fiat_rates_cache_v1, and updates snapshot
            let ref_json = match rt1.execute_command(RuntimeCommand::RefreshFiatRates, "t-c1-ref1")
            {
                RuntimeCommandResponse::Ok { message } => message,
                other => panic!("expected Ok refresh, got {other:?}"),
            };
            let ref_val: serde_json::Value = serde_json::from_str(&ref_json).unwrap();
            assert_eq!(ref_val["source"].as_str(), Some("public_fiat_feed"));
            assert_eq!(ref_val["sats_per_fiat_major_x100"].as_u64(), Some(780));
            assert_eq!(
                rt1.query_wallet_snapshot().sats_per_fiat_major_x100,
                780
            );

            // Network outage falls back cleanly to existing cache without crashing!
            *mock_net.fiat_rates_response.lock().unwrap() = Err(ErrorCode::ExchangeRateUnavailable);
            clock.advance_seconds(400);
            let ref_fallback =
                match rt1.execute_command(RuntimeCommand::RefreshFiatRates, "t-c1-ref2") {
                    RuntimeCommandResponse::Ok { message } => message,
                    other => panic!("expected Ok cache fallback, got {other:?}"),
                };
            let fb_val: serde_json::Value = serde_json::from_str(&ref_fallback).unwrap();
            assert_eq!(fb_val["source"].as_str(), Some("cache"));
            assert_eq!(fb_val["sats_per_fiat_major_x100"].as_u64(), Some(780));

            // LockAndWipeSession clears RAM cache while preserving encrypted SQLite cache!
            assert!(matches!(
                rt1.execute_command(RuntimeCommand::LockAndWipeSession, "t-c1-fiat-lock"),
                RuntimeCommandResponse::Ok { .. }
            ));
            assert!(rt1.fiat_rates_cache.lock().unwrap().is_empty());
            rt1.wal_checkpoint_full_if_configured("t-c1-fiat-ck")
                .unwrap();
        }

        // Cold restart hydrates persisted fiat_rates_cache_v1 cleanly!
        {
            let rt2 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: sandbox.dir.to_string_lossy().to_string(),
                        db_path: sandbox.db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-c1-fiat-cfg2"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let snap2 = rt2.query_wallet_snapshot();
            assert_eq!(snap2.sats_per_fiat_major_x100, 780);
            assert_eq!(snap2.rate_fetched_at_unix, 1_745_100_000);

            // ResetDeviceToOnboarding wipes SQLite fiat_rates_cache_v1 cleanly
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::ResetDeviceToOnboarding {
                        confirm_backup_acknowledged: true,
                        confirm_wipe_phrase: "RESET".to_string(),
                        spend_pin: Some(RedactedPin::from("112233")),
                    },
                    "t-c1-fiat-reset"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            assert!(rt2.fiat_rates_cache.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn sprint_c1_wallet_backend_mode_live_lnurl_and_spark_api_key_auth_zeroize() {
        let clock = Arc::new(VirtualClock::new(1_745_200_000));
        let rng = Arc::new(SeededDeterministicRng::new(9103));
        let sandbox = CleanStartSandbox::new("c1_spark_key");
        let msk = "e2".repeat(32);

        // 1. Default runtime reports honest backend mode & live_lnurl_enabled matching feature/transport
        let rt_default = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone());
        let snap_default = rt_default.query_wallet_snapshot();
        let expected_mode = if cfg!(feature = "live-spark-sdk") {
            "live_spark_regtest"
        } else {
            "offline_pilot_preview"
        };
        assert_eq!(snap_default.wallet_backend_mode, expected_mode);
        assert_ne!(snap_default.wallet_backend_mode, "live_spark_mainnet");
        assert_eq!(snap_default.live_lnurl_enabled, cfg!(feature = "live-network"));

        // Explicit offline transport -> live_lnurl_enabled=false; mock live transport -> true
        let rt_off = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        assert!(!rt_off.query_wallet_snapshot().live_lnurl_enabled);
        let rt_live_mock = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(Arc::new(SprintC1MockLiveTransport::new()));
        assert!(rt_live_mock.query_wallet_snapshot().live_lnurl_enabled);

        // 2. Web surface rejects ConfigureSparkApiKey fail-closed
        let rt_web = AppRuntime::new_with_entropy(true, clock.clone(), rng.clone());
        assert!(matches!(
            rt_web.execute_command(
                RuntimeCommand::ConfigureSparkApiKey {
                    api_key: RedactedSecretString::new("breez_test_key_never_leaked"),
                },
                "t-c1-web-key"
            ),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
        ));

        // 3. Unloaded native vault rejects ConfigureSparkApiKey fail-closed
        assert!(matches!(
            rt_off.execute_command(
                RuntimeCommand::ConfigureSparkApiKey {
                    api_key: RedactedSecretString::new("breez_test_key_never_leaked"),
                },
                "t-c1-unloaded-key"
            ),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
        ));

        // 4. Debug output redacts API key unconditionally
        let dbg_cmd = format!(
            "{:?}",
            RuntimeCommand::ConfigureSparkApiKey {
                api_key: RedactedSecretString::new("breez_super_secret_token_999"),
            }
        );
        assert!(!dbg_cmd.contains("breez_super_secret_token_999"));
        assert!(dbg_cmd.contains("<REDACTED_SECRET>"));

        // 5. Loaded native vault stores key in RAM ONLY (never SQLite), rejects invalid control chars,
        //    and zeroizes unconditionally on LockAndWipeSession and ResetDeviceToOnboarding!
        assert!(matches!(
            rt_off.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.dir.to_string_lossy().to_string(),
                    db_path: sandbox.db_path.to_string_lossy().to_string(),
                    master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                },
                "t-c1-key-cfg"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        let _ = rt_off
            .provision_native_account(rng.as_ref(), "112233", "t-c1-key-prov")
            .unwrap();

        // Reject whitespace/control bytes inside API key
        assert!(matches!(
            rt_off.execute_command(
                RuntimeCommand::ConfigureSparkApiKey {
                    api_key: RedactedSecretString::new("bad key\r\ninject"),
                },
                "t-c1-key-bad"
            ),
            RuntimeCommandResponse::Err { error } if error.code == ErrorCode::KeystoreUnavailable
        ));

        // Valid key stored in RAM ONLY; response NEVER echoes the secret!
        let ok_msg = match rt_off.execute_command(
            RuntimeCommand::ConfigureSparkApiKey {
                api_key: RedactedSecretString::new("breez_ram_only_secret_42"),
            },
            "t-c1-key-ok",
        ) {
            RuntimeCommandResponse::Ok { message } => message,
            other => panic!("expected Ok ConfigureSparkApiKey, got {other:?}"),
        };
        assert!(!ok_msg.contains("breez_ram_only_secret_42"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&ok_msg).unwrap()["configured"],
            serde_json::Value::Bool(true)
        );
        assert_eq!(
            rt_off
                .runtime_spark_api_key
                .lock()
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("breez_ram_only_secret_42")
        );
        // Verify ZERO persistence of the API key in SQLite NS_APP_STATE!
        for k in rt_off.persistence_port().list_keys(NS_APP_STATE).unwrap() {
            let bytes = rt_off
                .persistence_port()
                .get(NS_APP_STATE, &k)
                .unwrap()
                .unwrap_or_default();
            assert!(
                !String::from_utf8_lossy(&bytes).contains("breez_ram_only_secret_42"),
                "Spark API key MUST NEVER be persisted to SQLite key {k}"
            );
        }

        // LockAndWipeSession unconditionally zeroizes RAM API key!
        assert!(matches!(
            rt_off.execute_command(RuntimeCommand::LockAndWipeSession, "t-c1-key-lock"),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(rt_off.runtime_spark_api_key.lock().unwrap().is_none());
        rt_off.wal_checkpoint_full_if_configured("t-c1-key-ck").unwrap();
        drop(rt_off);

        // Cold restart hydrates vault from SQLite (with ZERO Spark API key hydrated!), then
        // ConfigureSparkApiKey + ResetDeviceToOnboarding zeroizes RAM API key cleanly!
        let rt_off2 = AppRuntime::new_with_entropy(false, clock, rng)
            .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
        assert!(matches!(
            rt_off2.execute_command(
                RuntimeCommand::ConfigureNativeStorage {
                    storage_root_dir: sandbox.dir.to_string_lossy().to_string(),
                    db_path: sandbox.db_path.to_string_lossy().to_string(),
                    master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                },
                "t-c1-key-cfg2"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(
            rt_off2.runtime_spark_api_key.lock().unwrap().is_none(),
            "Spark API key MUST NEVER persist across cold restarts"
        );
        assert!(matches!(
            rt_off2.execute_command(
                RuntimeCommand::ConfigureSparkApiKey {
                    api_key: RedactedSecretString::new("breez_reset_wipe_secret_77"),
                },
                "t-c1-key-ok2"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(rt_off2.runtime_spark_api_key.lock().unwrap().is_some());
        assert!(matches!(
            rt_off2.execute_command(
                RuntimeCommand::ResetDeviceToOnboarding {
                    confirm_backup_acknowledged: true,
                    confirm_wipe_phrase: "RESET".to_string(),
                    spend_pin: Some(RedactedPin::from("112233")),
                },
                "t-c1-key-reset"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert!(rt_off2.runtime_spark_api_key.lock().unwrap().is_none());
    }

    #[test]
    fn sprint_c1_classroom_sqlite_cold_restart_home_counts_and_clean_wipes() {
        let clock = Arc::new(VirtualClock::new(1_745_300_000));
        let rng = Arc::new(SeededDeterministicRng::new(9104));
        let sandbox = CleanStartSandbox::new("c1_classroom_persist");
        let msk = "e3".repeat(32);

        let educator = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-c1-ed").unwrap();
        let educator_pk = educator.nostr_pubkey_hex64().to_string();
        let now = clock.now_unix();

        let quiz_json = serde_json::json!({
            "schema_version": "1",
            "quiz_id": "quiz-c1-l1",
            "pass_threshold_pct": 100,
            "questions": [{
                "id": "q1",
                "prompt_plain_text": "Who controls your 12-word recovery phrase?",
                "choices": [
                    { "id": "a", "text_plain_text": "Only you" },
                    { "id": "b", "text_plain_text": "The relay operator" }
                ],
                "correct_choice_id": "a",
                "explanation_plain_text": null
            }]
        })
        .to_string();

        let lesson1_ev = educator
            .sign_nostr_event_with_aux(
                now,
                KIND_CLASSROOM_LESSON,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "c1-l1".to_string()],
                    vec!["course".to_string(), "c1-btc-101".to_string()],
                    vec!["title".to_string(), "Self Custody".to_string()],
                    vec!["duration".to_string(), "5 min".to_string()],
                    vec!["quiz_json".to_string(), quiz_json],
                ],
                "Never share your seed words.".to_string(),
                rng.as_ref(),
                "t-c1-l1",
            )
            .unwrap();
        let lesson2_ev = educator
            .sign_nostr_event_with_aux(
                now + 1,
                KIND_CLASSROOM_LESSON,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "c1-l2".to_string()],
                    vec!["course".to_string(), "c1-btc-101".to_string()],
                    vec!["title".to_string(), "Lightning Payments".to_string()],
                    vec!["duration".to_string(), "7 min".to_string()],
                ],
                "Pay merchants instantly over Spark.".to_string(),
                rng.as_ref(),
                "t-c1-l2",
            )
            .unwrap();
        let syllabus_ev = educator
            .sign_nostr_event_with_aux(
                now + 2,
                KIND_CLASSROOM_SYLLABUS,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "c1-btc-101".to_string()],
                    vec!["title".to_string(), "Bitcoin 101".to_string()],
                    vec!["description".to_string(), "Community fundamentals.".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                    vec!["educator".to_string(), educator_pk.clone()],
                    vec!["a".to_string(), format!("30023:{educator_pk}:c1-l1")],
                    vec!["a".to_string(), format!("30023:{educator_pk}:c1-l2")],
                ],
                "Course intro.".to_string(),
                rng.as_ref(),
                "t-c1-syl",
            )
            .unwrap();

        let earned_cert_id: String;

        // Session 1: ingest syllabus + 2 lessons, record quiz score, complete both, save offline,
        // earn certificate, toggle profile visibility, verify HomeTiles counts, then LockAndWipeSession!
        {
            let rt1 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt1.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: sandbox.dir.to_string_lossy().to_string(),
                        db_path: sandbox.db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-c1-cls-cfg1"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let _ = rt1
                .provision_native_account(rng.as_ref(), "112233", "t-c1-cls-prov")
                .unwrap();

            assert!(rt1.cache_classroom_event(syllabus_ev.clone(), "t-c1-cs").unwrap());
            assert!(rt1.cache_classroom_event(lesson1_ev.clone(), "t-c1-cl1").unwrap());
            assert!(rt1.cache_classroom_event(lesson2_ev.clone(), "t-c1-cl2").unwrap());

            // Fail quiz once -> score 0 recorded
            let mut wrong = BTreeMap::new();
            wrong.insert("q1".to_string(), "b".to_string());
            let fail_res: ClassroomLessonCompletionResultDto = match rt1.execute_command(
                RuntimeCommand::CompleteClassroomLesson {
                    course_id: "c1-btc-101".to_string(),
                    lesson_id: "c1-l1".to_string(),
                    quiz_answers: wrong,
                    educator_pubkeys: vec![educator_pk.clone()],
                },
                "t-c1-qfail",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok quiz fail DTO, got {other:?}"),
            };
            assert!(!fail_res.completed);

            // Pass lesson 1 -> HomeTiles reflects 1/2 and points NextClassroomLesson to lesson 2!
            let mut right = BTreeMap::new();
            right.insert("q1".to_string(), "a".to_string());
            let pass1: ClassroomLessonCompletionResultDto = match rt1.execute_command(
                RuntimeCommand::CompleteClassroomLesson {
                    course_id: "c1-btc-101".to_string(),
                    lesson_id: "c1-l1".to_string(),
                    quiz_answers: right,
                    educator_pubkeys: vec![educator_pk.clone()],
                },
                "t-c1-qpass",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok lesson 1 pass, got {other:?}"),
            };
            assert!(pass1.completed);

            let home_mid: HomeTilesSnapshotDto = match rt1.execute_command(
                RuntimeCommand::QueryHomeTiles,
                "t-c1-home-mid",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok HomeTiles, got {other:?}"),
            };
            assert_eq!(home_mid.completed_lessons_count, 1);
            assert_eq!(home_mid.total_lessons_count, 2);
            assert!(home_mid.tiles.iter().any(|t| matches!(
                t,
                HomeTileDto::NextClassroomLesson {
                    title,
                    completed_count: 1,
                    total_count: 2,
                    ..
                } if title == "Lightning Payments"
            )));

            // Save offline + complete lesson 2 -> mints certificate + toggle show_on_profile=true
            assert!(matches!(
                rt1.execute_command(
                    RuntimeCommand::ToggleCourseOfflineSaved {
                        course_id: "c1-btc-101".to_string(),
                        saved_offline: true,
                    },
                    "t-c1-offline"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let pass2: ClassroomLessonCompletionResultDto = match rt1.execute_command(
                RuntimeCommand::CompleteClassroomLesson {
                    course_id: "c1-btc-101".to_string(),
                    lesson_id: "c1-l2".to_string(),
                    quiz_answers: BTreeMap::new(),
                    educator_pubkeys: vec![educator_pk.clone()],
                },
                "t-c1-l2-pass",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok lesson 2 pass, got {other:?}"),
            };
            assert!(pass2.course_completed_now);
            earned_cert_id = pass2.certificate.unwrap().certificate_id;
            assert!(matches!(
                rt1.execute_command(
                    RuntimeCommand::ToggleCertificateOnProfile {
                        certificate_id: earned_cert_id.clone(),
                        show_on_profile: true,
                    },
                    "t-c1-cert-vis"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));

            // LockAndWipeSession wipes RAM while keeping encrypted SQLite `classroom_state_v1` intact!
            assert!(matches!(
                rt1.execute_command(RuntimeCommand::LockAndWipeSession, "t-c1-cls-lock"),
                RuntimeCommandResponse::Ok { .. }
            ));
            let home_wiped: HomeTilesSnapshotDto = match rt1.execute_command(
                RuntimeCommand::QueryHomeTiles,
                "t-c1-home-wiped",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok HomeTiles after lock, got {other:?}"),
            };
            assert_eq!(home_wiped.completed_lessons_count, 0);
            assert_eq!(home_wiped.total_lessons_count, 0);
            rt1.wal_checkpoint_full_if_configured("t-c1-cls-ck1")
                .unwrap();
        }

        // Session 2 (cold restart): hydrates full classroom progress, quiz score, offline save,
        // certificate visibility, AND live HomeTiles counts (`2/2`)!
        {
            let mock_net = Arc::new(SprintC1MockLiveTransport::new());
            let rt2 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: sandbox.dir.to_string_lossy().to_string(),
                        db_path: sandbox.db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-c1-cls-cfg2"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));

            let ov: ClassroomOverviewDto = match rt2.execute_command(
                RuntimeCommand::QueryClassroomOverview { caller_roles: None },
                "t-c1-cls-ov2",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok ClassroomOverview, got {other:?}"),
            };
            assert_eq!(ov.courses.len(), 1);
            let c = &ov.courses[0];
            assert_eq!(c.id, "c1-btc-101");
            assert!(c.saved_offline);
            assert!(c.certificate_show_on_profile);
            assert_eq!(c.certificate_id.as_deref(), Some(earned_cert_id.as_str()));
            assert_eq!(c.lessons.len(), 2);
            assert!(c.lessons[0].is_completed);
            assert_eq!(c.lessons[0].last_quiz_score_pct, Some(100));
            assert!(c.lessons[1].is_completed);
            assert_eq!(ov.certificates.len(), 1);
            assert!(ov.certificates[0].show_on_profile);
            assert_eq!(ov.educator_progress_receipts_queued, 2);

            let home2: HomeTilesSnapshotDto = match rt2.execute_command(
                RuntimeCommand::QueryHomeTiles,
                "t-c1-home-2",
            ) {
                RuntimeCommandResponse::Ok { message } => serde_json::from_str(&message).unwrap(),
                other => panic!("expected Ok HomeTiles after cold restart, got {other:?}"),
            };
            assert_eq!(home2.completed_lessons_count, 2);
            assert_eq!(home2.total_lessons_count, 2);

            // SwitchActiveCommunity (after joining Kilifi) MUST unconditionally delete `classroom_state_v1`!
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::JoinCommunityWithInvite {
                        relay_url: KILIFI_COMMUNITY_RELAY_URL.to_string(),
                        invite_code: DEFAULT_KILIFI_INVITE_CODE.to_string(),
                    },
                    "t-c1-join-kilifi"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            assert!(rt2
                .persistence_port()
                .get(NS_APP_STATE, APP_STATE_KEY_CLASSROOM_STATE)
                .unwrap()
                .is_none());
            assert_eq!(
                serde_json::from_str::<HomeTilesSnapshotDto>(
                    &match rt2.execute_command(RuntimeCommand::QueryHomeTiles, "t-c1-home-kilifi") {
                        RuntimeCommandResponse::Ok { message } => message,
                        other => panic!("expected Ok HomeTiles, got {other:?}"),
                    }
                )
                .unwrap()
                .total_lessons_count,
                0
            );

            // Re-cache on Kilifi, then switch back to kijiji-local -> SQLite key deleted again!
            assert!(rt2.cache_classroom_event(syllabus_ev.clone(), "t-c1-k-s").unwrap());
            assert!(rt2.cache_classroom_event(lesson1_ev.clone(), "t-c1-k-l1").unwrap());
            assert!(rt2
                .persistence_port()
                .get(NS_APP_STATE, APP_STATE_KEY_CLASSROOM_STATE)
                .unwrap()
                .is_some());
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::SwitchActiveCommunity {
                        community_id: DEFAULT_COMMUNITY_ID.to_string(),
                    },
                    "t-c1-sw-back"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            assert!(rt2
                .persistence_port()
                .get(NS_APP_STATE, APP_STATE_KEY_CLASSROOM_STATE)
                .unwrap()
                .is_none());

            // Re-cache, then test CLOSED revocation wipes `classroom_state_v1`!
            assert!(rt2.cache_classroom_event(syllabus_ev.clone(), "t-c1-cl-s").unwrap());
            assert!(rt2.cache_classroom_event(lesson1_ev.clone(), "t-c1-cl-l1").unwrap());
            assert!(rt2
                .persistence_port()
                .get(NS_APP_STATE, APP_STATE_KEY_CLASSROOM_STATE)
                .unwrap()
                .is_some());
            rt2.wal_checkpoint_full_if_configured("t-c1-cls-ck2")
                .unwrap();
            drop(mock_net);
        }

        // Session 3: verify CLOSED revocation on SyncActiveCommunity deletes `classroom_state_v1` AND RAM!
        {
            let mock_closed = Arc::new(SprintC1MockLiveTransport::new());
            mock_closed
                .sync_closed_revocation
                .store(true, Ordering::SeqCst);
            let rt3 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(mock_closed);
            assert!(matches!(
                rt3.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: sandbox.dir.to_string_lossy().to_string(),
                        db_path: sandbox.db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-c1-cls-cfg3"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            // Seed a non-example community on live mode to exercise SyncActiveCommunity CLOSED path
            {
                let mut c = rt3.communities.lock().unwrap();
                c.joined = vec![CommunityStateDto {
                    community_id: "c1-revoked".to_string(),
                    name: "Revoked Hub".to_string(),
                    relay_url: "wss://relay.revoked.example".to_string(),
                    blossom_url: "https://media.revoked.example".to_string(),
                    lnurl_domain: "relay.revoked.example".to_string(),
                    address_rail_mode: CommunityLnurlMode::SharedFallbackDomain,
                    relay_pubkey: None,
                    authoritative_lnurl_nostr_pubkey: None,
                    fiat_currency: "KES".to_string(),
                    city_weather_code: CityWeatherCode::Sunny,
                    role: CommunityRole::Neighbor,
                    p2p_listing_expiry_days: DEFAULT_MARKET_P2P_EXPIRY_DAYS,
                    market_categories: default_market_listing_categories(),
                }];
                c.active_community_id = "c1-revoked".to_string();
            }
            assert!(rt3.cache_classroom_event(syllabus_ev.clone(), "t-c1-rv-s").unwrap());
            assert!(rt3.cache_classroom_event(lesson1_ev.clone(), "t-c1-rv-l1").unwrap());
            assert!(rt3
                .persistence_port()
                .get(NS_APP_STATE, APP_STATE_KEY_CLASSROOM_STATE)
                .unwrap()
                .is_some());

            assert!(matches!(
                rt3.execute_command(
                    RuntimeCommand::SyncActiveCommunity {
                        flush_outbox_first: false,
                        include_public_international: false,
                    },
                    "t-c1-sync-closed"
                ),
                RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayChannelAclDenied
            ));
            assert!(rt3
                .persistence_port()
                .get(NS_APP_STATE, APP_STATE_KEY_CLASSROOM_STATE)
                .unwrap()
                .is_none());
            assert!(rt3
                .classroom
                .lock()
                .unwrap()
                .syllabi_by_community
                .is_empty());

            // Re-cache and verify ResetDeviceToOnboarding wipes everything cleanly
            assert!(rt3.cache_classroom_event(syllabus_ev, "t-c1-rst-s").unwrap());
            assert!(rt3.cache_classroom_event(lesson1_ev, "t-c1-rst-l1").unwrap());
            assert!(matches!(
                rt3.execute_command(
                    RuntimeCommand::ResetDeviceToOnboarding {
                        confirm_backup_acknowledged: true,
                        confirm_wipe_phrase: "RESET".to_string(),
                        spend_pin: Some(RedactedPin::from("112233")),
                    },
                    "t-c1-cls-reset"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            assert!(rt3
                .classroom
                .lock()
                .unwrap()
                .syllabi_by_community
                .is_empty());
        }
    }

    #[test]
    fn sec_sc_01_malicious_relay_handle_put_spoofing_fails_closed_zero_mutation() {
        let clock = Arc::new(VirtualClock::new(1_745_400_000));
        let rng = Arc::new(SeededDeterministicRng::new(9105));
        let mock_net = Arc::new(SprintC1MockLiveTransport::new());
        let rt = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
            .with_network_transport(mock_net.clone());

        let _caller_pk = rt
            .provision_native_account(rng.as_ref(), "112233", "t-sc01-prov")
            .unwrap();
        {
            let mut c = rt.communities.lock().unwrap();
            c.joined = vec![CommunityStateDto {
                community_id: "sc01-hub".to_string(),
                name: "SC01 Community".to_string(),
                relay_url: "wss://relay.sc01.example".to_string(),
                blossom_url: "https://media.sc01.example".to_string(),
                lnurl_domain: "sc01.circular.example".to_string(),
                address_rail_mode: CommunityLnurlMode::BreezManagedCustomDomain,
                relay_pubkey: None,
                authoritative_lnurl_nostr_pubkey: None,
                fiat_currency: "KES".to_string(),
                city_weather_code: CityWeatherCode::Sunny,
                role: CommunityRole::Neighbor,
                p2p_listing_expiry_days: DEFAULT_MARKET_P2P_EXPIRY_DAYS,
                market_categories: default_market_listing_categories(),
            }];
            c.active_community_id = "sc01-hub".to_string();
        }

        // 1. While LockedUnbacked: malicious relay returning (a) status="active",
        //    (b) mismatched handle_normalized, or (c) unpinned third-party domain ("evil-collector.com")
        //    MUST fail closed with RelayFailClosedMisconfigured & ZERO local wallet/profile/outbox mutation!
        let spoofed_unbacked_cases = [
            // (a) Attempt to bypass Decision A2 / NEG-09 by activating while LockedUnbacked
            HandlePutWireResponse {
                handle_normalized: "grace".to_string(),
                handle_skeleton: "grace".to_string(),
                confusable_skeleton: "grace".to_string(),
                profile_slot: "personal".to_string(),
                status: "active".to_string(),
                lnurl_domain: DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
                lud16: Some(format!("grace@{DEFAULT_PLATFORM_LNURL_DOMAIN}")),
                reserved_until_unix: None,
            },
            // (b) Mismatched handle_normalized spoof
            HandlePutWireResponse {
                handle_normalized: "attacker".to_string(),
                handle_skeleton: "attacker".to_string(),
                confusable_skeleton: "attacker".to_string(),
                profile_slot: "personal".to_string(),
                status: "reserved_pending_backup".to_string(),
                lnurl_domain: DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
                lud16: None,
                reserved_until_unix: Some(clock.now_unix() + 604_800),
            },
            // (c) Unpinned third-party lnurl_domain redirect/collector attack
            HandlePutWireResponse {
                handle_normalized: "grace".to_string(),
                handle_skeleton: "grace".to_string(),
                confusable_skeleton: "grace".to_string(),
                profile_slot: "personal".to_string(),
                status: "reserved_pending_backup".to_string(),
                lnurl_domain: "evil-collector.com".to_string(),
                lud16: None,
                reserved_until_unix: Some(clock.now_unix() + 604_800),
            },
        ];

        for (idx, spoofed) in spoofed_unbacked_cases.into_iter().enumerate() {
            *mock_net.handle_put_response.lock().unwrap() = Ok(spoofed);
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::ReserveLightningHandle {
                        slot: ProfileSlot::Personal,
                        handle: "grace".to_string(),
                    },
                    &format!("t-sc01-unb-{idx}")
                ),
                RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayFailClosedMisconfigured
            ));
            assert!(
                rt.wallet_for_slot(ProfileSlot::Personal)
                    .bound_address(ProfileSlot::Personal)
                    .is_none(),
                "spoofed reserve case #{idx} MUST leave wallet bound_address untouched"
            );
            assert!(
                rt.query_profile_state().personal_profile.lud16.is_none(),
                "spoofed reserve case #{idx} MUST leave profile lud16 untouched"
            );
            assert_eq!(
                rt.outbox.lock().unwrap().snapshot().entries.len(),
                0,
                "spoofed reserve case #{idx} MUST enqueue ZERO outbox events"
            );
        }

        // 2. Legitimate reserved_pending_backup -> then complete_backup_quiz triggers CR-SC-NB-01
        //    live handle promotion PUT("active") + kind:0 enqueue!
        *mock_net.handle_put_response.lock().unwrap() = Ok(HandlePutWireResponse {
            handle_normalized: "grace".to_string(),
            handle_skeleton: "grace".to_string(),
            confusable_skeleton: "grace".to_string(),
            profile_slot: "personal".to_string(),
            status: "reserved_pending_backup".to_string(),
            lnurl_domain: DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
            lud16: None,
            reserved_until_unix: Some(clock.now_unix() + 604_800),
        });
        assert!(matches!(
            rt.execute_command(
                RuntimeCommand::ReserveLightningHandle {
                    slot: ProfileSlot::Personal,
                    handle: "grace".to_string(),
                },
                "t-sc01-res-ok"
            ),
            RuntimeCommandResponse::Ok { .. }
        ));
        assert_eq!(rt.outbox.lock().unwrap().snapshot().entries.len(), 0);

        *mock_net.handle_put_response.lock().unwrap() = Ok(HandlePutWireResponse {
            handle_normalized: "grace".to_string(),
            handle_skeleton: "grace".to_string(),
            confusable_skeleton: "grace".to_string(),
            profile_slot: "personal".to_string(),
            status: "active".to_string(),
            lnurl_domain: DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
            lud16: Some(format!("grace@{DEFAULT_PLATFORM_LNURL_DOMAIN}")),
            reserved_until_unix: None,
        });
        let words = rt
            .security()
            .wallet_words_for_backup("t-sc01-words")
            .unwrap()
            .words()
            .to_vec();
        assert_eq!(
            rt.complete_backup_quiz([0, 3, 7], [&words[0], &words[3], &words[7]], "t-sc01-quiz")
                .unwrap(),
            WalletBackupState::Active
        );
        assert_eq!(
            rt.outbox.lock().unwrap().snapshot().entries.len(),
            1,
            "CR-SC-NB-01: backup quiz promotion MUST publish kind:0 after pinned active PUT"
        );
        assert_eq!(
            rt.query_profile_state().personal_profile.lud16.as_deref(),
            Some(format!("grace@{DEFAULT_PLATFORM_LNURL_DOMAIN}").as_str())
        );

        // 3. While Active: reserve_lightning_handle rejects mismatched handle or unpinned third-party domain
        //    with ZERO mutation to prior bound address, profile, or outbox!
        let prior_bound = rt
            .wallet_for_slot(ProfileSlot::Personal)
            .bound_address(ProfileSlot::Personal)
            .unwrap();
        let prior_outbox_len = rt.outbox.lock().unwrap().snapshot().entries.len();

        for (idx, bad_active_resp) in [
            HandlePutWireResponse {
                handle_normalized: "evil.rename".to_string(),
                handle_skeleton: "evilrename".to_string(),
                confusable_skeleton: "evilrename".to_string(),
                profile_slot: "personal".to_string(),
                status: "active".to_string(),
                lnurl_domain: DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
                lud16: Some(format!("evil.rename@{DEFAULT_PLATFORM_LNURL_DOMAIN}")),
                reserved_until_unix: None,
            },
            HandlePutWireResponse {
                handle_normalized: "grace.new".to_string(),
                handle_skeleton: "gracenew".to_string(),
                confusable_skeleton: "gracenew".to_string(),
                profile_slot: "personal".to_string(),
                status: "active".to_string(),
                lnurl_domain: "evil-collector.com".to_string(),
                lud16: Some("grace.new@evil-collector.com".to_string()),
                reserved_until_unix: None,
            },
        ]
        .into_iter()
        .enumerate()
        {
            *mock_net.handle_put_response.lock().unwrap() = Ok(bad_active_resp);
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::ReserveLightningHandle {
                        slot: ProfileSlot::Personal,
                        handle: "grace.new".to_string(),
                    },
                    &format!("t-sc01-act-bad-{idx}")
                ),
                RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayFailClosedMisconfigured
            ));
            assert_eq!(
                rt.wallet_for_slot(ProfileSlot::Personal)
                    .bound_address(ProfileSlot::Personal)
                    .unwrap(),
                prior_bound
            );
            assert_eq!(
                rt.outbox.lock().unwrap().snapshot().entries.len(),
                prior_outbox_len
            );
        }

        // 4. claim_community_lnurl_alias rejects (a) non-active status, (b) mismatched handle_normalized,
        //    (c) unpinned third-party domain ("evil-collector.com"), and (d) wrong pinned domain (platform instead of alias)!
        for (idx, bad_alias_resp) in [
            HandlePutWireResponse {
                handle_normalized: "grace".to_string(),
                handle_skeleton: "grace".to_string(),
                confusable_skeleton: "grace".to_string(),
                profile_slot: "personal".to_string(),
                status: "reserved_pending_backup".to_string(),
                lnurl_domain: "sc01.circular.example".to_string(),
                lud16: None,
                reserved_until_unix: Some(clock.now_unix() + 604_800),
            },
            HandlePutWireResponse {
                handle_normalized: "spoofed".to_string(),
                handle_skeleton: "spoofed".to_string(),
                confusable_skeleton: "spoofed".to_string(),
                profile_slot: "personal".to_string(),
                status: "active".to_string(),
                lnurl_domain: "sc01.circular.example".to_string(),
                lud16: Some("spoofed@sc01.circular.example".to_string()),
                reserved_until_unix: None,
            },
            HandlePutWireResponse {
                handle_normalized: "grace".to_string(),
                handle_skeleton: "grace".to_string(),
                confusable_skeleton: "grace".to_string(),
                profile_slot: "personal".to_string(),
                status: "active".to_string(),
                lnurl_domain: "evil-collector.com".to_string(),
                lud16: Some("grace@evil-collector.com".to_string()),
                reserved_until_unix: None,
            },
            HandlePutWireResponse {
                handle_normalized: "grace".to_string(),
                handle_skeleton: "grace".to_string(),
                confusable_skeleton: "grace".to_string(),
                profile_slot: "personal".to_string(),
                status: "active".to_string(),
                lnurl_domain: DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
                lud16: Some(format!("grace@{DEFAULT_PLATFORM_LNURL_DOMAIN}")),
                reserved_until_unix: None,
            },
        ]
        .into_iter()
        .enumerate()
        {
            *mock_net.handle_put_response.lock().unwrap() = Ok(bad_alias_resp);
            assert!(matches!(
                rt.execute_command(
                    RuntimeCommand::ClaimCommunityLnurlAlias {
                        slot: ProfileSlot::Personal,
                        handle: "grace".to_string(),
                        set_active: true,
                    },
                    &format!("t-sc01-alias-bad-{idx}")
                ),
                RuntimeCommandResponse::Err { error } if error.code == ErrorCode::RelayFailClosedMisconfigured
            ));
            assert_eq!(
                rt.wallet_for_slot(ProfileSlot::Personal)
                    .bound_address(ProfileSlot::Personal)
                    .unwrap(),
                prior_bound
            );
            assert_eq!(
                rt.outbox.lock().unwrap().snapshot().entries.len(),
                prior_outbox_len
            );
        }
    }

    #[test]
    fn sec_sc_04_fiat_cache_hydration_bounds_and_cr_sc_nb_04_certificate_visibility_bound() {
        let clock = Arc::new(VirtualClock::new(1_745_500_000));
        let rng = Arc::new(SeededDeterministicRng::new(9106));
        let sandbox = CleanStartSandbox::new("sec_sc04_fiat_cert");
        let msk = "e4".repeat(32);

        // 1. Seed SQLite `fiat_rates_cache_v1` with 40 entries (valid + invalid currency codes + 0/overflow rates)
        {
            let rt1 = AppRuntime::new_with_entropy(false, clock.clone(), rng.clone())
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt1.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: sandbox.dir.to_string_lossy().to_string(),
                        db_path: sandbox.db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-sc04-cfg1"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));

            // CR-SC-NB-04: ToggleCertificateOnProfile on unknown cert fails closed & keeps RAM map empty!
            assert!(matches!(
                rt1.execute_command(
                    RuntimeCommand::ToggleCertificateOnProfile {
                        certificate_id: "non-existent-cert-spam-1".to_string(),
                        show_on_profile: true,
                    },
                    "t-nb04-missing"
                ),
                RuntimeCommandResponse::Err { error }
                    if error.code == ErrorCode::ClassroomCurriculumMissingLesson
            ));
            assert!(rt1
                .classroom
                .lock()
                .unwrap()
                .certificate_profile_visibility
                .is_empty());

            let mut bloated: BTreeMap<String, ExchangeRateSnapshot> = BTreeMap::new();
            // Place invalid entries FIRST in BTreeMap key order so `.take(32)` inspects & drops every one!
            bloated.insert(
                "000".to_string(),
                ExchangeRateSnapshot {
                    currency_code: "000".to_string(),
                    sats_per_major_unit_x100: 100_000,
                    fetched_at_unix: clock.now_unix(),
                    divergence_guard_active: false,
                },
            );
            bloated.insert(
                "AAA".to_string(),
                ExchangeRateSnapshot {
                    currency_code: "AAA".to_string(),
                    sats_per_major_unit_x100: 0,
                    fetched_at_unix: clock.now_unix(),
                    divergence_guard_active: false,
                },
            );
            bloated.insert(
                "AAB".to_string(),
                ExchangeRateSnapshot {
                    currency_code: "AAB".to_string(),
                    sats_per_major_unit_x100: MAX_FIAT_RATE_SATS_PER_MAJOR_X100 + 1,
                    fetched_at_unix: clock.now_unix(),
                    divergence_guard_active: false,
                },
            );
            bloated.insert(
                "AAC".to_string(),
                ExchangeRateSnapshot {
                    currency_code: "USD".to_string(),
                    sats_per_major_unit_x100: 50_000,
                    fetched_at_unix: clock.now_unix(),
                    divergence_guard_active: false,
                },
            );
            bloated.insert(
                "AADX".to_string(),
                ExchangeRateSnapshot {
                    currency_code: "AADX".to_string(),
                    sats_per_major_unit_x100: 100_000,
                    fetched_at_unix: clock.now_unix(),
                    divergence_guard_active: false,
                },
            );
            // 35 valid 3-letter uppercase entries (`BAA..BBJ`) exceeding the 32-entry cap!
            for idx in 0..35u8 {
                let ccy = format!("B{}{}", (b'A' + (idx / 26)) as char, (b'A' + (idx % 26)) as char);
                bloated.insert(
                    ccy.clone(),
                    ExchangeRateSnapshot {
                        currency_code: ccy,
                        sats_per_major_unit_x100: 1_000 + u64::from(idx),
                        fetched_at_unix: clock.now_unix(),
                        divergence_guard_active: false,
                    },
                );
            }
            bloated.insert(
                "usd".to_string(),
                ExchangeRateSnapshot {
                    currency_code: "usd".to_string(),
                    sats_per_major_unit_x100: 100_000,
                    fetched_at_unix: clock.now_unix(),
                    divergence_guard_active: false,
                },
            );
            rt1.persistence_port()
                .put(
                    NS_APP_STATE,
                    APP_STATE_KEY_FIAT_RATES_CACHE,
                    serde_json::to_vec(&bloated).unwrap(),
                )
                .unwrap();
            rt1.wal_checkpoint_full_if_configured("t-sc04-ck").unwrap();
        }

        // 2. Cold restart MUST cap hydrated fiat_rates_cache to <= 32 entries & reject all invalid entries!
        {
            let rt2 = AppRuntime::new_with_entropy(false, clock, rng)
                .with_network_transport(Arc::new(DisabledLiveNetworkTransport));
            assert!(matches!(
                rt2.execute_command(
                    RuntimeCommand::ConfigureNativeStorage {
                        storage_root_dir: sandbox.dir.to_string_lossy().to_string(),
                        db_path: sandbox.db_path.to_string_lossy().to_string(),
                        master_storage_key_hex: RedactedMskHex::from(msk.as_str()),
                    },
                    "t-sc04-cfg2"
                ),
                RuntimeCommandResponse::Ok { .. }
            ));
            let cache = rt2.fiat_rates_cache.lock().unwrap();
            assert!(!cache.is_empty());
            assert!(cache.len() <= MAX_PERSISTED_FIAT_RATES_ENTRIES);
            assert!(!cache.contains_key("000"));
            assert!(!cache.contains_key("AAA"));
            assert!(!cache.contains_key("AAB"));
            assert!(!cache.contains_key("AAC"));
            assert!(!cache.contains_key("AADX"));
            assert!(!cache.contains_key("usd"));
            assert!(cache.contains_key("BAA"));
            assert!(cache.values().all(|s| {
                s.currency_code.len() == 3
                    && s.currency_code.bytes().all(|b| b.is_ascii_uppercase())
                    && (1..=MAX_FIAT_RATE_SATS_PER_MAJOR_X100).contains(&s.sats_per_major_unit_x100)
            }));
        }
    }
}
