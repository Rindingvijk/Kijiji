//! Tier-1 Single Application Runtime & Future `flutter_rust_bridge` v2 FFI Entrypoint (`crates/app-runtime/src/lib.rs`).
//!
//! Injects `Arc<dyn ClockPort>` strictly inside the runtime (`SEC-P4S1-03`) so untrusted UI/FFI
//! callers can NEVER spoof Spend PIN or rate-freshness timestamps.

pub mod ffi_cabi;
pub mod queries;
pub mod security;

pub use adapter_merchant_delegation::ActiveDelegationSnapshot;
use adapter_admission::AdmissionAdapter;
use adapter_merchant_delegation::{MerchantDelegationAdapter, MerchantOperation};
#[cfg(feature = "test-ffi-harness")]
use adapter_wallet_spark::SparkSettlementMode;
use adapter_wallet_spark::{BoundLightningAddressRecord, SparkWalletAdapter};
use core_custody::NIP49_MIN_EXPORT_LOG_N;
use core_ports::{
    AdmissionPort, ClockPort, EntropyPort, MerchantDelegationPort, PaymentReceipt,
    WalletPaymentPort,
};
use core_protocol_engine::{
    commerce::validate_market_listing_30402,
    directory_and_gps::enforce_zero_gps_on_event,
    handles_and_profiles::{is_canonical_hex64, validate_profile_metadata},
    moderation_and_blossom::assert_reporter_blind_wire_json,
    nip42::canonicalize_wss_relay_url,
};
use core_types::{
    CommunityLnurlMode, CommunityRole, DomainError, ErrorCode, LightningAddressState,
    NostrEventEnvelope, NostrProfileMetadata, ProfileSlot, RelayScope, ReportCategory,
    WalletBackupState, DEFAULT_FALLBACK_LNURL_DOMAIN, MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS,
    WALLET_BACKUP_QUIZ_WORDS,
};
use k256::schnorr::SigningKey;
use queries::{
    build_home_snapshot, build_wallet_snapshot, CityWeatherCode, CommunityStateDto,
    HomeSnapshotDto, MarketListingDto, PrivateDmRecordDto, ProfileSlotSnapshotDto,
    ProfileStateSnapshotDto, WalletSnapshotDto,
};
use security::{RuntimeSecurityBoundary, RuntimeWebAuthMode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const DEFAULT_COMMUNITY_ID: &str = "kimbo-ruiru";
const DEFAULT_COMMUNITY_NAME: &str = "Bitcoin Babies · Kimbo, Ruiru";
const DEFAULT_COMMUNITY_RELAY_URL: &str = "wss://kimbo.bitcoinbabies.org";
const DEFAULT_COMMUNITY_BLOSSOM_URL: &str = "https://media.kimbo.bitcoinbabies.org";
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
pub const DEMO_KILIFI_INVITE_CODE: &str = "KIMBO-KILIFI-2026";

const DEFAULT_FIAT_CURRENCY: &str = "KES";
const DEFAULT_SATS_PER_FIAT_MAJOR_X100: u64 = 1_000;
const MAX_TOWNSQUARE_POST_BYTES: usize = 4_096;
const MAX_PRIVATE_DM_BYTES: usize = 4_096;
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
        #[serde(default)]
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
                slot, price_sats, ..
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
                .finish(),
            Self::PublishProfileMetadata { slot, .. } => f
                .debug_struct("PublishProfileMetadata")
                .field("slot", slot)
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

struct CommunityRegistryState {
    active_community_id: String,
    joined: Vec<CommunityStateDto>,
    catalog_by_relay: BTreeMap<String, CommunityStateDto>,
}

impl CommunityRegistryState {
    fn seeded() -> Self {
        let kimbo = CommunityStateDto {
            community_id: DEFAULT_COMMUNITY_ID.to_string(),
            name: DEFAULT_COMMUNITY_NAME.to_string(),
            relay_url: DEFAULT_COMMUNITY_RELAY_URL.to_string(),
            blossom_url: DEFAULT_COMMUNITY_BLOSSOM_URL.to_string(),
            lnurl_domain: DEFAULT_FALLBACK_LNURL_DOMAIN.to_string(),
            address_rail_mode: CommunityLnurlMode::SharedFallbackDomain,
            fiat_currency: DEFAULT_FIAT_CURRENCY.to_string(),
            city_weather_code: CityWeatherCode::Rainy,
            role: CommunityRole::Neighbor,
        };
        let kilifi = CommunityStateDto {
            community_id: KILIFI_COMMUNITY_ID.to_string(),
            name: KILIFI_COMMUNITY_NAME.to_string(),
            relay_url: KILIFI_COMMUNITY_RELAY_URL.to_string(),
            blossom_url: KILIFI_COMMUNITY_BLOSSOM_URL.to_string(),
            lnurl_domain: KILIFI_COMMUNITY_LNURL_DOMAIN.to_string(),
            address_rail_mode: CommunityLnurlMode::BreezManagedCustomDomain,
            fiat_currency: DEFAULT_FIAT_CURRENCY.to_string(),
            city_weather_code: CityWeatherCode::Sunny,
            role: CommunityRole::Neighbor,
        };
        let mut catalog_by_relay = BTreeMap::new();
        catalog_by_relay.insert(kimbo.relay_url.clone(), kimbo.clone());
        catalog_by_relay.insert(kilifi.relay_url.clone(), kilifi);
        Self {
            active_community_id: DEFAULT_COMMUNITY_ID.to_string(),
            joined: vec![kimbo],
            catalog_by_relay,
        }
    }

    fn active(&self) -> CommunityStateDto {
        self.joined
            .iter()
            .find(|c| c.community_id == self.active_community_id)
            .cloned()
            .or_else(|| self.joined.first().cloned())
            .unwrap_or_else(|| CommunityStateDto {
                community_id: DEFAULT_COMMUNITY_ID.to_string(),
                name: DEFAULT_COMMUNITY_NAME.to_string(),
                relay_url: DEFAULT_COMMUNITY_RELAY_URL.to_string(),
                blossom_url: DEFAULT_COMMUNITY_BLOSSOM_URL.to_string(),
                lnurl_domain: DEFAULT_FALLBACK_LNURL_DOMAIN.to_string(),
                address_rail_mode: CommunityLnurlMode::SharedFallbackDomain,
                fiat_currency: DEFAULT_FIAT_CURRENCY.to_string(),
                city_weather_code: CityWeatherCode::Rainy,
                role: CommunityRole::Neighbor,
            })
    }
}

#[derive(Default)]
struct VolatileProfileStore {
    by_slot: BTreeMap<ProfileSlot, (NostrProfileMetadata, Option<NostrEventEnvelope>)>,
}

/// Single runtime entrypoint instantiated by Flutter (Mobile/Desktop/Web) and headless parity tests.
pub struct AppRuntime {
    security: RuntimeSecurityBoundary,
    wallet: SparkWalletAdapter,
    shop_wallet: SparkWalletAdapter,
    admission: AdmissionAdapter,
    merchant_delegation: MerchantDelegationAdapter,
    townsquare_feed: Mutex<Vec<(RelayScope, NostrEventEnvelope)>>,
    market_listings: Mutex<Vec<MarketListingDto>>,
    communities: Mutex<CommunityRegistryState>,
    profiles: Mutex<VolatileProfileStore>,
    private_dms: Mutex<Vec<PrivateDmRecordDto>>,
    entropy: Arc<dyn EntropyPort>,
    rate_fetched_at_unix: i64,
}

impl Drop for AppRuntime {
    fn drop(&mut self) {
        self.wipe_all_volatile_state();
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
        let admission = AdmissionAdapter::new(entropy.clone());
        let _ = admission.register_community_metadata(
            DEFAULT_COMMUNITY_RELAY_URL,
            vec![],
            vec!["general".to_string(), "announcements".to_string()],
            "seed-kimbo",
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

        Self {
            security: RuntimeSecurityBoundary::new(is_web_surface, clock),
            wallet: SparkWalletAdapter::new(0),
            shop_wallet: SparkWalletAdapter::new(0),
            admission,
            merchant_delegation: MerchantDelegationAdapter::new(entropy.clone()),
            townsquare_feed: Mutex::new(Vec::new()),
            market_listings: Mutex::new(Vec::new()),
            communities: Mutex::new(CommunityRegistryState::seeded()),
            profiles: Mutex::new(VolatileProfileStore::default()),
            private_dms: Mutex::new(Vec::new()),
            entropy,
            rate_fetched_at_unix,
        }
    }

    /// Zeroizes and wipes ALL volatile vaults, wallets, admission caches, delegations, feeds,
    /// profiles, and private DMs (poisoned-lock safe — `SEC-P4S5-05`).
    pub fn wipe_all_volatile_state(&self) {
        self.security.lock_and_wipe_session();
        self.wallet.wipe_session_state();
        self.shop_wallet.wipe_session_state();
        self.admission.wipe_session_state();
        self.merchant_delegation.wipe_session_state();
        self.wipe_townsquare_feed();
        self.wipe_market_listings();
        self.wipe_profiles_and_dms();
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
        let mut dm_guard = self
            .private_dms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for dm in dm_guard.iter_mut() {
            dm.id.zeroize();
            dm.sender_pubkey.zeroize();
            dm.recipient_pubkey.zeroize();
            dm.content.zeroize();
            dm.protocol.zeroize();
            zeroize_envelope(&mut dm.gift_wrap_event);
        }
        dm_guard.clear();
        let mut comm_guard = self
            .communities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *comm_guard = CommunityRegistryState::seeded();
    }

    #[must_use]
    pub fn security(&self) -> &RuntimeSecurityBoundary {
        &self.security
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

    /// Returns active-community NIP-99 (`kind: 30402`) Market Listings ordered newest-first
    /// (`created_at_unix DESC, id ASC`).
    #[must_use]
    pub fn query_market_listings(&self) -> Vec<MarketListingDto> {
        let active_community_id = self
            .communities
            .lock()
            .map(|g| g.active().community_id)
            .unwrap_or_else(|_| DEFAULT_COMMUNITY_ID.to_string());
        let mut out: Vec<MarketListingDto> = self
            .market_listings
            .lock()
            .map(|guard| {
                guard
                    .iter()
                    .filter(|item| item.community_id == active_community_id)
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

    /// Provisions a dedicated Shop Treasury vault strictly independent of the Personal vault (`SEC-P4S5-05`).
    pub fn provision_shop_account(
        &self,
        entropy: &dyn EntropyPort,
        initial_spend_pin: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        self.security
            .provision_shop_vault(entropy, initial_spend_pin, trace_id)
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
        if state == WalletBackupState::Active {
            let now = self.security.now_unix();
            let promoted = self.shop_wallet.promote_reserved_handles_on_backup_active(now);
            self.sync_promoted_handles_to_profiles(&promoted);
        }
        Ok(state)
    }

    /// Unlocks the dedicated Shop vault's independent Spend PIN session (`SEC-P4S5-05`).
    pub fn unlock_shop_spend_pin(&self, pin: &str, trace_id: &str) -> Result<String, DomainError> {
        self.security.unlock_shop_spend_pin(pin, trace_id)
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
        if state == WalletBackupState::Active {
            let now = self.security.now_unix();
            let promoted = self.wallet.promote_reserved_handles_on_backup_active(now);
            self.sync_promoted_handles_to_profiles(&promoted);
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

    fn wallet_for_slot(&self, slot: ProfileSlot) -> &SparkWalletAdapter {
        match slot {
            ProfileSlot::Personal => &self.wallet,
            ProfileSlot::Shop => &self.shop_wallet,
        }
    }

    /// Projects a read-only Profile & Multi-Community state snapshot for `pca_runtime_query_profile_state_json`.
    #[must_use]
    pub fn query_profile_state(&self) -> ProfileStateSnapshotDto {
        let (active_community, communities) = self
            .communities
            .lock()
            .map(|g| (g.active(), g.joined.clone()))
            .unwrap_or_else(|_| {
                let seeded = CommunityRegistryState::seeded();
                (seeded.active(), seeded.joined)
            });

        let now = self.security.now_unix();
        let personal_profile = self.build_profile_slot_snapshot(
            ProfileSlot::Personal,
            &active_community,
            now,
        );
        let shop_profile =
            self.build_profile_slot_snapshot(ProfileSlot::Shop, &active_community, now);

        ProfileStateSnapshotDto {
            personal_profile,
            shop_profile,
            active_community,
            communities,
        }
    }

    fn build_profile_slot_snapshot(
        &self,
        slot: ProfileSlot,
        active_community: &CommunityStateDto,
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

        let (handle, domain, lud16, reserved_lud16, address_state, address_rail_mode, changed_at) =
            match bound {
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
                    )
                }
                None => (
                    None,
                    active_community.lnurl_domain.clone(),
                    None,
                    None,
                    LightningAddressState::Unclaimed,
                    active_community.address_rail_mode,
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
        }
    }

    /// Returns volatile NIP-17 private DMs in chronological order (`pca_runtime_query_private_dms_json`).
    #[must_use]
    pub fn query_private_dms(&self) -> Vec<PrivateDmRecordDto> {
        self.private_dms
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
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
        let active_comm = self
            .communities
            .lock()
            .map(|g| g.active())
            .unwrap_or_else(|_| CommunityRegistryState::seeded().active());
        build_wallet_snapshot(
            self.security.wallet_backup_state(),
            self.wallet.balance_sats(),
            self.wallet.available_balance_sats(),
            &active_comm.fiat_currency,
            DEFAULT_SATS_PER_FIAT_MAJOR_X100,
            self.rate_fetched_at_unix,
            self.security.now_unix(),
            &active_comm.name,
            active_comm.city_weather_code,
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
            RuntimeCommand::UnlockShopSpendPin { pin } => {
                self.security.unlock_shop_spend_pin(pin.as_str(), trace_id)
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
                outcome
            }
            RuntimeCommand::PublishProfileMetadata {
                slot,
                mut display_name,
                mut about,
                mut picture_url,
                mut banner_url,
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
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        let backup_state = self.security.slot_backup_state(slot);
        if slot == ProfileSlot::Shop && backup_state == WalletBackupState::Active {
            self.security
                .guard_slot_spend_pin(ProfileSlot::Shop, trace_id)?;
        }
        let now = self.security.now_unix();
        let rec = self
            .wallet_for_slot(slot)
            .reserve_lightning_handle(
                slot,
                handle,
                &active_comm.lnurl_domain,
                active_comm.address_rail_mode,
                now,
                backup_state,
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
        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();
        let now = self.security.now_unix();
        let rec = self
            .wallet_for_slot(slot)
            .reset_to_community_lightning_address(
                slot,
                &active_comm.lnurl_domain,
                active_comm.address_rail_mode,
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
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let effective_slot = match slot {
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
                ProfileSlot::Shop
            }
            Some(ProfileSlot::Personal) => ProfileSlot::Personal,
            None => {
                if self.security.has_loaded_shop_vault() {
                    ProfileSlot::Shop
                } else {
                    ProfileSlot::Personal
                }
            }
        };
        let author_pubkey = self
            .security
            .loaded_slot_vault_pubkey(effective_slot, trace_id)?;

        let active_comm = self
            .communities
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?
            .active();

        let resolved_listing_id = match listing_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => raw.to_ascii_lowercase(),
            None => {
                let rand_bytes = self.entropy.random_32_bytes();
                format!("lst_{}", hex::encode(&rand_bytes[..8]))
            }
        };
        let norm_title = title.trim().to_string();
        let norm_desc = description.trim().to_string();
        let norm_currency = currency
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_uppercase)
            .unwrap_or_else(|| "SAT".to_string());
        let norm_price_amount = price_amount_str
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| price_sats.to_string());
        let norm_category = category
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let norm_discount = discount_label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let norm_image = image_ref
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let mut tags: Vec<Vec<String>> = vec![
            vec!["-".to_string()],
            vec!["d".to_string(), resolved_listing_id.clone()],
            vec!["listing_type".to_string(), "member_p2p".to_string()],
            vec!["title".to_string(), norm_title.clone()],
            vec!["summary".to_string(), norm_desc.clone()],
            vec![
                "price".to_string(),
                norm_price_amount.clone(),
                norm_currency.clone(),
            ],
            vec!["sats".to_string(), price_sats.to_string()],
        ];
        if let Some(ref cat) = norm_category {
            tags.push(vec!["t".to_string(), cat.clone()]);
        }
        if let Some(ref disc) = norm_discount {
            tags.push(vec!["discount".to_string(), disc.clone()]);
        }
        if let Some(ref img) = norm_image {
            tags.push(vec!["image".to_string(), img.clone()]);
        }

        let now = self.security.now_unix();
        let candidate = NostrEventEnvelope {
            id: String::new(),
            pubkey: author_pubkey,
            created_at: now,
            kind: 30402,
            tags: tags.clone(),
            content: norm_desc.clone(),
            sig: String::new(),
        };
        let listing_type = validate_market_listing_30402(
            &candidate,
            Some(&active_comm.blossom_url),
            trace_id,
        )?;

        let envelope = self.security.sign_and_validate_egress_event_for_slot(
            effective_slot,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &[],
            30402,
            tags,
            norm_desc.clone(),
            self.entropy.as_ref(),
            trace_id,
        )?;

        let dto = MarketListingDto {
            id: envelope.id.clone(),
            listing_id: resolved_listing_id,
            author_pubkey: envelope.pubkey.clone(),
            author_slot: effective_slot,
            community_id: active_comm.community_id,
            listing_type,
            title: norm_title,
            description: norm_desc,
            price_sats,
            price_amount_str: norm_price_amount,
            currency: norm_currency,
            category: norm_category,
            discount_label: norm_discount,
            image_ref: norm_image,
            created_at_unix: envelope.created_at,
            event: envelope,
        };

        {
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
            guard.push(dto.clone());
        }

        serde_json::to_string(&dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
                .with_detail("failed to encode MarketListingDto JSON")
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
            picture: picture_url
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
            banner: banner_url
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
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
            Some(&active_comm.blossom_url),
            trace_id,
        )?;

        let content_json = serde_json::to_string(&meta).map_err(|_| {
            DomainError::new(ErrorCode::ProfileMetadataInvalid, "app-runtime", trace_id)
        })?;
        let envelope = self.security.sign_and_validate_egress_event_for_slot(
            slot,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &[],
            0,
            vec![vec!["-".to_string()]],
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
                    fiat_currency: DEFAULT_FIAT_CURRENCY.to_string(),
                    city_weather_code: CityWeatherCode::Sunny,
                    role: admission_res.role,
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

        serde_json::to_string(&dto).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    fn switch_active_community_inner(
        &self,
        community_id: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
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

        let now = self.security.now_unix();
        // Enforce Zero-GPS on plaintext rumor before wrapping
        let rumor = NostrEventEnvelope {
            id: String::new(),
            pubkey: sender_pk.clone(),
            created_at: now,
            kind: 14,
            tags: vec![vec!["p".to_string(), recipient_pubkey.to_string()]],
            content: trimmed.to_string(),
            sig: String::new(),
        };
        enforce_zero_gps_on_event(&rumor, trace_id)?;

        // Sign real BIP-340 ephemeral outer NIP-59 kind:1059 gift wrap (`ephemeral_pk != sender_pk`)
        let wrap_nonce = hex::encode(self.entropy.random_32_bytes());
        let wrapped_cipher_stub = format!("nip44v2:sealed:{wrap_nonce}");
        let gift_wrap = sign_ephemeral_nostr_event(
            self.entropy.as_ref(),
            &sender_pk,
            now,
            1059,
            vec![
                vec!["-".to_string()],
                vec!["p".to_string(), recipient_pubkey.to_string()],
            ],
            wrapped_cipher_stub,
            trace_id,
        )?;

        let record = PrivateDmRecordDto {
            id: gift_wrap.id.clone(),
            sender_pubkey: sender_pk,
            recipient_pubkey: recipient_pubkey.to_string(),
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
        }

        serde_json::to_string(&record).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })
    }

    fn submit_confidential_report_inner(
        &self,
        category_raw: &str,
        target_ref: &str,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let reporter_real_pk = self.security.loaded_vault_pubkey(trace_id)?;
        let category = match category_raw.trim().to_ascii_lowercase().as_str() {
            "spam" => ReportCategory::Spam,
            "scam_or_phishing" | "scam_payment" => ReportCategory::ScamPayment,
            "harassment" => ReportCategory::Harassment,
            "csam_or_illegal" | "illegal_csam" => ReportCategory::IllegalCsam,
            "impersonation" => ReportCategory::Impersonation,
            "physical_safety" => ReportCategory::PhysicalSafety,
            "doxxing_pii" => ReportCategory::DoxxingPii,
            "misleading_offer" => ReportCategory::MisleadingOffer,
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

        let now = self.security.now_unix();
        let report_nonce = hex::encode(self.entropy.random_32_bytes());
        // Double-ephemeral NIP-56 (kind:1984) + NIP-59 (kind:1059) keys: ZERO reporter_real_pk!
        let seal_ev = sign_ephemeral_nostr_event(
            self.entropy.as_ref(),
            &reporter_real_pk,
            now,
            1984,
            vec![
                vec!["-".to_string()],
                vec!["report_nonce".to_string(), report_nonce.clone()],
                vec!["target".to_string(), clean_target.to_string()],
            ],
            format!("confidential-report:{category_raw}"),
            trace_id,
        )?;
        enforce_zero_gps_on_event(&seal_ev, trace_id)?;
        let outer_ev = sign_ephemeral_nostr_event(
            self.entropy.as_ref(),
            &reporter_real_pk,
            now,
            1059,
            vec![vec!["-".to_string()]],
            format!("nip59:double-ephemeral:{report_nonce}"),
            trace_id,
        )?;

        let payload = serde_json::json!({
            "report_id": report_nonce,
            "report_nonce": report_nonce,
            "category": category,
            "is_p0_urgent": category.is_p0_urgent(),
            "target_ref": clean_target,
            "outer_kind": outer_ev.kind,
            "inner_kind": seal_ev.kind,
            "ephemeral_outer_pubkey": outer_ev.pubkey,
            "ephemeral_seal_pubkey": seal_ev.pubkey,
            "created_at_unix": now,
        });
        let wire_json = serde_json::to_string(&payload).map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
        })?;
        // SEC-P2-002 Vector A invariant: reporter_real_pk appears 0 times!
        assert_reporter_blind_wire_json(&wire_json, &reporter_real_pk, trace_id)?;
        Ok(wire_json)
    }
}

fn sign_ephemeral_nostr_event(
    entropy: &dyn EntropyPort,
    forbidden_pubkey: &str,
    created_at: i64,
    kind: u16,
    tags: Vec<Vec<String>>,
    content: String,
    trace_id: &str,
) -> Result<NostrEventEnvelope, DomainError> {
    for _ in 0..16 {
        let raw_sk = Zeroizing::new(entropy.random_32_bytes());
        let Ok(sk) = SigningKey::from_bytes(&*raw_sk) else {
            continue;
        };
        let pubkey = hex::encode(sk.verifying_key().to_bytes());
        if pubkey == forbidden_pubkey {
            continue;
        }
        let serialized = serde_json::json!([0, pubkey, created_at, kind, tags, content]).to_string();
        let id_bytes: [u8; 32] = Sha256::digest(serialized.as_bytes()).into();
        let id = hex::encode(id_bytes);
        let aux = Zeroizing::new(entropy.random_32_bytes());
        let sig = sk
            .sign_prehash_with_aux_rand(&id_bytes, &aux)
            .map_err(|_| DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id))?;
        return Ok(NostrEventEnvelope {
            id,
            pubkey,
            created_at,
            kind,
            tags,
            content,
            sig: hex::encode(sig.to_bytes()),
        });
    }
    Err(DomainError::new(
        ErrorCode::KeystoreUnavailable,
        "app-runtime",
        trace_id,
    ))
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

fn encode_receipt(receipt: &PaymentReceipt, trace_id: &str) -> Result<String, DomainError> {
    serde_json::to_string(receipt).map_err(|_| {
        DomainError::new(ErrorCode::KeystoreUnavailable, "app-runtime", trace_id)
            .with_detail("failed to encode PaymentReceipt JSON")
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use core_custody::verify_nostr_event_signature;
    use test_doubles::{SeededDeterministicRng, VirtualClock};

    #[test]
    fn cr_ft2_03_byo_without_prior_handle_reset_unclaimed_allows_publish_profile_metadata() {
        let clock = Arc::new(VirtualClock::new(1_700_700_000));
        let rng = Arc::new(SeededDeterministicRng::new(7203));
        let rt = AppRuntime::new_with_entropy(false, clock, rng.clone());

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
                about: "Neighbor in Kimbo".to_string(),
                picture_url: None,
                banner_url: None,
                website: None,
                neighborhood_label: Some("Kimbo".to_string()),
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
}
