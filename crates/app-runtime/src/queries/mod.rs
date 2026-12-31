//! Tier-2 Read-Only Projection Queries & DTOs (`crates/app-runtime/src/queries/mod.rs`).
//!
//! Mirrors `apps/client_flutter/lib/application/app_runtime_facade.dart` strictly via
//! fixed-point integer math (`SatsFiatCalculator`) and zero floating-point drift.

use core_ports::{ExchangeRateSnapshot, WalletActivityRecord};
use core_protocol_engine::commerce::{
    classify_rate_freshness, convert_sats_to_fiat_minor, default_market_listing_categories,
};
use core_types::{
    ActiveLightningAddressSource, BitcoinNetwork, ClassroomCourseModule, ClassroomPacingMode,
    ClassroomPublishStatus, ClassroomRewardStatus, CommunityLnurlMode, CommunityRole,
    CourseProvenanceMode, DomainError, LessonLockReason, LessonLockState, LightningAddressState,
    ListingType, MarketFulfillmentMode, MarketListingStatus, MarketPaymentPreference,
    MarketStockMode, NostrEventEnvelope, NostrProfileMetadata, ProfileSlot, QuizEvaluationResult,
    QuizSchemaV1, RateFreshnessBand, WalletBackupState, DEFAULT_MARKET_P2P_EXPIRY_DAYS,
    DEFAULT_PLATFORM_LNURL_DOMAIN, DEFAULT_QUICK_ZAP_SATS,
};
use serde::{Deserialize, Serialize};

fn default_platform_lnurl_domain() -> String {
    DEFAULT_PLATFORM_LNURL_DOMAIN.to_string()
}

const fn default_bitcoin_network() -> BitcoinNetwork {
    #[cfg(feature = "live-spark-mainnet")]
    {
        BitcoinNetwork::Mainnet
    }
    #[cfg(all(feature = "live-spark-sdk", not(feature = "live-spark-mainnet")))]
    {
        BitcoinNetwork::Regtest
    }
    #[cfg(not(feature = "live-spark-sdk"))]
    {
        BitcoinNetwork::Mainnet
    }
}

const fn default_quick_zap_sats() -> u64 {
    DEFAULT_QUICK_ZAP_SATS
}

const fn default_market_p2p_expiry_days() -> u32 {
    DEFAULT_MARKET_P2P_EXPIRY_DAYS
}

fn default_market_categories() -> Vec<String> {
    default_market_listing_categories()
}

/// Resolves the honest wallet backend mode string (`H1`, `GC5-10` mainnet gate intact, `ADR-0006` §18.2):
/// - `"live_spark_mainnet"` unconditionally when `is_live_spark_mainnet_enabled()` (never misreports
///   Mainnet as Regtest on temporary disconnect; connectivity is shown via per-slot `live_spark_connected` + `spark_sync_error`)
/// - `"live_spark_regtest"` when `is_live_spark_sdk_enabled()` and not mainnet
/// - `"offline_pilot_preview"` when compiled without `live-spark-sdk`
#[must_use]
pub fn resolve_wallet_backend_mode(_live_spark_connected: bool) -> String {
    if adapter_wallet_spark::is_live_spark_mainnet_enabled() {
        "live_spark_mainnet".to_string()
    } else if adapter_wallet_spark::is_live_spark_sdk_enabled() {
        "live_spark_regtest".to_string()
    } else {
        "offline_pilot_preview".to_string()
    }
}

fn default_wallet_backend_mode() -> String {
    resolve_wallet_backend_mode(false)
}

/// Persisted wallet display & Quick-Zap preferences (`NS_APP_STATE` / `"wallet_prefs_v1"`, `ARCH-M2S3-001` §2.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedWalletPrefsDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_currency: Option<String>,
    #[serde(default = "default_quick_zap_sats")]
    pub quick_zap_default_sats: u64,
    #[serde(default)]
    pub active_wallet_slot: ProfileSlot,
    #[serde(default)]
    pub acknowledged_incoming_payment_ids: Vec<String>,
    #[serde(default)]
    pub acknowledged_incoming_watermark_unix: i64,
    #[serde(default)]
    pub balance_display_in_fiat: bool,
}

impl Default for PersistedWalletPrefsDto {
    fn default() -> Self {
        Self {
            preferred_currency: None,
            quick_zap_default_sats: DEFAULT_QUICK_ZAP_SATS,
            active_wallet_slot: ProfileSlot::Personal,
            acknowledged_incoming_payment_ids: Vec::new(),
            acknowledged_incoming_watermark_unix: 0,
            balance_display_in_fiat: false,
        }
    }
}

/// Single timestamped fiat rate sample in the local 24-point ring buffer (`ARCH-M2S3-001` §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateHistoryPointDto {
    pub timestamp_unix: i64,
    pub sats_per_fiat_major_x100: u64,
}

/// Computes integer basis-point change in fiat-per-BTC from first to last history point (`ARCH-M2S3-001` §2.2).
/// Strictly returns `None` when `< 2` samples, suppressed `> 24h`, or `SATS_ONLY` user override.
#[must_use]
pub fn compute_rate_delta_bps(
    history: &[RateHistoryPointDto],
    rate_freshness: RateFreshnessBand,
    fiat_display_suppressed_by_user: bool,
) -> Option<i32> {
    if history.len() < 2
        || rate_freshness == RateFreshnessBand::SuppressedSatsOnly24h
        || fiat_display_suppressed_by_user
    {
        return None;
    }
    let first = history.first()?.sats_per_fiat_major_x100;
    let last = history.last()?.sats_per_fiat_major_x100;
    if first == 0 || last == 0 {
        return None;
    }
    // Fewer sats per 1 fiat major unit means BTC rose in fiat: ((first - last) * 10_000) / last
    let delta_num = (i128::from(first) - i128::from(last)).saturating_mul(10_000);
    let bps = delta_num / i128::from(last);
    i32::try_from(bps).ok()
}

/// Strictly Zero-GPS city-level ambient weather code (`NEG-05` — never stores GPS/lat/lon).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CityWeatherCode {
    Sunny,
    PartlyCloudy,
    Cloudy,
    Rainy,
    Windy,
    ClearNight,
}

/// Read-only Wallet & Atmospheric Home snapshot DTO returned over C-ABI FFI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletSnapshotDto {
    pub backup_state: WalletBackupState,
    pub balance_sats: u64,
    pub available_balance_sats: u64,
    pub fiat_currency: String,
    pub sats_per_fiat_major_x100: u64,
    pub rate_fetched_at_unix: i64,
    pub now_unix: i64,
    pub community_name: String,
    pub city_weather_code: CityWeatherCode,
    pub activities: Vec<WalletActivityRecord>,
    #[serde(default)]
    pub slot: ProfileSlot,
    #[serde(default = "default_platform_lnurl_domain")]
    pub platform_lnurl_domain: String,
    #[serde(default = "default_bitcoin_network")]
    pub bitcoin_network: BitcoinNetwork,
    #[serde(default)]
    pub live_spark_enabled: bool,
    #[serde(default)]
    pub live_spark_connected: bool,
    #[serde(default)]
    pub fiat_display_suppressed_by_user: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_currency_override: Option<String>,
    #[serde(default = "default_quick_zap_sats")]
    pub quick_zap_default_sats: u64,
    #[serde(default)]
    pub rate_history: Vec<RateHistoryPointDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_delta_bps: Option<i32>,
    #[serde(default)]
    pub has_shop_vault: bool,
    #[serde(default)]
    pub active_wallet_slot: ProfileSlot,
    #[serde(default = "default_wallet_backend_mode")]
    pub wallet_backend_mode: String,
    #[serde(default)]
    pub live_lnurl_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spark_sync_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spark_lnurl_domain: Option<String>,
    #[serde(default)]
    pub acknowledged_incoming_payment_ids: Vec<String>,
    #[serde(default)]
    pub acknowledged_incoming_watermark_unix: i64,
    #[serde(default)]
    pub balance_display_in_fiat: bool,
}

/// Pre-broadcast Bitcoin-only payment fee quote DTO returned by `RuntimeCommand::PreparePaymentQuote`
/// (`ADR-0006` §18.2 #4, `SEC-FC-06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentQuoteDto {
    pub rail: String,
    pub amount_sats: u64,
    pub estimated_fee_sats: u64,
    pub fee_ratio_bps: u64,
    pub dust_exit_warning: bool,
    pub max_fee_sats_default: u64,
    pub l1_address_chunks: Vec<String>,
    pub available_balance_sats: u64,
    pub fee_is_upper_bound_estimate: bool,
}

/// Projects a read-only `WalletSnapshotDto` with strictly Zero-GPS city-level weather metadata
/// and authoritative Rust `ClockPort` timestamps (`SEC-P4S3-02`, `CR-P4S3-02`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_wallet_snapshot(
    backup_state: WalletBackupState,
    balance_sats: u64,
    available_balance_sats: u64,
    fiat_currency: &str,
    sats_per_fiat_major_x100: u64,
    rate_fetched_at_unix: i64,
    now_unix: i64,
    community_name: &str,
    city_weather_code: CityWeatherCode,
    activities: Vec<WalletActivityRecord>,
) -> WalletSnapshotDto {
    WalletSnapshotDto {
        backup_state,
        balance_sats,
        available_balance_sats,
        fiat_currency: fiat_currency.to_string(),
        sats_per_fiat_major_x100,
        rate_fetched_at_unix,
        now_unix,
        community_name: community_name.to_string(),
        city_weather_code,
        activities,
        slot: ProfileSlot::Personal,
        platform_lnurl_domain: default_platform_lnurl_domain(),
        bitcoin_network: default_bitcoin_network(),
        live_spark_enabled: cfg!(feature = "live-spark-sdk"),
        live_spark_connected: false,
        fiat_display_suppressed_by_user: false,
        preferred_currency_override: None,
        quick_zap_default_sats: DEFAULT_QUICK_ZAP_SATS,
        rate_history: Vec::new(),
        rate_delta_bps: None,
        has_shop_vault: false,
        active_wallet_slot: ProfileSlot::Personal,
        wallet_backend_mode: resolve_wallet_backend_mode(false),
        live_lnurl_enabled: cfg!(feature = "live-network"),
        spark_sync_error: None,
        spark_lnurl_domain: None,
        acknowledged_incoming_payment_ids: Vec::new(),
        acknowledged_incoming_watermark_unix: 0,
        balance_display_in_fiat: false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeSnapshotDto {
    pub community_name: String,
    pub wallet_backup_state: WalletBackupState,
    pub balance_sats: u64,
    pub fiat_currency: String,
    pub sats_per_fiat_major_x100: u64,
    pub rate_fetched_at_unix: i64,
    pub now_unix: i64,
    pub rate_freshness: RateFreshnessBand,
    pub fiat_minor_for_balance: Option<u64>,
    pub is_merchant_or_staff: bool,
    pub shop_name: String,
    pub next_event_title: String,
    pub latest_news_title: String,
}

/// Pure fixed-point Home Snapshot projection builder enforcing `> 60m` amber and `> 24h` sats-only suppression.
#[allow(clippy::too_many_arguments)]
pub fn build_home_snapshot(
    community_name: &str,
    wallet_backup_state: WalletBackupState,
    balance_sats: u64,
    fiat_currency: &str,
    sats_per_fiat_major_x100: u64,
    rate_fetched_at_unix: i64,
    now_unix: i64,
    is_merchant_or_staff: bool,
    shop_name: &str,
    next_event_title: &str,
    latest_news_title: &str,
    trace_id: &str,
) -> Result<HomeSnapshotDto, DomainError> {
    let freshness = classify_rate_freshness(rate_fetched_at_unix, now_unix);
    let snap = ExchangeRateSnapshot {
        currency_code: fiat_currency.to_string(),
        sats_per_major_unit_x100: sats_per_fiat_major_x100,
        fetched_at_unix: rate_fetched_at_unix,
        divergence_guard_active: false,
    };

    let fiat_minor_for_balance = match freshness {
        RateFreshnessBand::SuppressedSatsOnly24h => None,
        RateFreshnessBand::Fresh | RateFreshnessBand::StaleAmberWarn => {
            if sats_per_fiat_major_x100 == 0 {
                None
            } else {
                let (minor, _) = convert_sats_to_fiat_minor(balance_sats, &snap, now_unix, trace_id)?;
                Some(minor)
            }
        }
    };

    Ok(HomeSnapshotDto {
        community_name: community_name.to_string(),
        wallet_backup_state,
        balance_sats,
        fiat_currency: fiat_currency.to_string(),
        sats_per_fiat_major_x100,
        rate_fetched_at_unix,
        now_unix,
        rate_freshness: freshness,
        fiat_minor_for_balance,
        is_merchant_or_staff,
        shop_name: shop_name.to_string(),
        next_event_title: next_event_title.to_string(),
        latest_news_title: latest_news_title.to_string(),
    })
}

/// Read-only joined community descriptor DTO returned by `join_community_with_invite`,
/// `switch_active_community`, and `pca_runtime_query_profile_state_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityStateDto {
    pub community_id: String,
    pub name: String,
    pub relay_url: String,
    pub blossom_url: String,
    pub lnurl_domain: String,
    pub address_rail_mode: CommunityLnurlMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authoritative_lnurl_nostr_pubkey: Option<String>,
    pub fiat_currency: String,
    pub city_weather_code: CityWeatherCode,
    pub role: CommunityRole,
    #[serde(default = "default_market_p2p_expiry_days")]
    pub p2p_listing_expiry_days: u32,
    #[serde(default = "default_market_categories")]
    pub market_categories: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_language: Option<String>,
    #[serde(default)]
    pub tourist_can_post_general: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_image_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner_image_url: Option<String>,
}

/// Read-only snapshot of a single profile slot (`Personal` or `Shop`) + bound Lightning Address state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSlotSnapshotDto {
    pub slot: ProfileSlot,
    pub is_shop_profile: bool,
    pub pubkey: Option<String>,
    pub pubkey_hex64: Option<String>,
    pub handle: Option<String>,
    pub domain: String,
    pub lud16: Option<String>,
    pub reserved_lud16: Option<String>,
    pub state: LightningAddressState,
    pub lud16_state: LightningAddressState,
    pub address_state: LightningAddressState,
    pub address_rail_mode: CommunityLnurlMode,
    pub payout_target_changed_at_unix: Option<i64>,
    pub payout_target_changed_recently: bool,
    pub display_name: String,
    pub about: String,
    pub picture_url: Option<String>,
    pub banner_url: Option<String>,
    pub website: Option<String>,
    pub neighborhood_label: Option<String>,
    pub nip05: Option<String>,
    pub linked_shop_pubkey: Option<String>,
    pub linked_owner_pubkey: Option<String>,
    pub metadata: NostrProfileMetadata,
    pub signed_event: Option<NostrEventEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permanent_lud16: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community_alias_lud16: Option<String>,
    #[serde(default)]
    pub active_address_source: ActiveLightningAddressSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_notice: Option<String>,
    #[serde(default)]
    pub sync_profile_to_public_nostr: bool,
}

/// Read-only snapshot of a synced neighbor's `kind: 0` profile metadata (`NIP-01` replaceable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedProfileSnapshotDto {
    pub pubkey: String,
    pub name: String,
    pub display_name: String,
    pub about: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lud16: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nip05: Option<String>,
    #[serde(default)]
    pub is_shop_profile: bool,
    #[serde(default)]
    pub is_verified_merchant: bool,
    #[serde(default)]
    pub is_community_steward: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_badge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighborhood_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_owner_pubkey: Option<String>,
    pub updated_at_unix: i64,
}

/// Full read-only Profile & Multi-Community state snapshot returned over C-ABI FFI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileStateSnapshotDto {
    pub personal_profile: ProfileSlotSnapshotDto,
    pub shop_profile: ProfileSlotSnapshotDto,
    pub active_community: CommunityStateDto,
    pub communities: Vec<CommunityStateDto>,
    #[serde(default)]
    pub synced_profiles: Vec<SyncedProfileSnapshotDto>,
    #[serde(default = "default_platform_lnurl_domain")]
    pub platform_lnurl_domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optional_community_alias_domain: Option<String>,
}

/// Strictly zero-plaintext unread DM sender summary projected to the `Home` tab (`INV-M23-04`).
/// `Home` runs with `FLAG_SECURE = false`, so this struct intentionally carries ZERO message body,
/// snippet, or preview fields and rejects unknown fields via `deny_unknown_fields`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnreadDmSenderSummaryDto {
    pub pubkey_hex64: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    pub latest_timestamp_unix: i64,
}

/// Single `NIP-52` calendar event summary for the 7-day Home agenda strip (`ARCH-M2S3-001` §3.2, `ADR-0006` §10.6 #4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgendaEventSummaryDto {
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_post_id: Option<String>,
    pub title: String,
    pub start_unix: i64,
    pub is_date_based: bool,
    #[serde(default)]
    pub is_going: bool,
}

/// Single UTC calendar day bucket in the 7-day Home agenda strip anchored strictly to `ClockPort`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgendaDayDto {
    pub day_index: i64,
    pub day_start_unix: i64,
    pub event_count: u32,
    pub events: Vec<AgendaEventSummaryDto>,
}

/// Ordered modular `Home` tab tile projected by `RuntimeCommand::QueryHomeTiles` (`ARCH-M2S3-001` §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tile_kind", rename_all = "snake_case")]
pub enum HomeTileDto {
    BackupRequired {
        backup_state: WalletBackupState,
    },
    UnreadDms {
        unread_count: u32,
        senders: Vec<UnreadDmSenderSummaryDto>,
    },
    BentoRow {
        is_merchant_or_staff: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shop_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shop_pubkey: Option<String>,
        fiat_currency: String,
        sats_per_fiat_major_x100: u64,
        rate_fetched_at_unix: i64,
        rate_freshness: RateFreshnessBand,
        fiat_display_suppressed_by_user: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fiat_minor_for_1000_sats: Option<u64>,
        rate_history: Vec<RateHistoryPointDto>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rate_delta_bps: Option<i32>,
    },
    AgendaSevenDay {
        today_day_index: i64,
        days: Vec<AgendaDayDto>,
    },
    NextClassroomLesson {
        event_id: String,
        title: String,
        module_label: String,
        duration_label: String,
        completed_count: u32,
        total_count: u32,
    },
}

/// Read-only modular `Home` tab snapshot returned by `RuntimeCommand::QueryHomeTiles` (`ARCH-M2S3-001` §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeTilesSnapshotDto {
    pub now_unix: i64,
    pub community_id: String,
    pub community_name: String,
    pub is_live_community_mode: bool,
    #[serde(default)]
    pub completed_lessons_count: u32,
    #[serde(default)]
    pub total_lessons_count: u32,
    pub tiles: Vec<HomeTileDto>,
}

/// Volatile NIP-17 (`kind: 14` + `kind: 1059` gift wrap) DM record projected by `pca_runtime_query_private_dms_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateDmRecordDto {
    pub id: String,
    pub sender_pubkey: String,
    pub recipient_pubkey: String,
    #[serde(default)]
    pub peer_pubkey: String,
    #[serde(default)]
    pub is_outgoing: bool,
    pub content: String,
    pub created_at_unix: i64,
    pub timestamp_unix: i64,
    pub protocol: String,
    pub inner_kind: u16,
    pub wrap_kind: u16,
    pub gift_wrap_event: NostrEventEnvelope,
}

/// Read-only NIP-99 (`kind: 30402`) Community Market Listing DTO projected over C-ABI FFI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketListingDto {
    pub id: String,
    pub listing_id: String,
    pub author_pubkey: String,
    pub author_slot: ProfileSlot,
    pub community_id: String,
    pub listing_type: ListingType,
    pub title: String,
    pub description: String,
    pub price_sats: u64,
    pub price_amount_str: String,
    pub currency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discount_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    #[serde(default)]
    pub image_refs: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub stock_mode: MarketStockMode,
    #[serde(default)]
    pub fulfillment_mode: MarketFulfillmentMode,
    #[serde(default)]
    pub payment_preference: MarketPaymentPreference,
    #[serde(default)]
    pub status: MarketListingStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pickup_area: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    pub created_at_unix: i64,
    pub event: NostrEventEnvelope,
}

/// Ordered course module section DTO (`{ id, title, order }`, `ADR-0006` §17.1 & §17.4).
pub type ClassroomModuleDto = ClassroomCourseModule;

/// Federated Classroom lesson projection DTO (`ADR-0006` §9 & §17.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassroomLessonDto {
    pub id: String,
    pub course_id: String,
    pub title: String,
    pub summary: String,
    pub duration_label: String,
    pub format_label: String,
    pub markdown_body: String,
    pub is_completed: bool,
    pub is_drip_locked: bool,
    pub drip_unlock_days_remaining: u32,
    pub has_assignment: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_duration_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdf_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdf_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdf_size_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blossom_video_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiz: Option<QuizSchemaV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_quiz_score_pct: Option<u8>,
    #[serde(default)]
    pub status: ClassroomPublishStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_id: Option<String>,
    #[serde(default)]
    pub lock_state: LessonLockState,
    #[serde(default)]
    pub lock_reason: LessonLockReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlock_at_unix: Option<i64>,
    #[serde(default)]
    pub unlock_in_days: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerequisite_lesson_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerequisite_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_duration_secs: Option<u32>,
    #[serde(default)]
    pub quiz_required_to_advance: bool,
    #[serde(default)]
    pub quiz_passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best_quiz_score_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_unix: Option<i64>,
}

/// Federated Classroom course syllabus projection DTO (`ADR-0006` §9 & §17.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassroomCourseDto {
    pub id: String,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cover_image_url: Option<String>,
    #[serde(default)]
    pub allowed_roles: Vec<CommunityRole>,
    #[serde(default)]
    pub provenance_mode: CourseProvenanceMode,
    pub origin_community: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edited_by_community: Option<String>,
    #[serde(default)]
    pub educator_pubkeys: Vec<String>,
    #[serde(default)]
    pub saved_offline: bool,
    #[serde(default)]
    pub reward_sats: u64,
    #[serde(default)]
    pub reward_max_spots: u32,
    #[serde(default)]
    pub reward_spots_claimed: u32,
    #[serde(default)]
    pub reward_status: ClassroomRewardStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_id: Option<String>,
    #[serde(default)]
    pub certificate_show_on_profile: bool,
    #[serde(default)]
    pub status: ClassroomPublishStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_at_unix: Option<i64>,
    #[serde(default)]
    pub pacing_mode: ClassroomPacingMode,
    #[serde(default)]
    pub require_sequential_order: bool,
    #[serde(default)]
    pub require_quiz_pass: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cohort_start_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled_at_unix: Option<i64>,
    #[serde(default)]
    pub modules: Vec<ClassroomModuleDto>,
    #[serde(default)]
    pub lessons: Vec<ClassroomLessonDto>,
}

/// Earned `NIP-58` Classroom completion certificate DTO (`ADR-0006` §9.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassroomCertificateDto {
    pub certificate_id: String,
    pub course_id: String,
    pub course_title: String,
    pub community_name: String,
    pub educator_name: String,
    pub issued_at_unix: i64,
    pub show_on_profile: bool,
    pub reward_sats: u64,
    pub reward_status: ClassroomRewardStatus,
}

/// Read-only Classroom overview returned by `RuntimeCommand::QueryClassroomOverview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassroomOverviewDto {
    pub courses: Vec<ClassroomCourseDto>,
    pub certificates: Vec<ClassroomCertificateDto>,
    pub educator_progress_receipts_queued: u32,
}

/// Result DTO returned by `RuntimeCommand::CompleteClassroomLesson`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassroomLessonCompletionResultDto {
    pub course_id: String,
    pub lesson_id: String,
    pub completed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiz_result: Option<QuizEvaluationResult>,
    pub progress_receipt_encrypted: bool,
    pub progress_recipient_count: u32,
    pub course_completed_now: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<ClassroomCertificateDto>,
}

/// Result DTO returned by `RuntimeCommand::SubmitClassroomHomework`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassroomHomeworkSubmissionResultDto {
    pub course_id: String,
    pub lesson_id: String,
    pub encrypted_envelope_count: u32,
    pub recipient_count: u32,
}

/// Steward-only decrypted confidential abuse report (`kind:1984` inside double-ephemeral `kind:1059`).
/// Strictly carries ZERO reporter identity fields (`SEC-P2-002 Vector A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceivedConfidentialReportDto {
    pub report_id: String,
    pub report_nonce: String,
    pub target_ref: String,
    pub category: String,
    pub is_p0_urgent: bool,
    pub received_at_unix: i64,
    pub gift_wrap_event_id: String,
}

/// Saved wallet address-book contact persisted encrypted in `NS_APP_STATE` / `"wallet_contacts_v1"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletContactDto {
    pub id: String,
    pub display_name: String,
    pub lud16: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_badge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey: Option<String>,
    pub created_at_unix: i64,
}
