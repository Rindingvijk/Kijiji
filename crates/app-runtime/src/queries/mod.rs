//! Tier-2 Read-Only Projection Queries & DTOs (`crates/app-runtime/src/queries/mod.rs`).
//!
//! Mirrors `apps/client_flutter/lib/application/app_runtime_facade.dart` strictly via
//! fixed-point integer math (`SatsFiatCalculator`) and zero floating-point drift.

use core_ports::{ExchangeRateSnapshot, WalletActivityRecord};
use core_protocol_engine::commerce::{classify_rate_freshness, convert_sats_to_fiat_minor};
use core_types::{DomainError, RateFreshnessBand, WalletBackupState};
use serde::{Deserialize, Serialize};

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
