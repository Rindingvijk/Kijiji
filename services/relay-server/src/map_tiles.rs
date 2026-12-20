//! Privacy-First Bounding-Box OSM Raster Tile Proxy & `ClockPort`-Driven LRU Cache
//! (`services/relay-server/src/map_tiles.rs`, `ADR-0007` §§4.2, 4.5, 6.1, 6.2).
//!
//! Enforces:
//! - Fail-closed `FF_MAP_TILE_PROXY_ENABLED` default `false` (returns `404` when disabled).
//! - Pure Web-Mercator `(z, x, y)` <-> `MapBoundingBox` (`PCA_MAP_BBOX`, `z = 10..=17`, `<= 1°×1°`
//!   span, `+1`-tile viewport edge buffer; out-of-bbox returns `404` with `0` upstream calls).
//! - In-memory `ClockPort`-driven LRU/TTL index (`cached_at_unix`, `last_accessed_at_unix`,
//!   `byte_len`, ascending `(z, x, y)` tie-breaker, `MAP_TILE_CACHE_MAX_FILES = 4_096`, `50 MiB`
//!   default cap — ZERO reliance on OS `mtime` per `QA-ADR07-01`).
//! - Bounded single-flight coalescing (`<= 64` in-flight keys -> `503`), `ClockPort`-backed
//!   outbound token bucket (`<= 2 req/s`, burst `8`), `ClockPort`-backed `Retry-After` cooldown,
//!   stale-cache outage resilience, and per-client IP rate limiting (`120 req/min`, `<= 4_096` IPs)
//!   reusing `extract_public_discovery_ip_key`.
//! - Strict 8-byte PNG magic header (`\x89PNG\r\n\x1a\n`), `<= 256 KiB` tile cap, Tier-1 `ssrf.rs`
//!   validation (`max_redirects = 0`), identifying `User-Agent`, stripped client headers, and
//!   `Cross-Origin-Resource-Policy: same-origin` on every tile response.

use crate::ws_transport::{extract_public_discovery_ip_key, RelayAppState};
use axum::{
    body::Body,
    extract::{ConnectInfo, Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
    Extension,
};
use core_ports::{ClockPort, TileUpstreamPort};
use core_protocol_engine::{
    handles_and_profiles::is_canonical_hex64,
    ssrf::{validate_lnurl_https_url, validate_resolved_dial_ips_with_code, ValidatedHttpsUrl},
};
use core_types::{DomainError, ErrorCode, DEFAULT_FALLBACK_LNURL_DOMAIN};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use tokio::sync::{broadcast, Notify, Semaphore};
use zeroize::Zeroizing;

/// Minimum allowed zoom level (`ADR-0007` §4.2).
pub const MAP_TILE_MIN_ZOOM: u8 = 10;
/// Maximum allowed zoom level (`ADR-0007` §4.2).
pub const MAP_TILE_MAX_ZOOM: u8 = 17;
/// Maximum single tile payload size (`256 KiB`, `ADR-0007` §4.2).
pub const MAP_TILE_MAX_BYTES: usize = 256 * 1024;
/// Minimum configurable disk cache byte budget (`10 MiB`).
pub const MAP_TILE_CACHE_MIN_BYTES: u64 = 10 * 1024 * 1024;
/// Default disk cache byte budget (`50 MiB`).
pub const MAP_TILE_CACHE_DEFAULT_BYTES: u64 = 50 * 1024 * 1024;
/// Maximum configurable disk cache byte budget (`256 MiB`).
pub const MAP_TILE_CACHE_MAX_BYTES_CAP: u64 = 256 * 1024 * 1024;
/// Maximum cached tile file count (`4_096` files, defeating inode exhaustion — `SEC-ADR07-04`).
pub const MAP_TILE_CACHE_MAX_FILES: usize = 4_096;
/// Minimum cache TTL floor (`7 days` = `604_800 s`, OSM Tile Usage Policy).
pub const MAP_TILE_CACHE_MIN_TTL_SECONDS: i64 = 604_800;
/// Default cache TTL (`14 days` = `1_209_600 s`).
pub const MAP_TILE_CACHE_DEFAULT_TTL_SECONDS: i64 = 1_209_600;
/// Maximum concurrent distinct tile keys in single-flight map (`<= 64`, `SEC-ADR07-04`).
pub const MAP_TILE_MAX_INFLIGHT_KEYS: usize = 64;
/// Maximum concurrent outbound upstream tile sockets (`ADR-0007` §4.2).
pub const MAP_TILE_MAX_UPSTREAM_CONCURRENCY: usize = 2;
/// Sustained outbound upstream token refill rate (`<= 2 req/s`, OSM Tile Usage Policy).
pub const MAP_TILE_UPSTREAM_TOKENS_PER_SEC: u32 = 2;
/// Outbound upstream token bucket burst capacity (`8`, `ADR-0007` §4.2).
pub const MAP_TILE_UPSTREAM_BURST_CAPACITY: u32 = 8;
/// Per-client IP tile request ceiling per 60s sliding window (`120 req/min`, `SEC-ADR07-04`).
pub const MAP_TILE_CLIENT_IP_MAX_REQ_PER_MIN: usize = 120;
/// Bounded RAM entry cap for client IP tile rate limiter (`4_096` IPs).
pub const MAP_TILE_CLIENT_IP_MAX_ENTRIES: usize = 4_096;
/// Client IP rate-limiter entry TTL (`24 h`).
pub const MAP_TILE_CLIENT_IP_TTL_SECONDS: i64 = 86_400;
/// Maximum community bounding-box span in 5-decimal fixed-point degrees (`1.00000°` ≈ `111 km`).
pub const MAP_BBOX_MAX_SPAN_DEGREES_E5: i32 = 100_000;
/// Minimum valid Web-Mercator latitude in e5 (`-85.05110°`).
pub const MAP_LAT_E5_MIN: i32 = -8_505_110;
/// Maximum valid Web-Mercator latitude in e5 (`+85.05110°`).
pub const MAP_LAT_E5_MAX: i32 = 8_505_110;
/// Minimum valid WGS-84 longitude in e5 (`-180.00000°`).
pub const MAP_LON_E5_MIN: i32 = -18_000_000;
/// Maximum valid WGS-84 longitude in e5 (`+180.00000°`).
pub const MAP_LON_E5_MAX: i32 = 18_000_000;
/// Default pinned upstream raster tile server origin (`ADR-0007` §4.2).
pub const DEFAULT_TILE_UPSTREAM_BASE_URL: &str = "https://tile.openstreetmap.org";
/// Canonical 8-byte PNG file signature (`\x89PNG\r\n\x1a\n`).
pub const PNG_MAGIC_HEADER: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

const MODULE_BOUNDARY: &str = "relay-server::map_tiles";

/// Fixed-point 5-decimal geographic bounding box (`PCA_MAP_BBOX`, `~1.1 m` resolution).
/// Using `i32` (`degrees * 100_000`) eliminates `NaN`/`Inf`/floating-point comparison drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapBoundingBox {
    pub min_lat_e5: i32,
    pub min_lon_e5: i32,
    pub max_lat_e5: i32,
    pub max_lon_e5: i32,
}

/// Public wire DTO for the community geographic bounding box (strictly zero `tile_url_template`!).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapBoundingBoxDto {
    pub min_lat: f64,
    pub min_lon: f64,
    pub max_lat: f64,
    pub max_lon: f64,
    pub center_lat: f64,
    pub center_lon: f64,
    pub min_zoom: u8,
    pub max_zoom: u8,
}

impl MapBoundingBox {
    /// Validates and constructs a fixed-point bounding box enforcing WGS-84 Mercator bounds
    /// and the `<= 1.00000° × 1.00000°` per-community span cap (`ADR-0007` §4.2).
    pub fn from_e5(
        min_lat_e5: i32,
        min_lon_e5: i32,
        max_lat_e5: i32,
        max_lon_e5: i32,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        if min_lat_e5 < MAP_LAT_E5_MIN
            || max_lat_e5 > MAP_LAT_E5_MAX
            || min_lat_e5 >= max_lat_e5
            || min_lon_e5 < MAP_LON_E5_MIN
            || max_lon_e5 > MAP_LON_E5_MAX
            || min_lon_e5 >= max_lon_e5
        {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("PCA_MAP_BBOX coordinates must satisfy valid WGS-84 Mercator min < max"));
        }
        let lat_span = max_lat_e5.saturating_sub(min_lat_e5);
        let lon_span = max_lon_e5.saturating_sub(min_lon_e5);
        if lat_span > MAP_BBOX_MAX_SPAN_DEGREES_E5 || lon_span > MAP_BBOX_MAX_SPAN_DEGREES_E5 {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("PCA_MAP_BBOX span must not exceed 1.0 degree in latitude or longitude"));
        }
        Ok(Self {
            min_lat_e5,
            min_lon_e5,
            max_lat_e5,
            max_lon_e5,
        })
    }

    /// Strictly parses `"min_lat,min_lon,max_lat,max_lon"` decimal CSV into [`MapBoundingBox`]
    /// with ZERO raw value echo in any returned `DomainError`.
    pub fn parse_csv(raw: &str, trace_id: &str) -> Result<Self, DomainError> {
        if raw.is_empty()
            || !raw.is_ascii()
            || raw != raw.trim()
            || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("PCA_MAP_BBOX must be compact CSV min_lat,min_lon,max_lat,max_lon"));
        }
        let parts: Vec<&str> = raw.split(',').collect();
        if parts.len() != 4 {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("PCA_MAP_BBOX requires exactly 4 comma-separated numbers"));
        }
        let parse_coord = |s: &str, min_deg: f64, max_deg: f64| -> Result<i32, DomainError> {
            let val = s.parse::<f64>().map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("PCA_MAP_BBOX contains non-numeric coordinate")
            })?;
            if !val.is_finite() || val < min_deg || val > max_deg {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("PCA_MAP_BBOX coordinate out of valid Mercator range"));
            }
            Ok((val * 100_000.0).round() as i32)
        };
        let min_lat_e5 = parse_coord(parts[0], -85.0511, 85.0511)?;
        let min_lon_e5 = parse_coord(parts[1], -180.0, 180.0)?;
        let max_lat_e5 = parse_coord(parts[2], -85.0511, 85.0511)?;
        let max_lon_e5 = parse_coord(parts[3], -180.0, 180.0)?;
        Self::from_e5(min_lat_e5, min_lon_e5, max_lat_e5, max_lon_e5, trace_id)
    }

    /// Returns `true` iff fixed-point `(lat_e5, lon_e5)` falls inclusively inside this bounding box.
    #[must_use]
    pub const fn contains_e5(&self, lat_e5: i32, lon_e5: i32) -> bool {
        lat_e5 >= self.min_lat_e5
            && lat_e5 <= self.max_lat_e5
            && lon_e5 >= self.min_lon_e5
            && lon_e5 <= self.max_lon_e5
    }

    /// Computes inclusive Web-Mercator tile bounds `(x_lo, x_hi, y_lo, y_hi)` at zoom `z`
    /// (`10..=17`), including the deterministic `1`-tile viewport edge buffer (`ADR-0007` §4.2).
    #[must_use]
    pub fn tile_bounds_for_zoom(&self, z: u8) -> Option<(u32, u32, u32, u32)> {
        if !(MAP_TILE_MIN_ZOOM..=MAP_TILE_MAX_ZOOM).contains(&z) {
            return None;
        }
        let min_lat = f64::from(self.min_lat_e5) / 100_000.0;
        let max_lat = f64::from(self.max_lat_e5) / 100_000.0;
        let min_lon = f64::from(self.min_lon_e5) / 100_000.0;
        let max_lon = f64::from(self.max_lon_e5) / 100_000.0;

        // North-West corner gives (x_min, y_min); South-East corner gives (x_max, y_max)
        let (x_min, y_min) = lat_lon_to_tile_xy(max_lat, min_lon, z)?;
        let (x_max, y_max) = lat_lon_to_tile_xy(min_lat, max_lon, z)?;
        let max_idx = (1u32 << u32::from(z)) - 1;
        let x_lo = x_min.min(x_max).saturating_sub(1);
        let x_hi = x_min.max(x_max).saturating_add(1).min(max_idx);
        let y_lo = y_min.min(y_max).saturating_sub(1);
        let y_hi = y_min.max(y_max).saturating_add(1).min(max_idx);
        Some((x_lo, x_hi, y_lo, y_hi))
    }

    /// Returns `true` iff Slippy-Map tile `(z, x, y)` falls within this bounding box (+1 edge tile).
    #[must_use]
    pub fn contains_tile(&self, z: u8, x: u32, y: u32) -> bool {
        let Some((x_lo, x_hi, y_lo, y_hi)) = self.tile_bounds_for_zoom(z) else {
            return false;
        };
        x >= x_lo && x <= x_hi && y >= y_lo && y <= y_hi
    }

    #[must_use]
    pub fn to_dto(&self) -> MapBoundingBoxDto {
        let min_lat = f64::from(self.min_lat_e5) / 100_000.0;
        let min_lon = f64::from(self.min_lon_e5) / 100_000.0;
        let max_lat = f64::from(self.max_lat_e5) / 100_000.0;
        let max_lon = f64::from(self.max_lon_e5) / 100_000.0;
        let center_lat = f64::from(self.min_lat_e5 + (self.max_lat_e5 - self.min_lat_e5) / 2) / 100_000.0;
        let center_lon = f64::from(self.min_lon_e5 + (self.max_lon_e5 - self.min_lon_e5) / 2) / 100_000.0;
        MapBoundingBoxDto {
            min_lat,
            min_lon,
            max_lat,
            max_lon,
            center_lat,
            center_lon,
            min_zoom: MAP_TILE_MIN_ZOOM,
            max_zoom: MAP_TILE_MAX_ZOOM,
        }
    }
}

/// Pure Web-Mercator (EPSG:3857 Slippy Map) `(lat_deg, lon_deg, z) -> (x, y)` conversion.
#[must_use]
pub fn lat_lon_to_tile_xy(lat_deg: f64, lon_deg: f64, z: u8) -> Option<(u32, u32)> {
    if !(MAP_TILE_MIN_ZOOM..=MAP_TILE_MAX_ZOOM).contains(&z)
        || !lat_deg.is_finite()
        || !lon_deg.is_finite()
        || !(-85.051_128_78..=85.051_128_78).contains(&lat_deg)
        || !(-180.0..=180.0).contains(&lon_deg)
    {
        return None;
    }
    let count = 1u32 << u32::from(z);
    let max_idx = count - 1;
    let n = f64::from(count);
    let x_f = ((lon_deg + 180.0) / 360.0) * n;
    let lat_rad = lat_deg.to_radians();
    let y_f = (1.0 - (lat_rad.tan() + (1.0 / lat_rad.cos())).ln() / std::f64::consts::PI) / 2.0 * n;
    let x = x_f.floor().clamp(0.0, f64::from(max_idx)) as u32;
    let y = y_f.floor().clamp(0.0, f64::from(max_idx)) as u32;
    Some((x, y))
}

/// Zeroizing, Debug-redacted wrapper for `PCA_OSM_TOKEN_ENCRYPTION_KEY_HEX` (`SEC-ADR07-S1-05`).
/// Never prints raw key material in `Debug` or error diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedOsmEncryptionKey(Zeroizing<String>);

impl RedactedOsmEncryptionKey {
    #[must_use]
    pub fn new(raw: String) -> Self {
        Self(Zeroizing::new(raw))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for RedactedOsmEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"<REDACTED_R3_3>\"")
    }
}

/// Runtime map proxy & merchant map configuration attached directly onto `RelayAppState`
/// (preserving backwards compatibility with existing `RelayServerConfig` struct literals!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayMapConfig {
    /// `FF_MAP_TILE_PROXY_ENABLED` (defaults strictly to `false` — `ADR-0007` §4.2, `SEC-ADR07-04`).
    pub tile_proxy_enabled: bool,
    /// `FF_MAP_BTCMAP_SYNC_ENABLED` (defaults strictly to `false`).
    pub btcmap_sync_enabled: bool,
    /// `FF_MAP_OSM_PUBLISH_ENABLED` (defaults strictly to `false`).
    pub osm_publish_enabled: bool,
    /// `PCA_MAP_BBOX` (`"min_lat,min_lon,max_lat,max_lon"`). Mandatory when any map feature is enabled.
    pub bbox: Option<MapBoundingBox>,
    /// `PCA_TILE_UPSTREAM_BASE_URL` (default `https://tile.openstreetmap.org`; Tier-1 SSRF validated).
    pub tile_upstream_base_url: String,
    /// Optional disk directory for `{z}/{x}/{y}.png` cache (`None` uses bounded RAM-only cache).
    pub tile_cache_dir: Option<PathBuf>,
    /// Hard disk/RAM byte ceiling (`10 MiB..=256 MiB` in prod; default `50 MiB`).
    pub tile_cache_max_bytes: u64,
    /// Hard cached file count ceiling (`MAP_TILE_CACHE_MAX_FILES = 4_096`).
    pub tile_cache_max_files: usize,
    /// Minimum `7 d` (`604_800 s`) tile freshness TTL (default `14 d`).
    pub tile_cache_ttl_secs: i64,
    /// `PCA_OSM_CLIENT_ID` (required non-empty printable ASCII when `FF_MAP_OSM_PUBLISH_ENABLED=true`).
    pub osm_client_id: Option<String>,
    /// `PCA_OSM_TOKEN_ENCRYPTION_KEY_HEX` (required non-zero 64-hex when `FF_MAP_OSM_PUBLISH_ENABLED=true`).
    pub osm_token_encryption_key_hex: Option<RedactedOsmEncryptionKey>,
}

impl Default for RelayMapConfig {
    fn default() -> Self {
        Self {
            tile_proxy_enabled: false,
            btcmap_sync_enabled: false,
            osm_publish_enabled: false,
            bbox: None,
            tile_upstream_base_url: DEFAULT_TILE_UPSTREAM_BASE_URL.to_string(),
            tile_cache_dir: None,
            tile_cache_max_bytes: MAP_TILE_CACHE_DEFAULT_BYTES,
            tile_cache_max_files: MAP_TILE_CACHE_MAX_FILES,
            tile_cache_ttl_secs: MAP_TILE_CACHE_DEFAULT_TTL_SECONDS,
            osm_client_id: None,
            osm_token_encryption_key_hex: None,
        }
    }
}

fn parse_strict_map_bool(
    raw: &str,
    detail: &'static str,
    trace_id: &str,
) -> Result<bool, DomainError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(
            DomainError::new(ErrorCode::RelayFailClosedMisconfigured, MODULE_BOUNDARY, trace_id)
                .with_detail(detail),
        ),
    }
}

fn parse_strict_map_u64(
    raw: &str,
    detail: &'static str,
    trace_id: &str,
) -> Result<u64, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(
            DomainError::new(ErrorCode::RelayFailClosedMisconfigured, MODULE_BOUNDARY, trace_id)
                .with_detail(detail),
        );
    }
    trimmed.parse::<u64>().map_err(|_| {
        DomainError::new(ErrorCode::RelayFailClosedMisconfigured, MODULE_BOUNDARY, trace_id)
            .with_detail(detail)
    })
}

/// Validates an outbound tile upstream base URL strictly via Tier-1 `core_protocol_engine::ssrf`
/// (HTTPS port 443, public lowercase FQDN, zero IP literals/private/userinfo/fragments/punycode).
pub fn validate_tile_upstream_url(
    raw_url: &str,
    trace_id: &str,
) -> Result<ValidatedHttpsUrl, DomainError> {
    validate_lnurl_https_url(raw_url, trace_id).map_err(|err| {
        DomainError::new(
            if err.code == ErrorCode::WalletPlaintextHttpLnurlBlocked {
                ErrorCode::RelayFailClosedMisconfigured
            } else {
                ErrorCode::WalletLnurlSsrfBlocked
            },
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("PCA_TILE_UPSTREAM_BASE_URL failed Tier-1 SSRF HTTPS public-FQDN validation")
    })
}

/// Post-DNS dial-time IP pinning guard rejecting empty or mixed public+private RRsets fail-closed.
pub fn validate_tile_upstream_dial_ips(
    ips: &[IpAddr],
    trace_id: &str,
) -> Result<IpAddr, DomainError> {
    validate_resolved_dial_ips_with_code(
        ips,
        ErrorCode::WalletLnurlSsrfBlocked,
        MODULE_BOUNDARY,
        trace_id,
    )
}

impl RelayMapConfig {
    /// Fail-closed environment parser for `FF_MAP_*`, `PCA_MAP_BBOX`, `PCA_TILE_*` (`ADR-0007` §4.2, §6.2).
    pub fn from_env_lookup<F: Fn(&str) -> Option<String>>(
        get_env: F,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        let defaults = Self::default();
        let tile_proxy_enabled = match get_env("FF_MAP_TILE_PROXY_ENABLED") {
            None => defaults.tile_proxy_enabled,
            Some(raw) => parse_strict_map_bool(
                &raw,
                "FF_MAP_TILE_PROXY_ENABLED must be strictly 'true' or 'false'",
                trace_id,
            )?,
        };
        let btcmap_sync_enabled = match get_env("FF_MAP_BTCMAP_SYNC_ENABLED") {
            None => defaults.btcmap_sync_enabled,
            Some(raw) => parse_strict_map_bool(
                &raw,
                "FF_MAP_BTCMAP_SYNC_ENABLED must be strictly 'true' or 'false'",
                trace_id,
            )?,
        };
        let osm_publish_enabled = match get_env("FF_MAP_OSM_PUBLISH_ENABLED") {
            None => defaults.osm_publish_enabled,
            Some(raw) => parse_strict_map_bool(
                &raw,
                "FF_MAP_OSM_PUBLISH_ENABLED must be strictly 'true' or 'false'",
                trace_id,
            )?,
        };

        let bbox = match get_env("PCA_MAP_BBOX") {
            None => None,
            Some(raw) => Some(MapBoundingBox::parse_csv(&raw, trace_id)?),
        };

        let tile_upstream_base_url = match get_env("PCA_TILE_UPSTREAM_BASE_URL") {
            None => defaults.tile_upstream_base_url,
            Some(raw) => {
                let validated = validate_tile_upstream_url(&raw, trace_id).map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("PCA_TILE_UPSTREAM_BASE_URL must be a valid HTTPS public FQDN")
                })?;
                format!("https://{}", validated.fqdn)
            }
        };

        let tile_cache_dir = match get_env("PCA_TILE_CACHE_DIR") {
            None => None,
            Some(raw) => {
                if raw.is_empty()
                    || raw != raw.trim()
                    || raw.contains('\u{FFFD}')
                    || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
                {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("PCA_TILE_CACHE_DIR contains invalid control or whitespace chars"));
                }
                Some(PathBuf::from(raw))
            }
        };

        let tile_cache_max_bytes = match get_env("PCA_TILE_CACHE_MAX_BYTES") {
            None => defaults.tile_cache_max_bytes,
            Some(raw) => {
                let val = parse_strict_map_u64(
                    &raw,
                    "PCA_TILE_CACHE_MAX_BYTES must be a valid base-10 integer",
                    trace_id,
                )?;
                if !(MAP_TILE_CACHE_MIN_BYTES..=MAP_TILE_CACHE_MAX_BYTES_CAP).contains(&val) {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("PCA_TILE_CACHE_MAX_BYTES must be within 10 MiB..=256 MiB"));
                }
                val
            }
        };

        let tile_cache_ttl_secs = match get_env("PCA_TILE_CACHE_TTL_SECONDS") {
            None => defaults.tile_cache_ttl_secs,
            Some(raw) => {
                let val = parse_strict_map_u64(
                    &raw,
                    "PCA_TILE_CACHE_TTL_SECONDS must be a valid base-10 integer",
                    trace_id,
                )?;
                let val_i64 = i64::try_from(val).map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("PCA_TILE_CACHE_TTL_SECONDS overflow")
                })?;
                if val_i64 < MAP_TILE_CACHE_MIN_TTL_SECONDS {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("PCA_TILE_CACHE_TTL_SECONDS must be >= 604800 (7d OSM floor)"));
                }
                val_i64
            }
        };

        let osm_client_id = get_env("PCA_OSM_CLIENT_ID");
        let osm_token_encryption_key_hex =
            get_env("PCA_OSM_TOKEN_ENCRYPTION_KEY_HEX").map(RedactedOsmEncryptionKey::new);

        let cfg = Self {
            tile_proxy_enabled,
            btcmap_sync_enabled,
            osm_publish_enabled,
            bbox,
            tile_upstream_base_url,
            tile_cache_dir,
            tile_cache_max_bytes,
            tile_cache_max_files: MAP_TILE_CACHE_MAX_FILES,
            tile_cache_ttl_secs,
            osm_client_id,
            osm_token_encryption_key_hex,
        };
        cfg.validate_boot_policy(trace_id)?;
        Ok(cfg)
    }

    /// Validates boot invariants: any enabled map feature requires a valid `PCA_MAP_BBOX` and
    /// SSRF-safe `tile_upstream_base_url`, enforces the 7-day minimum cache TTL floor, and
    /// fails closed when `FF_MAP_OSM_PUBLISH_ENABLED=true` unless `PCA_OSM_CLIENT_ID` (non-empty
    /// printable ASCII) AND non-zero 64-hex `PCA_OSM_TOKEN_ENCRYPTION_KEY_HEX` are present (`SEC-ADR07-S1-05`).
    pub fn validate_boot_policy(&self, trace_id: &str) -> Result<(), DomainError> {
        if (self.tile_proxy_enabled || self.btcmap_sync_enabled || self.osm_publish_enabled)
            && self.bbox.is_none()
        {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("PCA_MAP_BBOX is required when any FF_MAP_* feature is enabled"));
        }
        if self.osm_publish_enabled {
            let client_id_ok = self.osm_client_id.as_deref().is_some_and(|id| {
                !id.is_empty()
                    && id.len() <= 256
                    && id == id.trim()
                    && id.bytes().all(|b| (0x21..=0x7e).contains(&b))
            });
            if !client_id_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "PCA_OSM_CLIENT_ID must be non-empty printable ASCII when FF_MAP_OSM_PUBLISH_ENABLED=true",
                ));
            }
            let key_ok = self.osm_token_encryption_key_hex.as_ref().is_some_and(|k| {
                let raw = k.as_str();
                is_canonical_hex64(raw) && raw.bytes().any(|b| b != b'0')
            });
            if !key_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "PCA_OSM_TOKEN_ENCRYPTION_KEY_HEX must be non-zero 64 lowercase hex chars when FF_MAP_OSM_PUBLISH_ENABLED=true",
                ));
            }
        }
        validate_tile_upstream_url(&self.tile_upstream_base_url, trace_id).map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("tile_upstream_base_url failed Tier-1 SSRF HTTPS public-FQDN validation")
        })?;
        if self.tile_cache_ttl_secs < MAP_TILE_CACHE_MIN_TTL_SECONDS {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("tile_cache_ttl_secs must be >= 604800 (7d OSM floor)"));
        }
        if self.tile_cache_max_bytes == 0 || self.tile_cache_max_files == 0 {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("tile cache byte and file caps must be positive"));
        }
        Ok(())
    }
}

/// Fail-closed default [`TileUpstreamPort`] used when no live HTTPS transport is injected.
pub struct UnavailableTileUpstream;

impl TileUpstreamPort for UnavailableTileUpstream {
    fn fetch_tile_png(
        &self,
        _z: u8,
        _x: u32,
        _y: u32,
        trace_id: &str,
    ) -> Result<Vec<u8>, DomainError> {
        Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("tile upstream transport not configured"),
        )
    }
}

/// Strict 8-byte PNG magic header & `<= 256 KiB` size validator (`ADR-0007` §4.2, `NEG-24C`).
pub fn validate_tile_png_payload(bytes: &[u8], trace_id: &str) -> Result<(), DomainError> {
    if bytes.len() > MAP_TILE_MAX_BYTES {
        return Err(
            DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                .with_detail("upstream tile response exceeded 256 KiB ceiling"),
        );
    }
    if bytes.len() < PNG_MAGIC_HEADER.len() || bytes[..8] != PNG_MAGIC_HEADER {
        return Err(
            DomainError::new(ErrorCode::BlossomMimeRejected, MODULE_BOUNDARY, trace_id)
                .with_detail("upstream tile response failed 8-byte PNG magic validation"),
        );
    }
    Ok(())
}

/// Builds an OSM Tile Usage Policy compliant outbound HTTP/1.1 GET request (`ADR-0007` §4.2):
/// - Explicit identifying `User-Agent`
/// - ZERO client `Cookie`, `Authorization`, `Referer`, or `X-Forwarded-For` headers
/// - NEVER emits `Cache-Control: no-cache` or `Pragma: no-cache`.
#[must_use]
pub fn build_upstream_tile_http_request(
    upstream_host: &str,
    z: u8,
    x: u32,
    y: u32,
    if_none_match: Option<&str>,
) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let mut req = format!(
        "GET /{z}/{x}/{y}.png HTTP/1.1\r\n\
         Host: {upstream_host}\r\n\
         User-Agent: KijijiCommunityRelay/{version} (+https://{DEFAULT_FALLBACK_LNURL_DOMAIN}/ops/osm-tiles; bounded-community-cache)\r\n\
         Accept: image/png\r\n\
         Connection: close\r\n"
    );
    if let Some(etag) = if_none_match {
        let clean_etag = etag.trim();
        if !clean_etag.is_empty()
            && clean_etag.len() <= 128
            && clean_etag
                .bytes()
                .all(|b| (0x20..=0x7e).contains(&b) && b != b'\r' && b != b'\n')
        {
            req.push_str("If-None-Match: ");
            req.push_str(clean_etag);
            req.push_str("\r\n");
        }
    }
    req.push_str("\r\n");
    req
}

/// Parses an upstream HTTP/1.1 tile response enforcing `max_redirects = 0` (3xx fail-closed!),
/// `429`/`503` `Retry-After` extraction, `<= 256 KiB` body cap, and 8-byte PNG magic verification.
pub fn parse_upstream_tile_http_response(
    status_code: u16,
    retry_after_header: Option<&str>,
    body: &[u8],
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    if (300..=399).contains(&status_code) {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("MAP_TILE_UPSTREAM_SSRF_BLOCKED: HTTP 3xx redirect forbidden (max_redirects=0)"),
        );
    }
    if status_code == 429 || status_code == 503 {
        let retry_secs = retry_after_header
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(60)
            .clamp(1, 3_600);
        return Err(
            DomainError::new(ErrorCode::RelayRateLimited, MODULE_BOUNDARY, trace_id)
                .with_detail(format!("retry_after={retry_secs}")),
        );
    }
    if status_code != 200 {
        return Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("upstream tile server returned non-200 status"),
        );
    }
    validate_tile_png_payload(body, trace_id)?;
    Ok(body.to_vec())
}

/// Validates a canonical non-leading-zero base-10 integer matching `^(0|[1-9][0-9]{0,5})$`.
fn parse_canonical_tile_index(seg: &str) -> Option<u32> {
    if seg.is_empty() || seg.len() > 6 || !seg.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if seg.len() > 1 && seg.starts_with('0') {
        return None;
    }
    seg.parse::<u32>().ok()
}

/// Strictly validates `/tiles/{z}/{x}/{y}.png` segments (`z in 10..=17`, canonical non-leading-zero
/// `x` and `y` within `0..2^z`, exact lowercase `.png` suffix).
#[must_use]
pub fn parse_canonical_tile_coords(z_str: &str, x_str: &str, y_png: &str) -> Option<(u8, u32, u32)> {
    if z_str.len() != 2 || !z_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let z = z_str.parse::<u8>().ok()?;
    if !(MAP_TILE_MIN_ZOOM..=MAP_TILE_MAX_ZOOM).contains(&z) {
        return None;
    }
    let y_str = y_png.strip_suffix(".png")?;
    let x = parse_canonical_tile_index(x_str)?;
    let y = parse_canonical_tile_index(y_str)?;
    let limit = 1u32 << u32::from(z);
    if x >= limit || y >= limit {
        return None;
    }
    Some((z, x, y))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TileProxyError {
    Overloaded,
    UpstreamRateLimited,
    UpstreamSsrfBlocked,
    InvalidUpstreamPayload,
    UpstreamUnavailable,
}

type TileKey = (u8, u32, u32);

struct TileCacheEntry {
    cached_at_unix: i64,
    last_accessed_at_unix: i64,
    byte_len: usize,
    inline_bytes: Option<Vec<u8>>,
}

struct TileCacheIndex {
    entries: BTreeMap<TileKey, TileCacheEntry>,
    total_bytes: u64,
    cache_dir: Option<PathBuf>,
    max_bytes: u64,
    max_files: usize,
    ttl_secs: i64,
    tmp_seq: u64,
}

impl TileCacheIndex {
    fn new(
        cache_dir: Option<PathBuf>,
        max_bytes: u64,
        max_files: usize,
        ttl_secs: i64,
        init_now_unix: i64,
    ) -> Self {
        let mut idx = Self {
            entries: BTreeMap::new(),
            total_bytes: 0,
            cache_dir,
            max_bytes,
            max_files,
            ttl_secs,
            tmp_seq: 0,
        };
        idx.hydrate_from_disk(init_now_unix);
        idx
    }

    fn tile_file_path(base: &std::path::Path, key: TileKey) -> PathBuf {
        base.join(key.0.to_string())
            .join(key.1.to_string())
            .join(format!("{}.png", key.2))
    }

    /// Hydrates cached tile index from disk on boot strictly using `ClockPort` (`init_now_unix`)
    /// — ZERO OS filesystem `mtime` dependency (`QA-ADR07-01`).
    fn hydrate_from_disk(&mut self, init_now_unix: i64) {
        let Some(ref root) = self.cache_dir else {
            return;
        };
        let Ok(z_entries) = std::fs::read_dir(root) else {
            return;
        };
        let mut discovered: Vec<(TileKey, usize)> = Vec::new();
        for z_entry in z_entries.flatten() {
            let z_name = z_entry.file_name();
            let Some(z_str) = z_name.to_str() else {
                continue;
            };
            let Ok(x_entries) = std::fs::read_dir(z_entry.path()) else {
                continue;
            };
            for x_entry in x_entries.flatten() {
                let x_name = x_entry.file_name();
                let Some(x_str) = x_name.to_str() else {
                    continue;
                };
                let Ok(y_entries) = std::fs::read_dir(x_entry.path()) else {
                    continue;
                };
                for y_entry in y_entries.flatten() {
                    let y_name = y_entry.file_name();
                    let Some(y_str) = y_name.to_str() else {
                        continue;
                    };
                    let Some(key) = parse_canonical_tile_coords(z_str, x_str, y_str) else {
                        continue;
                    };
                    let Ok(meta) = y_entry.metadata() else {
                        continue;
                    };
                    if !meta.is_file() || meta.len() as usize > MAP_TILE_MAX_BYTES {
                        continue;
                    }
                    discovered.push((key, meta.len() as usize));
                }
            }
        }
        discovered.sort_by_key(|(k, _)| *k);
        for (key, byte_len) in discovered {
            self.entries.insert(
                key,
                TileCacheEntry {
                    cached_at_unix: init_now_unix,
                    last_accessed_at_unix: init_now_unix,
                    byte_len,
                    inline_bytes: None,
                },
            );
            self.total_bytes = self.total_bytes.saturating_add(byte_len as u64);
        }
        self.evict_lru_if_needed(None);
    }

    fn read_entry_bytes(&self, key: TileKey, entry: &TileCacheEntry) -> Option<Vec<u8>> {
        if let Some(ref bytes) = entry.inline_bytes {
            return Some(bytes.clone());
        }
        let root = self.cache_dir.as_ref()?;
        let path = Self::tile_file_path(root, key);
        let bytes = std::fs::read(path).ok()?;
        if validate_tile_png_payload(&bytes, "tile-cache-read").is_err() {
            return None;
        }
        Some(bytes)
    }

    /// Returns cached bytes if present and strictly fresh (`now_unix - cached_at_unix < ttl_secs`),
    /// updating `last_accessed_at_unix = now_unix` via `ClockPort`.
    fn get_fresh(&mut self, key: TileKey, now_unix: i64) -> Option<Vec<u8>> {
        let is_fresh = self.entries.get(&key).is_some_and(|e| {
            now_unix >= e.cached_at_unix && now_unix.saturating_sub(e.cached_at_unix) < self.ttl_secs
        });
        if !is_fresh {
            return None;
        }
        let bytes = {
            let entry = self.entries.get(&key)?;
            self.read_entry_bytes(key, entry)?
        };
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.last_accessed_at_unix = now_unix;
        }
        Some(bytes)
    }

    /// Returns stale cached bytes (if present) for upstream outage / 429 resilience.
    fn get_stale(&mut self, key: TileKey, now_unix: i64) -> Option<Vec<u8>> {
        let bytes = {
            let entry = self.entries.get(&key)?;
            self.read_entry_bytes(key, entry)?
        };
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.last_accessed_at_unix = now_unix;
        }
        Some(bytes)
    }

    /// Atomically persists (when `cache_dir` is set) and indexes tile bytes, enforcing both
    /// `max_bytes` and `max_files` via deterministic `ClockPort` LRU eviction with ascending
    /// `(z, x, y)` tie-breaker (`QA-ADR07-01`).
    fn insert(&mut self, key: TileKey, bytes: Vec<u8>, now_unix: i64) {
        let byte_len = bytes.len();
        let inline_bytes = if let Some(ref root) = self.cache_dir {
            let dest = Self::tile_file_path(root, key);
            if let Some(parent) = dest.parent() {
                if std::fs::create_dir_all(parent).is_err() {
                    return;
                }
            }
            self.tmp_seq = self.tmp_seq.saturating_add(1);
            let tmp = dest.with_extension(format!("png.tmp.{}", self.tmp_seq));
            if std::fs::write(&tmp, &bytes).is_err() {
                let _ = std::fs::remove_file(&tmp);
                return;
            }
            if std::fs::rename(&tmp, &dest).is_err() {
                let _ = std::fs::remove_file(&tmp);
                return;
            }
            None
        } else {
            Some(bytes)
        };

        if let Some(prev) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.byte_len as u64);
        }
        self.entries.insert(
            key,
            TileCacheEntry {
                cached_at_unix: now_unix,
                last_accessed_at_unix: now_unix,
                byte_len,
                inline_bytes,
            },
        );
        self.total_bytes = self.total_bytes.saturating_add(byte_len as u64);
        self.evict_lru_if_needed(Some(key));
    }

    fn evict_lru_if_needed(&mut self, protected_key: Option<TileKey>) {
        while (self.total_bytes > self.max_bytes || self.entries.len() > self.max_files)
            && self.entries.len() > usize::from(protected_key.is_some())
        {
            let victim = self
                .entries
                .iter()
                .filter(|&(&k, _)| Some(k) != protected_key)
                .min_by_key(|&(&k, entry)| (entry.last_accessed_at_unix, k))
                .map(|(&k, _)| k);
            let Some(victim_key) = victim else {
                break;
            };
            if let Some(removed) = self.entries.remove(&victim_key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.byte_len as u64);
                if let Some(ref root) = self.cache_dir {
                    let path = Self::tile_file_path(root, victim_key);
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }
}

/// Strictly `ClockPort`-backed outbound upstream token bucket & `Retry-After` cooldown.
struct OutboundTileRateLimiter {
    tokens: i64,
    last_refill_unix: i64,
    cooldown_until_unix: i64,
}

impl OutboundTileRateLimiter {
    fn new(init_now_unix: i64) -> Self {
        Self {
            tokens: i64::from(MAP_TILE_UPSTREAM_BURST_CAPACITY),
            last_refill_unix: init_now_unix,
            cooldown_until_unix: 0,
        }
    }

    fn try_acquire(&mut self, now_unix: i64) -> bool {
        if now_unix < self.cooldown_until_unix {
            return false;
        }
        if now_unix > self.last_refill_unix {
            let elapsed = now_unix.saturating_sub(self.last_refill_unix);
            let refill = elapsed.saturating_mul(i64::from(MAP_TILE_UPSTREAM_TOKENS_PER_SEC));
            self.tokens = self
                .tokens
                .saturating_add(refill)
                .min(i64::from(MAP_TILE_UPSTREAM_BURST_CAPACITY));
            self.last_refill_unix = now_unix;
        }
        if self.tokens < 1 {
            return false;
        }
        self.tokens -= 1;
        true
    }

    fn arm_cooldown(&mut self, now_unix: i64, retry_after_secs: u64) {
        let clamped = retry_after_secs.clamp(1, 3_600) as i64;
        let until = now_unix.saturating_add(clamped);
        if until > self.cooldown_until_unix {
            self.cooldown_until_unix = until;
        }
    }
}

/// Bounded volatile RAM per-client-IP rate limiter (`120 req/min`, `<= 4_096` IPs, `24 h` TTL).
#[derive(Default)]
struct TileClientIpRateLimiter {
    entries: HashMap<String, (i64, Vec<i64>)>,
}

impl TileClientIpRateLimiter {
    fn try_consume(&mut self, ip_key: &str, now_unix: i64) -> bool {
        if self.entries.len() >= MAP_TILE_CLIENT_IP_MAX_ENTRIES && !self.entries.contains_key(ip_key)
        {
            self.entries.retain(|_, (last_seen, _)| {
                now_unix.saturating_sub(*last_seen) < MAP_TILE_CLIENT_IP_TTL_SECONDS
            });
            if self.entries.len() >= MAP_TILE_CLIENT_IP_MAX_ENTRIES {
                return false;
            }
        }
        let (last_seen, window) = self
            .entries
            .entry(ip_key.to_string())
            .or_insert_with(|| (now_unix, Vec::new()));
        *last_seen = now_unix;
        window.retain(|&ts| now_unix.saturating_sub(ts) < 60);
        if window.len() >= MAP_TILE_CLIENT_IP_MAX_REQ_PER_MIN {
            return false;
        }
        window.push(now_unix);
        true
    }
}

struct InFlightSlot {
    tx: broadcast::Sender<Result<Vec<u8>, TileProxyError>>,
    waiter_count: Arc<AtomicUsize>,
}

struct InFlightCleanupGuard<'a> {
    inflight: &'a Mutex<HashMap<TileKey, InFlightSlot>>,
    changed_notify: &'a Notify,
    key: TileKey,
    armed: bool,
}

impl Drop for InFlightCleanupGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            if let Ok(mut g) = self.inflight.lock() {
                g.remove(&self.key);
            }
            self.changed_notify.notify_waiters();
        }
    }
}

/// Core stateful Tile Proxy engine owned by `RelayAppState`.
pub struct MapTileProxy {
    clock: Arc<dyn ClockPort>,
    upstream: Arc<dyn TileUpstreamPort>,
    cache: Mutex<TileCacheIndex>,
    inflight: Mutex<HashMap<TileKey, InFlightSlot>>,
    outbound_limiter: Mutex<OutboundTileRateLimiter>,
    client_ip_limiter: Mutex<TileClientIpRateLimiter>,
    upstream_semaphore: Semaphore,
    waiter_joined_notify: Arc<Notify>,
    inflight_changed_notify: Arc<Notify>,
    hits_total: AtomicU64,
    misses_total: AtomicU64,
    inflight_rejected_total: AtomicU64,
    upstream_429_total: AtomicU64,
}

impl MapTileProxy {
    #[must_use]
    pub fn new(
        config: &RelayMapConfig,
        clock: Arc<dyn ClockPort>,
        upstream: Arc<dyn TileUpstreamPort>,
    ) -> Self {
        let now = clock.now_unix();
        Self {
            clock,
            upstream,
            cache: Mutex::new(TileCacheIndex::new(
                config.tile_cache_dir.clone(),
                config.tile_cache_max_bytes,
                config.tile_cache_max_files,
                config.tile_cache_ttl_secs,
                now,
            )),
            inflight: Mutex::new(HashMap::new()),
            outbound_limiter: Mutex::new(OutboundTileRateLimiter::new(now)),
            client_ip_limiter: Mutex::new(TileClientIpRateLimiter::default()),
            upstream_semaphore: Semaphore::new(MAP_TILE_MAX_UPSTREAM_CONCURRENCY),
            waiter_joined_notify: Arc::new(Notify::new()),
            inflight_changed_notify: Arc::new(Notify::new()),
            hits_total: AtomicU64::new(0),
            misses_total: AtomicU64::new(0),
            inflight_rejected_total: AtomicU64::new(0),
            upstream_429_total: AtomicU64::new(0),
        }
    }

    pub fn try_consume_client_ip_quota(&self, ip_key: &str, now_unix: i64) -> bool {
        self.client_ip_limiter
            .lock()
            .is_ok_and(|mut lim| lim.try_consume(ip_key, now_unix))
    }

    #[must_use]
    pub fn cache_total_bytes(&self) -> u64 {
        self.cache.lock().map(|g| g.total_bytes).unwrap_or(0)
    }

    #[must_use]
    pub fn cache_entry_count(&self) -> usize {
        self.cache.lock().map(|g| g.entries.len()).unwrap_or(0)
    }

    #[must_use]
    pub fn cached_keys(&self) -> Vec<TileKey> {
        self.cache
            .lock()
            .map(|g| g.entries.keys().copied().collect())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn inflight_count(&self) -> usize {
        self.inflight.lock().map(|g| g.len()).unwrap_or(0)
    }

    #[must_use]
    pub fn waiter_count_for(&self, z: u8, x: u32, y: u32) -> usize {
        self.inflight
            .lock()
            .ok()
            .and_then(|g| g.get(&(z, x, y)).map(|s| s.waiter_count.load(Ordering::SeqCst)))
            .unwrap_or(0)
    }

    #[must_use]
    pub fn waiter_joined_notify(&self) -> Arc<Notify> {
        self.waiter_joined_notify.clone()
    }

    #[must_use]
    pub fn inflight_changed_notify(&self) -> Arc<Notify> {
        self.inflight_changed_notify.clone()
    }

    #[must_use]
    pub fn hits_total(&self) -> u64 {
        self.hits_total.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn misses_total(&self) -> u64 {
        self.misses_total.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn inflight_rejected_total(&self) -> u64 {
        self.inflight_rejected_total.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn upstream_429_total(&self) -> u64 {
        self.upstream_429_total.load(Ordering::SeqCst)
    }

    /// Serves a validated in-bbox tile `(z, x, y)` from the `ClockPort`-driven cache or
    /// coalesces concurrent cache misses onto a single upstream fetch (`<= 64` cap).
    pub async fn get_or_fetch_tile(
        &self,
        z: u8,
        x: u32,
        y: u32,
        trace_id: &str,
    ) -> Result<Vec<u8>, TileProxyError> {
        let key = (z, x, y);
        let now = self.clock.now_unix();

        // 1. Fast fresh cache hit (updates ClockPort last_accessed_at_unix; 0 upstream calls)
        if let Ok(mut cache) = self.cache.lock() {
            if let Some(bytes) = cache.get_fresh(key, now) {
                self.hits_total.fetch_add(1, Ordering::SeqCst);
                return Ok(bytes);
            }
        }
        self.misses_total.fetch_add(1, Ordering::SeqCst);

        // 2. Single-flight registration (coalesce identical keys; cap distinct in-flight keys at 64)
        enum FlightRole {
            Leader(broadcast::Sender<Result<Vec<u8>, TileProxyError>>),
            Follower(broadcast::Receiver<Result<Vec<u8>, TileProxyError>>),
        }

        let role = {
            let Ok(mut inflight) = self.inflight.lock() else {
                return Err(TileProxyError::UpstreamUnavailable);
            };
            if let Some(slot) = inflight.get(&key) {
                let rx = slot.tx.subscribe();
                slot.waiter_count.fetch_add(1, Ordering::SeqCst);
                self.waiter_joined_notify.notify_waiters();
                FlightRole::Follower(rx)
            } else {
                if inflight.len() >= MAP_TILE_MAX_INFLIGHT_KEYS {
                    self.inflight_rejected_total.fetch_add(1, Ordering::SeqCst);
                    return Err(TileProxyError::Overloaded);
                }
                let (tx, _rx) = broadcast::channel(1);
                inflight.insert(
                    key,
                    InFlightSlot {
                        tx: tx.clone(),
                        waiter_count: Arc::new(AtomicUsize::new(0)),
                    },
                );
                self.inflight_changed_notify.notify_waiters();
                FlightRole::Leader(tx)
            }
        };

        match role {
            FlightRole::Follower(mut rx) => match rx.recv().await {
                Ok(result) => result,
                Err(_) => Err(TileProxyError::UpstreamUnavailable),
            },
            FlightRole::Leader(tx) => {
                let mut cleanup = InFlightCleanupGuard {
                    inflight: &self.inflight,
                    changed_notify: &self.inflight_changed_notify,
                    key,
                    armed: true,
                };
                let outcome = self.execute_leader_fetch(key, trace_id).await;
                cleanup.armed = false;
                if let Ok(mut inflight) = self.inflight.lock() {
                    inflight.remove(&key);
                }
                self.inflight_changed_notify.notify_waiters();
                let _ = tx.send(outcome.clone());
                outcome
            }
        }
    }

    async fn execute_leader_fetch(
        &self,
        key: TileKey,
        trace_id: &str,
    ) -> Result<Vec<u8>, TileProxyError> {
        // Re-check fresh cache in case a racing leader just populated it
        let now_pre = self.clock.now_unix();
        if let Ok(mut cache) = self.cache.lock() {
            if let Some(bytes) = cache.get_fresh(key, now_pre) {
                return Ok(bytes);
            }
        }

        // Acquire bounded upstream socket concurrency permit (max 2 concurrent upstream fetches)
        let Ok(_permit) = self.upstream_semaphore.acquire().await else {
            return Err(TileProxyError::UpstreamUnavailable);
        };

        // Check ClockPort-backed outbound token bucket & Retry-After cooldown
        let now_fetch = self.clock.now_unix();
        let allowed = self
            .outbound_limiter
            .lock()
            .is_ok_and(|mut lim| lim.try_acquire(now_fetch));
        if !allowed {
            if let Ok(mut cache) = self.cache.lock() {
                if let Some(stale) = cache.get_stale(key, now_fetch) {
                    return Ok(stale);
                }
            }
            return Err(TileProxyError::UpstreamRateLimited);
        }

        let upstream = self.upstream.clone();
        let trace_owned = trace_id.to_string();
        let fetch_res = tokio::task::spawn_blocking(move || {
            upstream.fetch_tile_png(key.0, key.1, key.2, &trace_owned)
        })
        .await;

        let now_post = self.clock.now_unix();
        match fetch_res {
            Ok(Ok(bytes)) => {
                if validate_tile_png_payload(&bytes, trace_id).is_err() {
                    return Err(TileProxyError::InvalidUpstreamPayload);
                }
                if let Ok(mut cache) = self.cache.lock() {
                    cache.insert(key, bytes.clone(), now_post);
                }
                Ok(bytes)
            }
            Ok(Err(dom_err)) => {
                if dom_err.code == ErrorCode::RelayRateLimited {
                    let retry_after = parse_retry_after_from_detail(dom_err.safe_detail.as_deref());
                    if let Ok(mut lim) = self.outbound_limiter.lock() {
                        lim.arm_cooldown(now_post, retry_after);
                    }
                    self.upstream_429_total.fetch_add(1, Ordering::SeqCst);
                    if let Ok(mut cache) = self.cache.lock() {
                        if let Some(stale) = cache.get_stale(key, now_post) {
                            return Ok(stale);
                        }
                    }
                    return Err(TileProxyError::UpstreamRateLimited);
                }
                if matches!(
                    dom_err.code,
                    ErrorCode::WalletLnurlSsrfBlocked
                        | ErrorCode::PushSsrfBlocked
                        | ErrorCode::BlossomSsrfBlocked
                ) {
                    return Err(TileProxyError::UpstreamSsrfBlocked);
                }
                // Upstream network/5xx outage: serve stale cached tile if available
                if let Ok(mut cache) = self.cache.lock() {
                    if let Some(stale) = cache.get_stale(key, now_post) {
                        return Ok(stale);
                    }
                }
                Err(TileProxyError::UpstreamUnavailable)
            }
            Err(_) => Err(TileProxyError::UpstreamUnavailable),
        }
    }
}

fn parse_retry_after_from_detail(detail: Option<&str>) -> u64 {
    let Some(text) = detail else {
        return 60;
    };
    for token in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        if let Some(val) = token.strip_prefix("retry_after=") {
            if let Ok(secs) = val.parse::<u64>() {
                return secs.clamp(1, 3_600);
            }
        }
    }
    60
}

fn error_tile_response(status: StatusCode) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::HeaderName::from_static("cross-origin-resource-policy"),
                HeaderValue::from_static("same-origin"),
            ),
        ],
    )
        .into_response()
}

async fn handle_tile_request(
    state: Arc<RelayAppState>,
    path_coords: (String, String, String),
    uri: Uri,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    head_only: bool,
) -> Response {
    let (z_str, x_str, y_png) = path_coords;
    // 1. Reject any non-empty query string (defeats cache-busting DoS — ADR-0007 §4.2)
    if uri.query().is_some_and(|q| !q.is_empty()) {
        return error_tile_response(StatusCode::BAD_REQUEST);
    }

    // 2. Fail closed when FF_MAP_TILE_PROXY_ENABLED is false (default)
    if !state.map_config.tile_proxy_enabled {
        return error_tile_response(StatusCode::NOT_FOUND);
    }

    // 3. Defense-in-depth canonical integer path validation (z=10..=17, no leading zeros)
    let Some((z, x, y)) = parse_canonical_tile_coords(&z_str, &x_str, &y_png) else {
        return error_tile_response(StatusCode::NOT_FOUND);
    };

    // 4. Geographic bounding-box gate (out-of-bbox -> 404, 0 upstream calls, 0 disk writes)
    let Some(bbox) = state.map_config.bbox else {
        return error_tile_response(StatusCode::NOT_FOUND);
    };
    if !bbox.contains_tile(z, x, y) {
        return error_tile_response(StatusCode::NOT_FOUND);
    }

    // 5. Per-client-IP rate limiter strictly reusing extract_public_discovery_ip_key (`SEC-ADR07-04`)
    let ip_key = extract_public_discovery_ip_key(
        &headers,
        connect_info.map(|Extension(ci)| ci),
        state.trusted_proxy_ip,
    );
    let now = state.clock.now_unix();
    if !state.map_tile_proxy.try_consume_client_ip_quota(&ip_key, now) {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::RelayRateLimited);
        return error_tile_response(StatusCode::TOO_MANY_REQUESTS);
    }

    // 6. Serve from ClockPort LRU cache or coalesced single-flight upstream fetch
    match state
        .map_tile_proxy
        .get_or_fetch_tile(z, x, y, "map-tile")
        .await
    {
        Ok(bytes) => {
            let content_len = bytes.len();
            let body = if head_only {
                Body::empty()
            } else {
                Body::from(bytes)
            };
            let mut builder = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, HeaderValue::from_static("image/png"))
                .header(
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                )
                .header(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=604800, stale-while-revalidate=86400"),
                )
                .header(
                    header::HeaderName::from_static("cross-origin-resource-policy"),
                    HeaderValue::from_static("same-origin"),
                );
            if let Ok(len_hdr) = HeaderValue::from_str(&content_len.to_string()) {
                builder = builder.header(header::CONTENT_LENGTH, len_hdr);
            }
            builder
                .body(body)
                .unwrap_or_else(|_| error_tile_response(StatusCode::INTERNAL_SERVER_ERROR))
        }
        Err(TileProxyError::Overloaded) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayRateLimited);
            error_tile_response(StatusCode::SERVICE_UNAVAILABLE)
        }
        Err(TileProxyError::UpstreamRateLimited) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayRateLimited);
            error_tile_response(StatusCode::SERVICE_UNAVAILABLE)
        }
        Err(TileProxyError::UpstreamSsrfBlocked) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::WalletLnurlSsrfBlocked);
            error_tile_response(StatusCode::BAD_GATEWAY)
        }
        Err(TileProxyError::InvalidUpstreamPayload) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::BlossomMimeRejected);
            error_tile_response(StatusCode::BAD_GATEWAY)
        }
        Err(TileProxyError::UpstreamUnavailable) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayUnreachable);
            error_tile_response(StatusCode::BAD_GATEWAY)
        }
    }
}

/// Axum `GET /tiles/{z}/{x}/{y_png}` handler (`ADR-0007` §4.2).
pub async fn tile_get_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(path_coords): Path<(String, String, String)>,
    uri: Uri,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    handle_tile_request(state, path_coords, uri, headers, connect_info, false).await
}

/// Axum `HEAD /tiles/{z}/{x}/{y_png}` handler (`ADR-0007` §4.2).
pub async fn tile_head_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(path_coords): Path<(String, String, String)>,
    uri: Uri,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    handle_tile_request(state, path_coords, uri, headers, connect_info, true).await
}
