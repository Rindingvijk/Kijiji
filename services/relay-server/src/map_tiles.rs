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
    ssrf::{
        validate_lnurl_https_url, validate_resolved_dial_ips_with_code, ValidatedHttpsUrl,
        REQUIRED_HTTPS_PORT,
    },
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
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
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
/// Default pinned OpenStreetMap Overpass API endpoint (`ADR-0007` §9.1).
pub const DEFAULT_OSM_OVERPASS_URL: &str = "https://overpass-api.de/api/interpreter";
/// Canonical 8-byte PNG file signature (`\x89PNG\r\n\x1a\n`).
pub const PNG_MAGIC_HEADER: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Strict allowlisted community map radius presets (`ADR-0007` §9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AllowedMapRadius {
    Radius500m = 500,
    Radius1km = 1_000,
    Radius5km = 5_000,
    Radius10km = 10_000,
}

impl AllowedMapRadius {
    pub const ALL_METERS: [u32; 4] = [500, 1_000, 5_000, 10_000];

    #[must_use]
    pub const fn from_meters(meters: u32) -> Option<Self> {
        match meters {
            500 => Some(Self::Radius500m),
            1_000 => Some(Self::Radius1km),
            5_000 => Some(Self::Radius5km),
            10_000 => Some(Self::Radius10km),
            _ => None,
        }
    }

    #[must_use]
    pub const fn meters(self) -> u32 {
        self as u32
    }

    /// Returns `(min_zoom, default_zoom, max_zoom)` per `ADR-0007` §9.2.
    #[must_use]
    pub const fn zoom_bounds(self) -> (u8, u8, u8) {
        match self {
            Self::Radius500m => (15, 16, 17),
            Self::Radius1km => (14, 15, 17),
            Self::Radius5km => (12, 13, 17),
            Self::Radius10km => (11, 13, 17),
        }
    }
}

/// Pure deterministic radius-to-bbox and zoom-lock calculator (`ADR-0007` §9.2).
/// Strictly allowlists `radius_meters ∈ {500, 1000, 5000, 10000}`, computes WGS-84 deltas,
/// and clamps to Web-Mercator bounds AND the `<= 1.0° × 1.0°` span cap (`MAP_BBOX_MAX_SPAN_DEGREES_E5`).
pub fn bbox_and_zoom_for_radius(
    center_lat_e5: i32,
    center_lon_e5: i32,
    radius_meters: u32,
    trace_id: &str,
) -> Result<(MapBoundingBox, u8, u8, u8), DomainError> {
    if !(MAP_LAT_E5_MIN..=MAP_LAT_E5_MAX).contains(&center_lat_e5)
        || !(MAP_LON_E5_MIN..=MAP_LON_E5_MAX).contains(&center_lon_e5)
    {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("community map center coordinates out of valid WGS-84 Mercator range"));
    }
    let Some(allowed) = AllowedMapRadius::from_meters(radius_meters) else {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("radius_meters must be one of 500, 1000, 5000, 10000"));
    };

    let center_lat = f64::from(center_lat_e5) / 100_000.0;
    let radius_m = f64::from(allowed.meters());
    let lat_delta = radius_m / 111_320.0;
    let cos_lat = center_lat.to_radians().cos().abs().max(0.1);
    let lon_delta = radius_m / (111_320.0 * cos_lat);

    let half_lat_e5 = ((lat_delta * 100_000.0).round() as i32)
        .clamp(1, MAP_BBOX_MAX_SPAN_DEGREES_E5 / 2);
    let half_lon_e5 = ((lon_delta * 100_000.0).round() as i32)
        .clamp(1, MAP_BBOX_MAX_SPAN_DEGREES_E5 / 2);

    let mut min_lat_e5 = center_lat_e5
        .saturating_sub(half_lat_e5)
        .clamp(MAP_LAT_E5_MIN, MAP_LAT_E5_MAX);
    let mut max_lat_e5 = center_lat_e5
        .saturating_add(half_lat_e5)
        .clamp(MAP_LAT_E5_MIN, MAP_LAT_E5_MAX);
    let mut min_lon_e5 = center_lon_e5
        .saturating_sub(half_lon_e5)
        .clamp(MAP_LON_E5_MIN, MAP_LON_E5_MAX);
    let mut max_lon_e5 = center_lon_e5
        .saturating_add(half_lon_e5)
        .clamp(MAP_LON_E5_MIN, MAP_LON_E5_MAX);

    if min_lat_e5 >= max_lat_e5 {
        if max_lat_e5 < MAP_LAT_E5_MAX {
            max_lat_e5 = min_lat_e5 + 1;
        } else {
            min_lat_e5 = max_lat_e5 - 1;
        }
    }
    if min_lon_e5 >= max_lon_e5 {
        if max_lon_e5 < MAP_LON_E5_MAX {
            max_lon_e5 = min_lon_e5 + 1;
        } else {
            min_lon_e5 = max_lon_e5 - 1;
        }
    }

    let bbox = MapBoundingBox::from_e5(min_lat_e5, min_lon_e5, max_lat_e5, max_lon_e5, trace_id)?;
    let (min_zoom, default_zoom, max_zoom) = allowed.zoom_bounds();
    Ok((bbox, min_zoom, default_zoom, max_zoom))
}

/// Live effective community map configuration hydrated from DB `community_map_config` on boot
/// (falling back to env `RelayMapConfig` when unconfigured) and atomically updated via `/admin/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveMapConfig {
    pub tile_proxy_enabled: bool,
    pub osm_sync_enabled: bool,
    pub bbox: Option<MapBoundingBox>,
    pub center_lat_e5: Option<i32>,
    pub center_lon_e5: Option<i32>,
    pub radius_meters: Option<u32>,
    pub min_zoom: u8,
    pub default_zoom: Option<u8>,
    pub max_zoom: u8,
    pub last_osm_sync_unix: Option<i64>,
    pub updated_at_unix: Option<i64>,
    pub updated_by_pubkey: Option<String>,
    pub configured_in_db: bool,
}

impl EffectiveMapConfig {
    #[must_use]
    pub fn from_env_fallback(cfg: &RelayMapConfig) -> Self {
        let (center_lat_e5, center_lon_e5) = match cfg.bbox {
            Some(b) => (
                Some(b.min_lat_e5 + (b.max_lat_e5 - b.min_lat_e5) / 2),
                Some(b.min_lon_e5 + (b.max_lon_e5 - b.min_lon_e5) / 2),
            ),
            None => (None, None),
        };
        Self {
            tile_proxy_enabled: cfg.tile_proxy_enabled,
            osm_sync_enabled: cfg.osm_sync_enabled || cfg.btcmap_sync_enabled,
            bbox: cfg.bbox,
            center_lat_e5,
            center_lon_e5,
            radius_meters: None,
            min_zoom: MAP_TILE_MIN_ZOOM,
            default_zoom: None,
            max_zoom: MAP_TILE_MAX_ZOOM,
            last_osm_sync_unix: None,
            updated_at_unix: None,
            updated_by_pubkey: None,
            configured_in_db: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_db_row(
        center_lat_e5: i32,
        center_lon_e5: i32,
        radius_meters: u32,
        tile_proxy_enabled: bool,
        osm_sync_enabled: bool,
        last_osm_sync_unix: Option<i64>,
        updated_at_unix: i64,
        updated_by_pubkey: String,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        let (bbox, min_zoom, default_zoom, max_zoom) =
            bbox_and_zoom_for_radius(center_lat_e5, center_lon_e5, radius_meters, trace_id)?;
        Ok(Self {
            tile_proxy_enabled,
            osm_sync_enabled,
            bbox: Some(bbox),
            center_lat_e5: Some(center_lat_e5),
            center_lon_e5: Some(center_lon_e5),
            radius_meters: Some(radius_meters),
            min_zoom,
            default_zoom: Some(default_zoom),
            max_zoom,
            last_osm_sync_unix,
            updated_at_unix: Some(updated_at_unix),
            updated_by_pubkey: Some(updated_by_pubkey),
            configured_in_db: true,
        })
    }

    #[must_use]
    pub fn to_bbox_dto(&self) -> Option<MapBoundingBoxDto> {
        let bbox = self.bbox?;
        let mut dto = bbox.to_dto();
        if let (Some(clat), Some(clon)) = (self.center_lat_e5, self.center_lon_e5) {
            dto.center_lat = f64::from(clat) / 100_000.0;
            dto.center_lon = f64::from(clon) / 100_000.0;
        }
        dto.min_zoom = self.min_zoom;
        dto.max_zoom = self.max_zoom;
        dto.radius_meters = self.radius_meters;
        dto.default_zoom = self.default_zoom;
        Some(dto)
    }
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius_meters: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_zoom: Option<u8>,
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
            radius_meters: None,
            default_zoom: None,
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
    /// Legacy `FF_MAP_BTCMAP_SYNC_ENABLED` env alias (defaults strictly to `false`).
    pub btcmap_sync_enabled: bool,
    /// `FF_MAP_OSM_SYNC_ENABLED` (default `true`; pure OpenStreetMap Overpass sync per `ADR-0007` §9.1).
    pub osm_sync_enabled: bool,
    /// `FF_MAP_OSM_PUBLISH_ENABLED` (defaults strictly to `false`).
    pub osm_publish_enabled: bool,
    /// `PCA_MAP_BBOX` (`"min_lat,min_lon,max_lat,max_lon"`). Mandatory when any map feature is enabled.
    pub bbox: Option<MapBoundingBox>,
    /// `PCA_TILE_UPSTREAM_BASE_URL` (default `https://tile.openstreetmap.org`; Tier-1 SSRF validated).
    pub tile_upstream_base_url: String,
    /// `PCA_OSM_OVERPASS_URL` (default `https://overpass-api.de/api/interpreter`; Tier-1 SSRF validated).
    pub osm_overpass_url: String,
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
            osm_sync_enabled: true,
            osm_publish_enabled: false,
            bbox: None,
            tile_upstream_base_url: DEFAULT_TILE_UPSTREAM_BASE_URL.to_string(),
            osm_overpass_url: DEFAULT_OSM_OVERPASS_URL.to_string(),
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
        let osm_sync_enabled = match get_env("FF_MAP_OSM_SYNC_ENABLED") {
            None => defaults.osm_sync_enabled,
            Some(raw) => parse_strict_map_bool(
                &raw,
                "FF_MAP_OSM_SYNC_ENABLED must be strictly 'true' or 'false'",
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
                if validated.path_and_query != "/" {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail(
                        "PCA_TILE_UPSTREAM_BASE_URL must be a bare https://<public_fqdn> origin (no path or query)",
                    ));
                }
                format!("https://{}", validated.fqdn)
            }
        };

        let osm_overpass_url = match get_env("PCA_OSM_OVERPASS_URL") {
            None => defaults.osm_overpass_url,
            Some(raw) => {
                let validated = validate_lnurl_https_url(&raw, trace_id).map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("PCA_OSM_OVERPASS_URL must be a valid HTTPS public FQDN endpoint")
                })?;
                format!("https://{}{}", validated.fqdn, validated.path_and_query)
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
            osm_sync_enabled,
            osm_publish_enabled,
            bbox,
            tile_upstream_base_url,
            osm_overpass_url,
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
        let validated_upstream =
            validate_tile_upstream_url(&self.tile_upstream_base_url, trace_id).map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("tile_upstream_base_url failed Tier-1 SSRF HTTPS public-FQDN validation")
            })?;
        if validated_upstream.path_and_query != "/" {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("tile_upstream_base_url must be a bare https://<public_fqdn> origin"));
        }
        validate_lnurl_https_url(&self.osm_overpass_url, trace_id).map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("osm_overpass_url failed Tier-1 SSRF HTTPS public-FQDN validation")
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

/// End-to-end hard deadline for a single outbound HTTPS tile upstream request (`8 s`, `ADR-0007` §4.2).
pub const MAP_TILE_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(8);
const MAP_TILE_MAX_HEADER_BUF_BYTES: usize = 16 * 1024;
const MAP_TILE_MAX_RESPONSE_HEADERS: usize = 64;
const MAP_TILE_MAX_CHUNK_LINE_BYTES: usize = 64;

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

/// Live pure-Rust SSRF-pinned HTTPS/1.1 [`TileUpstreamPort`] (`ADR-0007` §4.2):
/// - Validates upstream URL via Tier-1 `validate_tile_upstream_url` (HTTPS port 443, public FQDN)
/// - Resolves DNS via `tokio::net::lookup_host` and pins a single validated public IP via
///   `validate_tile_upstream_dial_ips`, dialing the exact IP socket to defeat DNS rebinding
/// - Enforces strict TLS 1.3/1.2 via `rustls` (`ring` + `webpki-roots`, `alpn = ["http/1.1"]`,
///   SNI = canonical public FQDN)
/// - Sends minimal `GET /{z}/{x}/{y}.png` with identifying `User-Agent` (ZERO client headers)
/// - Enforces `max_redirects = 0`, `8 s` hard timeout, `<= 256 KiB` body cap (Content-Length &
///   chunked transfer encoding), and 8-byte PNG magic validation.
#[derive(Clone)]
pub struct PinnedHttpsTileUpstream {
    upstream_fqdn: String,
    tls_connector: tokio_rustls::TlsConnector,
    #[cfg(test)]
    dial_override: Option<SocketAddr>,
    request_timeout: Duration,
}

impl fmt::Debug for PinnedHttpsTileUpstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(test)]
        let has_dial_override = self.dial_override.is_some();
        #[cfg(not(test))]
        let has_dial_override = false;
        f.debug_struct("PinnedHttpsTileUpstream")
            .field("upstream_fqdn", &self.upstream_fqdn)
            .field("has_dial_override", &has_dial_override)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl PinnedHttpsTileUpstream {
    /// Constructs a production SSRF-pinned HTTPS tile upstream backed by Mozilla `webpki-roots`
    /// and strict TLS 1.3/1.2 (`ring` crypto provider).
    pub fn new(upstream_base_url: &str, trace_id: &str) -> Result<Self, DomainError> {
        let validated = validate_tile_upstream_url(upstream_base_url, trace_id)?;
        if validated.path_and_query != "/" {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("PCA_TILE_UPSTREAM_BASE_URL must be a bare https://<public_fqdn> origin"));
        }
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed configuring TLS 1.3/1.2 rustls provider for tile upstream")
            })?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            upstream_fqdn: validated.fqdn,
            tls_connector: tokio_rustls::TlsConnector::from(Arc::new(cfg)),
            #[cfg(test)]
            dial_override: None,
            request_timeout: MAP_TILE_UPSTREAM_TIMEOUT,
        })
    }

    /// Constructs a deterministic test upstream accepting a custom `Arc<rustls::ClientConfig>` and
    /// a strictly loopback `dial_target` override. Strictly `#[cfg(test)]` so custom trust roots
    /// and dial overrides NEVER compile into production binaries (`SEC-D-05`, `CR-SD-NB06`).
    #[cfg(test)]
    fn with_tls_config_and_dial_override(
        upstream_base_url: &str,
        tls_config: Arc<rustls::ClientConfig>,
        dial_target: SocketAddr,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        let validated = validate_tile_upstream_url(upstream_base_url, trace_id)?;
        if validated.path_and_query != "/" {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("tile upstream base URL must be a bare https://<public_fqdn> origin"));
        }
        if !dial_target.ip().is_loopback() {
            return Err(DomainError::new(
                ErrorCode::WalletLnurlSsrfBlocked,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("tile upstream dial override is restricted strictly to loopback addresses"));
        }
        Ok(Self {
            upstream_fqdn: validated.fqdn,
            tls_connector: tokio_rustls::TlsConnector::from(tls_config),
            dial_override: Some(dial_target),
            request_timeout: MAP_TILE_UPSTREAM_TIMEOUT,
        })
    }

    /// Overrides the per-request timeout (clamped to `>= 50 ms` and `<= 8 s`) for deterministic tests.
    #[cfg(test)]
    #[must_use]
    fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout.clamp(Duration::from_millis(50), MAP_TILE_UPSTREAM_TIMEOUT);
        self
    }

    /// Injectable post-DNS SSRF IP-pinning seam for deterministic offline DNS-rebind tests.
    pub async fn fetch_tile_png_with_resolved_ips(
        &self,
        resolved_ips: &[IpAddr],
        z: u8,
        x: u32,
        y: u32,
        trace_id: &str,
    ) -> Result<Vec<u8>, DomainError> {
        let validated_ip = validate_tile_upstream_dial_ips(resolved_ips, trace_id)?;
        let pinned_addr = SocketAddr::new(validated_ip, REQUIRED_HTTPS_PORT);
        tokio::time::timeout(
            self.request_timeout,
            self.fetch_tile_png_from_addr(pinned_addr, z, x, y, trace_id),
        )
        .await
        .map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("tile upstream HTTPS fetch exceeded request deadline")
        })?
    }

    /// Executes an SSRF-pinned HTTPS/1.1 `GET /{z}/{x}/{y}.png` fetch within `self.request_timeout`.
    pub async fn fetch_tile_png_async(
        &self,
        z: u8,
        x: u32,
        y: u32,
        trace_id: &str,
    ) -> Result<Vec<u8>, DomainError> {
        let fut = async {
            #[cfg(test)]
            let dial_override = self.dial_override;
            #[cfg(not(test))]
            let dial_override: Option<SocketAddr> = None;
            let pinned_addr = if let Some(override_addr) = dial_override {
                override_addr
            } else {
                let addrs = tokio::net::lookup_host((
                    self.upstream_fqdn.as_str(),
                    REQUIRED_HTTPS_PORT,
                ))
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("tile upstream DNS resolution failed")
                })?;
                let ips: Vec<IpAddr> = addrs.map(|sa| sa.ip()).collect();
                let validated_ip = validate_tile_upstream_dial_ips(&ips, trace_id)?;
                SocketAddr::new(validated_ip, REQUIRED_HTTPS_PORT)
            };
            self.fetch_tile_png_from_addr(pinned_addr, z, x, y, trace_id)
                .await
        };
        tokio::time::timeout(self.request_timeout, fut)
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("tile upstream HTTPS fetch exceeded 8s deadline")
            })?
    }

    async fn fetch_tile_png_from_addr(
        &self,
        pinned_addr: SocketAddr,
        z: u8,
        x: u32,
        y: u32,
        trace_id: &str,
    ) -> Result<Vec<u8>, DomainError> {
        if self.upstream_fqdn.parse::<IpAddr>().is_ok() {
            return Err(DomainError::new(
                ErrorCode::WalletLnurlSsrfBlocked,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("TLS SNI hostname must be a public DNS FQDN"));
        }
        let dns_name =
            rustls_pki_types::DnsName::try_from(self.upstream_fqdn.clone()).map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("invalid TLS DNS ServerName for tile upstream")
            })?;
        let server_name = rustls_pki_types::ServerName::DnsName(dns_name);

        let tcp = TcpStream::connect(pinned_addr).await.map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("pinned tile upstream TCP connect failed")
        })?;
        let _ = tcp.set_nodelay(true);

        let mut tls = self
            .tls_connector
            .connect(server_name, tcp)
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("tile upstream TLS handshake or certificate verification failed")
            })?;

        let raw_req = build_upstream_tile_http_request(&self.upstream_fqdn, z, x, y, None);
        execute_tile_http11_over_stream(&mut tls, &raw_req, trace_id).await
    }
}

impl TileUpstreamPort for PinnedHttpsTileUpstream {
    fn fetch_tile_png(
        &self,
        z: u8,
        x: u32,
        y: u32,
        trace_id: &str,
    ) -> Result<Vec<u8>, DomainError> {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if tokio::task::try_id().is_none() {
                return handle.block_on(self.fetch_tile_png_async(z, x, y, trace_id));
            }
            let this = self.clone();
            let trace_owned = trace_id.to_string();
            return std::thread::scope(|s| {
                s.spawn(move || {
                    handle.block_on(this.fetch_tile_png_async(z, x, y, &trace_owned))
                })
                .join()
                .unwrap_or_else(|_| {
                    Err(
                        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                            .with_detail("tile upstream fetch worker panicked"),
                    )
                })
            });
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed constructing Tokio runtime for tile upstream fetch")
            })?;
        rt.block_on(self.fetch_tile_png_async(z, x, y, trace_id))
    }
}

fn find_tile_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

fn find_tile_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

async fn execute_tile_http11_over_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    raw_req: &str,
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    stream.write_all(raw_req.as_bytes()).await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed writing HTTP/1.1 tile request")
    })?;
    stream.flush().await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed flushing HTTP/1.1 tile request")
    })?;

    // Bounded HTTP response header block read (`<= 16 KiB`)
    let mut raw_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_tile_crlf_crlf(&raw_buf) {
            if pos > MAP_TILE_MAX_HEADER_BUF_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayUnreachable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("tile upstream HTTP response headers exceeded 16 KiB cap"));
            }
            break pos;
        }
        if raw_buf.len() >= MAP_TILE_MAX_HEADER_BUF_BYTES {
            return Err(DomainError::new(
                ErrorCode::RelayUnreachable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("tile upstream HTTP response headers exceeded 16 KiB cap"));
        }
        let n = stream.read(&mut tmp).await.map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed reading tile upstream HTTP headers")
        })?;
        if n == 0 {
            return Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("tile upstream closed connection before sending HTTP headers"),
            );
        }
        raw_buf.extend_from_slice(&tmp[..n]);
    };

    let mut header_slots = [httparse::EMPTY_HEADER; MAP_TILE_MAX_RESPONSE_HEADERS];
    let mut parsed = httparse::Response::new(&mut header_slots);
    let (http_minor, status) = match parsed.parse(&raw_buf[..header_end]) {
        Ok(httparse::Status::Complete(n)) if n == header_end => {
            let code = parsed.code.ok_or_else(|| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("tile upstream HTTP response missing status code")
            })?;
            (parsed.version, code)
        }
        _ => {
            return Err(DomainError::new(
                ErrorCode::RelayUnreachable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("tile upstream HTTP response headers malformed or exceeded 64 headers"));
        }
    };

    // Enforce `max_redirects = 0` strictly BEFORE reading any body!
    if (300..=399).contains(&status) {
        return parse_upstream_tile_http_response(status, None, &[], trace_id);
    }

    let mut retry_after: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    for hdr in parsed.headers.iter() {
        if hdr.name.eq_ignore_ascii_case("retry-after") {
            if retry_after.is_none() {
                retry_after = std::str::from_utf8(hdr.value)
                    .ok()
                    .map(|s| s.trim().to_string());
            }
        } else if hdr.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("duplicate Content-Length header from tile upstream rejected"));
            }
            let cl_str = std::str::from_utf8(hdr.value).unwrap_or("").trim();
            if cl_str.is_empty() || !cl_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("malformed Content-Length header from tile upstream"));
            }
            let parsed_cl = cl_str.parse::<usize>().map_err(|_| {
                DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                    .with_detail("tile upstream Content-Length overflow")
            })?;
            content_length = Some(parsed_cl);
        } else if hdr.name.eq_ignore_ascii_case("transfer-encoding") {
            if http_minor != Some(1) {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("Transfer-Encoding rejected on non-HTTP/1.1 tile response"));
            }
            let te_str = std::str::from_utf8(hdr.value).unwrap_or("").trim();
            if is_chunked || !te_str.eq_ignore_ascii_case("chunked") {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("unsupported or duplicate Transfer-Encoding from tile upstream"));
            }
            is_chunked = true;
        }
    }

    // Non-200 statuses (`404`, `429`, `503`, `5xx`, etc.) return immediately without reading error HTML
    if status != 200 {
        return parse_upstream_tile_http_response(status, retry_after.as_deref(), &[], trace_id);
    }

    if is_chunked && content_length.is_some() {
        return Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("conflicting Transfer-Encoding and Content-Length headers rejected"));
    }
    if let Some(cl) = content_length {
        if cl > MAP_TILE_MAX_BYTES {
            return Err(DomainError::new(
                ErrorCode::BlossomQuotaExceeded,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("tile upstream Content-Length exceeded 256 KiB cap"));
        }
    }

    let initial_body = &raw_buf[header_end..];
    let body = if is_chunked {
        read_tile_chunked_body_bounded(stream, initial_body, MAP_TILE_MAX_BYTES, trace_id).await?
    } else if let Some(expected_len) = content_length {
        read_tile_fixed_body_bounded(stream, initial_body, expected_len, trace_id).await?
    } else {
        read_tile_eof_body_bounded(stream, initial_body, MAP_TILE_MAX_BYTES, trace_id).await?
    };

    parse_upstream_tile_http_response(status, retry_after.as_deref(), &body, trace_id)
}

async fn read_tile_fixed_body_bounded<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8],
    expected_len: usize,
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    if initial.len() > expected_len {
        return Err(
            DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                .with_detail("tile upstream sent bytes exceeding Content-Length"),
        );
    }
    let mut out = Vec::with_capacity(expected_len.min(64 * 1024));
    out.extend_from_slice(initial);
    let mut tmp = [0u8; 8192];
    while out.len() < expected_len {
        let remaining = expected_len - out.len();
        let to_read = remaining.min(tmp.len());
        let n = stream.read(&mut tmp[..to_read]).await.map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed reading tile upstream response body")
        })?;
        if n == 0 {
            return Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("tile upstream response truncated before Content-Length"),
            );
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

async fn read_tile_eof_body_bounded<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8],
    max_bytes: usize,
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    if initial.len() > max_bytes {
        return Err(
            DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                .with_detail("tile upstream response exceeded 256 KiB streaming cap"),
        );
    }
    let mut out = Vec::with_capacity(initial.len().min(64 * 1024));
    out.extend_from_slice(initial);
    let mut tmp = [0u8; 8192];
    loop {
        let n = stream.read(&mut tmp).await.map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed reading tile upstream response body")
        })?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(
                DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                    .with_detail("tile upstream response exceeded 256 KiB streaming cap"),
            );
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

async fn read_tile_chunked_body_bounded<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8],
    max_bytes: usize,
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    let mut pending = initial.to_vec();
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];

    loop {
        let line_end = loop {
            if let Some(pos) = find_tile_crlf(&pending) {
                if pos > MAP_TILE_MAX_CHUNK_LINE_BYTES {
                    return Err(DomainError::new(
                        ErrorCode::BlossomMimeRejected,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("oversized HTTP chunk header line from tile upstream"));
                }
                break pos;
            }
            if pending.len() > MAP_TILE_MAX_CHUNK_LINE_BYTES {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("oversized HTTP chunk header line from tile upstream"));
            }
            let n = stream.read(&mut tmp).await.map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed reading chunked tile body")
            })?;
            if n == 0 {
                return Err(
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("unexpected EOF inside chunked tile response"),
                );
            }
            pending.extend_from_slice(&tmp[..n]);
        };

        let raw_line = std::str::from_utf8(&pending[..line_end]).map_err(|_| {
            DomainError::new(ErrorCode::BlossomMimeRejected, MODULE_BOUNDARY, trace_id)
                .with_detail("non-UTF8 HTTP chunk size line from tile upstream")
        })?;
        if !raw_line.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            return Err(DomainError::new(
                ErrorCode::BlossomMimeRejected,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("invalid control byte in tile HTTP chunk size line"));
        }
        let size_str = match raw_line.split_once(';') {
            Some((size_part, ext_part)) => {
                if ext_part.is_empty() {
                    return Err(DomainError::new(
                        ErrorCode::BlossomMimeRejected,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("malformed empty HTTP chunk extension"));
                }
                size_part.trim()
            }
            None => raw_line.trim(),
        };
        if size_str.is_empty()
            || size_str.len() > 8
            || !size_str.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(DomainError::new(
                ErrorCode::BlossomMimeRejected,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("invalid HTTP chunk size line from tile upstream"));
        }
        let chunk_len = usize::from_str_radix(size_str, 16).map_err(|_| {
            DomainError::new(ErrorCode::BlossomMimeRejected, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid HTTP chunk size hex from tile upstream")
        })?;
        pending.drain(..line_end + 2);

        if chunk_len == 0 {
            while pending.len() < 2 {
                let n = stream.read(&mut tmp).await.map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("failed reading final tile chunk terminator")
                })?;
                if n == 0 {
                    break;
                }
                pending.extend_from_slice(&tmp[..n]);
                if pending.len() > 1024 {
                    return Err(DomainError::new(
                        ErrorCode::BlossomMimeRejected,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("oversized tile HTTP chunk trailer rejected"));
                }
            }
            if pending.len() < 2 || &pending[..2] != b"\r\n" {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("malformed final tile chunk terminator"));
            }
            return Ok(out);
        }

        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(
                DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                    .with_detail("chunked tile response exceeded 256 KiB cap"),
            );
        }

        let needed = chunk_len + 2;
        while pending.len() < needed {
            let n = stream.read(&mut tmp).await.map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed reading chunked tile payload")
            })?;
            if n == 0 {
                return Err(
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("truncated chunked tile payload"),
                );
            }
            pending.extend_from_slice(&tmp[..n]);
        }
        if &pending[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(DomainError::new(
                ErrorCode::BlossomMimeRejected,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("missing CRLF after chunked tile payload"));
        }
        out.extend_from_slice(&pending[..chunk_len]);
        pending.drain(..needed);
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
    if status_code == 404 {
        return Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("upstream_status=404"),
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
    UpstreamNotFound,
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
                if matches!(
                    dom_err.code,
                    ErrorCode::BlossomMimeRejected | ErrorCode::BlossomQuotaExceeded
                ) {
                    return Err(TileProxyError::InvalidUpstreamPayload);
                }
                if dom_err.code == ErrorCode::RelayUnreachable
                    && dom_err.safe_detail.as_deref() == Some("upstream_status=404")
                {
                    return Err(TileProxyError::UpstreamNotFound);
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

    // 2. Live dynamic map config gate (DB `community_map_config` overrides env fallback atomically!)
    let effective = state.effective_map_config_snapshot();
    if !effective.tile_proxy_enabled {
        return error_tile_response(StatusCode::NOT_FOUND);
    }

    // 3. Defense-in-depth canonical integer path validation (z=10..=17, no leading zeros)
    let Some((z, x, y)) = parse_canonical_tile_coords(&z_str, &x_str, &y_png) else {
        return error_tile_response(StatusCode::NOT_FOUND);
    };

    // 4. Dynamic radius zoom-lock & geographic bounding-box gate (`ADR-0007` §9.2:
    //    z outside effective_min_zoom..=effective_max_zoom OR out-of-bbox -> 404, 0 upstream calls!)
    if z < effective.min_zoom || z > effective.max_zoom {
        return error_tile_response(StatusCode::NOT_FOUND);
    }
    let Some(bbox) = effective.bbox else {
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
        Err(TileProxyError::UpstreamNotFound) => error_tile_response(StatusCode::NOT_FOUND),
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{
        startup_preflight::{
            RelayFeatureFlagsConfig, RelayServerConfig, DEFAULT_LNURL_MAX_SENDABLE_MSATS,
            DEFAULT_LNURL_MIN_SENDABLE_MSATS,
        },
        ws_transport::{build_router, init_sqlite_pool, RelayAppState},
    };
    use axum::http::{Method, Request};
    use core_protocol_engine::nip42::RelayBootConfig;
    use core_redaction::RedactionGate;
    use core_types::DirectoryCard7Fields;
    use http_body_util::BodyExt;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use test_doubles::{SeededDeterministicRng, VirtualClock, VALID_1X1_TRANSPARENT_PNG};
    use tokio::net::TcpListener;
    use tower::ServiceExt;

    const ED25519_ALG_ID: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70];
    const OID_CN: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
    const OID_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x0F];
    const OID_SAN: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x11];
    const OID_BASIC_CONSTRAINTS: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x13];
    const OID_EXT_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x25];
    const OID_SERVER_AUTH: &[u8] = &[0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 4);
        out.push(tag);
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len < 0x100 {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
        let mut b = Vec::new();
        for p in parts {
            b.extend_from_slice(p);
        }
        der_tlv(0x30, &b)
    }

    fn der_set(parts: &[&[u8]]) -> Vec<u8> {
        let mut b = Vec::new();
        for p in parts {
            b.extend_from_slice(p);
        }
        der_tlv(0x31, &b)
    }

    fn der_bit_string(bytes: &[u8], unused: u8) -> Vec<u8> {
        let mut b = Vec::with_capacity(bytes.len() + 1);
        b.push(unused);
        b.extend_from_slice(bytes);
        der_tlv(0x03, &b)
    }

    fn der_cn(cn: &str) -> Vec<u8> {
        let atv = der_seq(&[OID_CN, &der_tlv(0x0C, cn.as_bytes())]);
        der_seq(&[&der_set(&[&atv])])
    }

    fn der_ext(oid: &[u8], critical: bool, val: &[u8]) -> Vec<u8> {
        let oct = der_tlv(0x04, val);
        if critical {
            der_seq(&[oid, &[0x01, 0x01, 0xFF], &oct])
        } else {
            der_seq(&[oid, &oct])
        }
    }

    fn pkcs8_der(seed: [u8; 32]) -> Vec<u8> {
        let mut out = vec![
            0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        out.extend_from_slice(&seed);
        out
    }

    fn make_ephemeral_tile_pki(
        dns_san: &str,
        seed_ca: u8,
        seed_leaf: u8,
    ) -> (Arc<rustls::ClientConfig>, tokio_rustls::TlsAcceptor) {
        let ca_p8 = pkcs8_der([seed_ca; 32]);
        let ca_kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&ca_p8).unwrap();
        let ca_name = der_cn("PCA Tile Test CA");
        let ca_spki = der_seq(&[ED25519_ALG_ID, &der_bit_string(ca_kp.public_key().as_ref(), 0)]);
        let validity = der_seq(&[
            &der_tlv(0x17, b"200101000000Z"),
            &der_tlv(0x17, b"491231235959Z"),
        ]);
        let ca_exts = der_tlv(
            0xA3,
            &der_seq(&[
                &der_ext(OID_BASIC_CONSTRAINTS, true, &der_seq(&[&[0x01, 0x01, 0xFF]])),
                &der_ext(OID_KEY_USAGE, true, &der_bit_string(&[0x04], 2)),
            ]),
        );
        let ca_tbs = der_seq(&[
            &[0xA0, 0x03, 0x02, 0x01, 0x02],
            &[0x02, 0x01, 0x01],
            ED25519_ALG_ID,
            &ca_name,
            &validity,
            &ca_name,
            &ca_spki,
            &ca_exts,
        ]);
        let ca_sig = ca_kp.sign(&ca_tbs);
        let ca_der = der_seq(&[&ca_tbs, ED25519_ALG_ID, &der_bit_string(ca_sig.as_ref(), 0)]);

        let leaf_p8 = pkcs8_der([seed_leaf; 32]);
        let leaf_kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&leaf_p8).unwrap();
        let subj = der_cn(dns_san);
        let leaf_spki = der_seq(&[
            ED25519_ALG_ID,
            &der_bit_string(leaf_kp.public_key().as_ref(), 0),
        ]);
        let san_entry = der_tlv(0x82, dns_san.as_bytes());
        let leaf_exts = der_tlv(
            0xA3,
            &der_seq(&[
                &der_ext(OID_BASIC_CONSTRAINTS, true, &der_seq(&[])),
                &der_ext(OID_KEY_USAGE, true, &der_bit_string(&[0x80], 7)),
                &der_ext(OID_EXT_KEY_USAGE, false, &der_seq(&[OID_SERVER_AUTH])),
                &der_ext(OID_SAN, false, &der_seq(&[&san_entry])),
            ]),
        );
        let leaf_tbs = der_seq(&[
            &[0xA0, 0x03, 0x02, 0x01, 0x02],
            &[0x02, 0x01, 0x02],
            ED25519_ALG_ID,
            &ca_name,
            &validity,
            &subj,
            &leaf_spki,
            &leaf_exts,
        ]);
        let leaf_sig = ca_kp.sign(&leaf_tbs);
        let leaf_der = der_seq(&[
            &leaf_tbs,
            ED25519_ALG_ID,
            &der_bit_string(leaf_sig.as_ref(), 0),
        ]);

        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca_der)).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_p8)),
            )
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        (
            Arc::new(client_cfg),
            tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg)),
        )
    }

    async fn spawn_single_tls_response(
        acceptor: tokio_rustls::TlsAcceptor,
        raw_response: Vec<u8>,
    ) -> (SocketAddr, tokio::sync::oneshot::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (req_tx, req_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 2048];
                    let n = tls.read(&mut buf).await.unwrap_or(0);
                    let _ = req_tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
                    let _ = tls.write_all(&raw_response).await;
                    let _ = tls.shutdown().await;
                }
            }
        });
        (addr, req_rx)
    }

    #[tokio::test]
    async fn pinned_https_tile_upstream_tls13_fetches_valid_png_chunked_and_integrates_with_proxy() {
        let (client_cfg, acceptor) = make_ephemeral_tile_pki("tile.openstreetmap.org", 0x31, 0x32);
        let (nx, ny) = lat_lon_to_tile_xy(-1.29206, 36.82195, 15).unwrap();

        // 1. Standard Content-Length 200 OK valid PNG + verify outbound HTTP hygiene
        let mut resp_fixed = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            VALID_1X1_TRANSPARENT_PNG.len()
        )
        .into_bytes();
        resp_fixed.extend_from_slice(VALID_1X1_TRANSPARENT_PNG);
        let (addr_fixed, req_rx) = spawn_single_tls_response(acceptor.clone(), resp_fixed).await;

        let upstream = PinnedHttpsTileUpstream::with_tls_config_and_dial_override(
            DEFAULT_TILE_UPSTREAM_BASE_URL,
            client_cfg.clone(),
            addr_fixed,
            "t-tls-ok",
        )
        .unwrap();

        // Drive end-to-end through MapTileProxy + Axum router (`spawn_blocking` -> `Handle::block_on`)
        let clock = Arc::new(VirtualClock::new(1_700_950_000));
        let rng = Arc::new(SeededDeterministicRng::new(9101));
        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let bbox = MapBoundingBox::from_e5(-135_000, 3_675_000, -125_000, 3_685_000, "t-bbox").unwrap();
        let relay_cfg = RelayServerConfig {
            community_slug: "tile-tls-test".to_string(),
            boot: RelayBootConfig {
                require_relay_membership: true,
                nip42_enforce_read: true,
                nip42_enforce_write: true,
                reject_legacy_nip04: true,
                canonical_wss_url: "wss://relay.tiletest.example".to_string(),
                rate_limiter_enabled: true,
                owner_pubkey_hex64: "a".repeat(64),
            },
            blossom_url: "https://media.tiletest.example".to_string(),
            max_connections_per_pubkey: 5,
            events_per_minute_per_pubkey: 60,
            pre_auth_timeout_secs: 15,
            enforce_blossom_host_header: false,
            allow_shop_manager_in_merchants: true,
            directory_card: DirectoryCard7Fields {
                name: "Tile TLS Hub".to_string(),
                welcome_summary: "Testing live HTTPS tile upstream.".to_string(),
                approx_member_count: 10,
                verified_merchant_count: 2,
                supported_languages: vec!["en".to_string()],
                local_currency: "KES".to_string(),
                public_classroom_preview_refs: vec![],
            },
            lnurl_profile: None,
            lnurl_min_sendable_msats: DEFAULT_LNURL_MIN_SENDABLE_MSATS,
            lnurl_max_sendable_msats: DEFAULT_LNURL_MAX_SENDABLE_MSATS,
            platform_lnurl_nostr_pubkey: None,
        };
        let map_cfg = RelayMapConfig {
            tile_proxy_enabled: true,
            bbox: Some(bbox),
            ..RelayMapConfig::default()
        };
        let state = RelayAppState::try_new_with_ops_and_map(
            pool,
            relay_cfg,
            RelayFeatureFlagsConfig::default(),
            None,
            Arc::new(RedactionGate::new()),
            clock,
            rng,
            map_cfg,
            Arc::new(upstream),
            "t-tls-boot",
        )
        .await
        .unwrap();
        let app = build_router(state.clone());

        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/tiles/15/{nx}/{ny}.png"))
                    .header("cookie", "session=secret-client-cookie")
                    .header("authorization", "Bearer leak-me")
                    .header("x-nostr-auth", "should-never-forward")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(r1.headers().get(header::CONTENT_TYPE).unwrap(), "image/png");
        assert_eq!(
            r1.headers().get("cross-origin-resource-policy").unwrap(),
            "same-origin"
        );
        let body1 = r1.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body1.as_ref(), VALID_1X1_TRANSPARENT_PNG);

        // Verify strict outbound HTTP/1.1 request hygiene (ZERO client headers forwarded!)
        let captured = req_rx.await.unwrap();
        assert!(captured.starts_with(&format!("GET /15/{nx}/{ny}.png HTTP/1.1\r\n")));
        assert!(captured.contains("Host: tile.openstreetmap.org\r\n"));
        assert!(captured.contains("User-Agent: KijijiCommunityRelay/"));
        assert!(captured.contains("Accept: image/png\r\n"));
        assert!(captured.contains("Connection: close\r\n"));
        let lower = captured.to_ascii_lowercase();
        assert!(!lower.contains("cookie:"));
        assert!(!lower.contains("authorization:"));
        assert!(!lower.contains("x-nostr-auth:"));
        assert!(!lower.contains("x-forwarded-for:"));
        assert!(!lower.contains("no-cache"));

        // Second request is served purely from fresh cache (0 upstream sockets!)
        let r2 = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/tiles/15/{nx}/{ny}.png"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(state.map_tile_proxy.hits_total(), 1);
        assert_eq!(state.map_tile_proxy.misses_total(), 1);

        // 2. Chunked Transfer-Encoding across multiple chunks decodes exact PNG bytes
        let split_at = 20;
        let part1 = &VALID_1X1_TRANSPARENT_PNG[..split_at];
        let part2 = &VALID_1X1_TRANSPARENT_PNG[split_at..];
        let mut resp_chunked =
            b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                .to_vec();
        resp_chunked.extend_from_slice(format!("{:x}\r\n", part1.len()).as_bytes());
        resp_chunked.extend_from_slice(part1);
        resp_chunked.extend_from_slice(b"\r\n");
        resp_chunked.extend_from_slice(format!("{:x}\r\n", part2.len()).as_bytes());
        resp_chunked.extend_from_slice(part2);
        resp_chunked.extend_from_slice(b"\r\n0\r\n\r\n");

        let (addr_chunked, _rx) = spawn_single_tls_response(acceptor, resp_chunked).await;
        let chunked_upstream = PinnedHttpsTileUpstream::with_tls_config_and_dial_override(
            DEFAULT_TILE_UPSTREAM_BASE_URL,
            client_cfg,
            addr_chunked,
            "t-tls-chunked",
        )
        .unwrap();
        let got_chunked = chunked_upstream
            .fetch_tile_png_async(15, nx, ny, "t-chunked")
            .await
            .unwrap();
        assert_eq!(got_chunked.as_slice(), VALID_1X1_TRANSPARENT_PNG);
    }

    #[tokio::test]
    async fn pinned_https_tile_upstream_enforces_redirects_404_429_caps_non_png_timeout_and_ssrf() {
        let (client_cfg, acceptor) = make_ephemeral_tile_pki("tile.openstreetmap.org", 0x33, 0x34);

        // 1. Constructor & RelayMapConfig::from_env_lookup SSRF validation (`SEC-D-08`):
        //    plaintext, IP literals, non-443, non-`/` path, query string, non-loopback override
        for bad_url in [
            "http://tile.openstreetmap.org",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://tile.openstreetmap.org:8443",
            "https://tile.openstreetmap.org/subpath",
            "https://tile.openstreetmap.org?k=v",
            "https://tile.openstreetmap.org/?k=v",
            "https://tile.localhost",
        ] {
            assert!(
                PinnedHttpsTileUpstream::new(bad_url, "t-bad-url").is_err(),
                "expected bad upstream URL {bad_url:?} to fail closed"
            );
            assert_eq!(
                RelayMapConfig::from_env_lookup(
                    |k| match k {
                        "PCA_TILE_UPSTREAM_BASE_URL" => Some(bad_url.to_string()),
                        _ => None,
                    },
                    "t-env-bad-url"
                )
                .unwrap_err()
                .code,
                ErrorCode::RelayFailClosedMisconfigured,
                "from_env_lookup must fail closed on bad PCA_TILE_UPSTREAM_BASE_URL {bad_url:?}"
            );
        }
        // Bare origin with or without trailing `/` is accepted cleanly by from_env_lookup
        for ok_url in [
            "https://tile.openstreetmap.org",
            "https://tile.openstreetmap.org/",
        ] {
            let cfg = RelayMapConfig::from_env_lookup(
                |k| match k {
                    "PCA_TILE_UPSTREAM_BASE_URL" => Some(ok_url.to_string()),
                    _ => None,
                },
                "t-env-ok-url",
            )
            .unwrap();
            assert_eq!(cfg.tile_upstream_base_url, "https://tile.openstreetmap.org");
        }
        assert_eq!(
            PinnedHttpsTileUpstream::with_tls_config_and_dial_override(
                DEFAULT_TILE_UPSTREAM_BASE_URL,
                client_cfg.clone(),
                "169.254.169.254:443".parse().unwrap(),
                "t-non-lo"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );

        // 2. Post-DNS SSRF IP-pinning rejects empty, private, loopback, metadata, ULA, and mixed RRsets
        let prod_upstream =
            PinnedHttpsTileUpstream::new(DEFAULT_TILE_UPSTREAM_BASE_URL, "t-prod").unwrap();
        for bad_ips in [
            vec![],
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()],
            vec!["169.254.169.254".parse::<IpAddr>().unwrap()],
            vec!["10.0.0.1".parse::<IpAddr>().unwrap()],
            vec!["fc00::1".parse::<IpAddr>().unwrap()],
            vec![
                "151.101.1.91".parse::<IpAddr>().unwrap(),
                "10.0.0.2".parse::<IpAddr>().unwrap(),
            ],
        ] {
            let err = prod_upstream
                .fetch_tile_png_with_resolved_ips(&bad_ips, 15, 19736, 16502, "t-ssrf-dns")
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::WalletLnurlSsrfBlocked);
        }

        // 3. HTTP 302 redirect -> WalletLnurlSsrfBlocked (`max_redirects = 0`)
        let (addr_302, _) = spawn_single_tls_response(
            acceptor.clone(),
            b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1/secret\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
        )
        .await;
        let err_302 = PinnedHttpsTileUpstream::with_tls_config_and_dial_override(
            DEFAULT_TILE_UPSTREAM_BASE_URL,
            client_cfg.clone(),
            addr_302,
            "t-302",
        )
        .unwrap()
        .fetch_tile_png_async(15, 19736, 16502, "t-302")
        .await
        .unwrap_err();
        assert_eq!(err_302.code, ErrorCode::WalletLnurlSsrfBlocked);

        // 4. HTTP 404 -> upstream_status=404 -> TileProxyError::UpstreamNotFound
        let (addr_404, _) = spawn_single_tls_response(
            acceptor.clone(),
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found".to_vec(),
        )
        .await;
        let err_404 = PinnedHttpsTileUpstream::with_tls_config_and_dial_override(
            DEFAULT_TILE_UPSTREAM_BASE_URL,
            client_cfg.clone(),
            addr_404,
            "t-404",
        )
        .unwrap()
        .fetch_tile_png_async(15, 19736, 16502, "t-404")
        .await
        .unwrap_err();
        assert_eq!(err_404.code, ErrorCode::RelayUnreachable);
        assert_eq!(err_404.safe_detail.as_deref(), Some("upstream_status=404"));

        // 5. HTTP 429 Retry-After: 45 -> RelayRateLimited with retry_after=45
        let (addr_429, _) = spawn_single_tls_response(
            acceptor.clone(),
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 45\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
        )
        .await;
        let err_429 = PinnedHttpsTileUpstream::with_tls_config_and_dial_override(
            DEFAULT_TILE_UPSTREAM_BASE_URL,
            client_cfg.clone(),
            addr_429,
            "t-429",
        )
        .unwrap()
        .fetch_tile_png_async(15, 19736, 16502, "t-429")
        .await
        .unwrap_err();
        assert_eq!(err_429.code, ErrorCode::RelayRateLimited);
        assert_eq!(err_429.safe_detail.as_deref(), Some("retry_after=45"));

        // 6. HTTP 503 Retry-After clamped to 3600
        let (addr_503, _) = spawn_single_tls_response(
            acceptor.clone(),
            b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 999999\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
        )
        .await;
        let err_503 = PinnedHttpsTileUpstream::with_tls_config_and_dial_override(
            DEFAULT_TILE_UPSTREAM_BASE_URL,
            client_cfg.clone(),
            addr_503,
            "t-503",
        )
        .unwrap()
        .fetch_tile_png_async(15, 19736, 16502, "t-503")
        .await
        .unwrap_err();
        assert_eq!(err_503.code, ErrorCode::RelayRateLimited);
        assert_eq!(err_503.safe_detail.as_deref(), Some("retry_after=3600"));

        // 7. Oversized Content-Length > 256 KiB -> BlossomQuotaExceeded
        let (addr_big, _) = spawn_single_tls_response(
            acceptor.clone(),
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\n\r\n",
                MAP_TILE_MAX_BYTES + 1
            )
            .into_bytes(),
        )
        .await;
        let err_big = PinnedHttpsTileUpstream::with_tls_config_and_dial_override(
            DEFAULT_TILE_UPSTREAM_BASE_URL,
            client_cfg.clone(),
            addr_big,
            "t-big",
        )
        .unwrap()
        .fetch_tile_png_async(15, 19736, 16502, "t-big")
        .await
        .unwrap_err();
        assert_eq!(err_big.code, ErrorCode::BlossomQuotaExceeded);

        // 8. Oversized chunked payload > 256 KiB -> BlossomQuotaExceeded
        let (addr_big_chunk, _) = spawn_single_tls_response(
            acceptor.clone(),
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                MAP_TILE_MAX_BYTES + 1
            )
            .into_bytes(),
        )
        .await;
        let err_big_chunk = PinnedHttpsTileUpstream::with_tls_config_and_dial_override(
            DEFAULT_TILE_UPSTREAM_BASE_URL,
            client_cfg.clone(),
            addr_big_chunk,
            "t-big-chunk",
        )
        .unwrap()
        .fetch_tile_png_async(15, 19736, 16502, "t-big-chunk")
        .await
        .unwrap_err();
        assert_eq!(err_big_chunk.code, ErrorCode::BlossomQuotaExceeded);

        // 9. Non-PNG 200 HTML -> BlossomMimeRejected
        let (addr_html, _) = spawn_single_tls_response(
            acceptor.clone(),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n<html></html>"
                .to_vec(),
        )
        .await;
        let err_html = PinnedHttpsTileUpstream::with_tls_config_and_dial_override(
            DEFAULT_TILE_UPSTREAM_BASE_URL,
            client_cfg.clone(),
            addr_html,
            "t-html",
        )
        .unwrap()
        .fetch_tile_png_async(15, 19736, 16502, "t-html")
        .await
        .unwrap_err();
        assert_eq!(err_html.code, ErrorCode::BlossomMimeRejected);

        // 10. Hard request timeout enforced cleanly
        let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = slow_listener.local_addr().unwrap();
        let slow_acc = acceptor;
        let slow_task = tokio::spawn(async move {
            if let Ok((tcp, _)) = slow_listener.accept().await {
                if let Ok(mut tls) = slow_acc.accept(tcp).await {
                    let mut buf = [0u8; 512];
                    let _ = tls.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        });
        let err_timeout = PinnedHttpsTileUpstream::with_tls_config_and_dial_override(
            DEFAULT_TILE_UPSTREAM_BASE_URL,
            client_cfg,
            slow_addr,
            "t-timeout",
        )
        .unwrap()
        .with_request_timeout(Duration::from_millis(120))
        .fetch_tile_png_async(15, 19736, 16502, "t-timeout")
        .await
        .unwrap_err();
        assert_eq!(err_timeout.code, ErrorCode::RelayUnreachable);
        slow_task.abort();
    }

    #[test]
    fn sprint_e_bbox_and_zoom_for_radius_enforces_4_presets_and_mercat_bounds() {
        let expected = [
            (500u32, 15u8, 16u8, 17u8),
            (1_000, 14, 15, 17),
            (5_000, 12, 13, 17),
            (10_000, 11, 13, 17),
        ];
        let mut prev_lat_span = 0i32;
        for (radius_m, exp_min, exp_def, exp_max) in expected {
            let (bbox, min_z, def_z, max_z) =
                bbox_and_zoom_for_radius(-115_000, 3_695_000, radius_m, "t-rad").unwrap();
            assert_eq!((min_z, def_z, max_z), (exp_min, exp_def, exp_max));
            assert!(bbox.contains_e5(-115_000, 3_695_000));
            let lat_span = bbox.max_lat_e5 - bbox.min_lat_e5;
            assert!(lat_span > prev_lat_span, "larger radius must widen bbox");
            assert!(lat_span <= MAP_BBOX_MAX_SPAN_DEGREES_E5);
            assert!((bbox.max_lon_e5 - bbox.min_lon_e5) <= MAP_BBOX_MAX_SPAN_DEGREES_E5);
            prev_lat_span = lat_span;

            let eff = EffectiveMapConfig::from_db_row(
                -115_000,
                3_695_000,
                radius_m,
                true,
                true,
                Some(1_700_000_000),
                1_700_000_100,
                "a".repeat(64),
                "t-eff",
            )
            .unwrap();
            let dto = eff.to_bbox_dto().unwrap();
            assert_eq!(dto.min_zoom, exp_min);
            assert_eq!(dto.default_zoom, Some(exp_def));
            assert_eq!(dto.max_zoom, exp_max);
            assert_eq!(dto.radius_meters, Some(radius_m));
        }

        // Non-allowlisted radii MUST fail closed!
        for bad_radius in [0u32, 250, 499, 2_500, 15_000, 50_000] {
            assert!(
                bbox_and_zoom_for_radius(-115_000, 3_695_000, bad_radius, "t-bad").is_err(),
                "unexpected radius {bad_radius} must fail"
            );
        }

        // Extreme polar / dateline coordinates clamp safely without exceeding 1.0 deg x 1.0 deg
        let (polar_bbox, _, _, _) =
            bbox_and_zoom_for_radius(8_500_000, 17_999_000, 10_000, "t-polar").unwrap();
        assert!(polar_bbox.max_lat_e5 <= MAP_LAT_E5_MAX);
        assert!(polar_bbox.max_lon_e5 <= MAP_LON_E5_MAX);
        assert!((polar_bbox.max_lat_e5 - polar_bbox.min_lat_e5) <= MAP_BBOX_MAX_SPAN_DEGREES_E5);
        assert!((polar_bbox.max_lon_e5 - polar_bbox.min_lon_e5) <= MAP_BBOX_MAX_SPAN_DEGREES_E5);

        // Out-of-Mercator center rejected fail-closed
        assert!(bbox_and_zoom_for_radius(8_600_000, 0, 1_000, "t-oom-lat").is_err());
        assert!(bbox_and_zoom_for_radius(0, 18_100_000, 1_000, "t-oom-lon").is_err());
    }
}
