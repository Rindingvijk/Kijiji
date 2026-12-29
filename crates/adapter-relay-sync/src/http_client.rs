//! Tier-2 Pure-Rust SSRF-Pinned HTTPS Client for NIP-11, Admission Redeem & Blossom (`ARCH-M2S2-001` §1.1–§1.3).
//!
//! Reuses the pure-Rust `httparse` + `tokio-rustls`/`ring`/`webpki-roots` + post-DNS IP-pinning
//! architecture from `crates/adapter-wallet-spark/src/lnurl_http.rs`:
//! - Default feature set (`default = []`) compiles ZERO TLS/HTTP crates (`0` `rustls`, `0` `httparse`,
//!   `0` `tokio-rustls`, `0` `webpki-roots`), failing closed AFTER running full pre-dial URL & SSRF checks.
//! - Opt-in `live-relay-tls` enforces port `443`, `is_valid_public_fqdn`, single-pass DNS ->
//!   `validate_resolved_dial_ips_with_code` -> `TcpStream::connect(pinned_addr)` + TLS 1.3/1.2 SNI/X.509
//!   pinning (`ring` + `webpki-roots`, `alpn = ["http/1.1"]`, `0` redirects).
//! - Exposes injectable `*_with_resolved_ips` seams so `NEG-M22-01` deterministically tests DNS-rebinding offline.
//! - Strictly `#[cfg(all(test, feature = "live-relay-tls"))]` custom `RootCertStore` helpers NEVER compile
//!   into non-test production binaries (`SEC-P5S3-SPEC-01`).

use core_protocol_engine::{
    channel_acl::{is_valid_member_group_slug, validate_event_location_zero_gps},
    classroom::{
        reject_raw_html_or_script, validate_classroom_delete_kind5_tags_and_content,
        KIND_CLASSROOM_DELETE, KIND_CLASSROOM_LESSON, KIND_CLASSROOM_SYLLABUS,
    },
    commerce::{
        default_market_listing_categories, validate_community_market_categories,
        validate_market_p2p_expiry_days,
    },
    directory_and_gps::{
        parse_and_validate_bare_https_origin, parse_and_validate_directory_card,
        validate_nip11_compliance_for_relay_host,
    },
    handles_and_profiles::{has_forbidden_control_or_bidi, is_canonical_hex64},
    ssrf::{
        is_valid_public_fqdn, validate_lnurl_https_url, validate_resolved_dial_ips_with_code,
        ValidatedHttpsUrl, REQUIRED_HTTPS_PORT,
    },
};
use core_types::{
    CircularEconomyNip11V1, CommunityRole, DomainError, ErrorCode, MediaClass,
    CLASSROOM_MAX_DELETE_TARGETS, DEFAULT_MARKET_P2P_EXPIRY_DAYS,
    MARKET_LISTING_MAX_CUSTOM_CATEGORIES, MEDIA_IMAGE_MAX_BYTES,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(feature = "live-relay-tls")]
use std::sync::Arc;
#[cfg(feature = "live-relay-tls")]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(feature = "live-relay-tls")]
use tokio::net::TcpStream;

const MODULE_BOUNDARY: &str = "adapter-relay-sync::http_client";

/// Maximum HTTP response body size for NIP-11 relay documents (`64 KiB`, `SEC-M22-02`).
pub const NIP11_MAX_BODY_BYTES: usize = 64 * 1024;
/// Maximum HTTP response body size for admission redeem / Blossom upload JSON responses (`16 KiB`).
pub const JSON_API_MAX_BODY_BYTES: usize = 16 * 1024;
/// Maximum HTTP response body size for `GET /api/v1/map/merchants` (`512 KiB`, `ADR-0007`).
pub const MAP_MERCHANTS_MAX_BODY_BYTES: usize = 512 * 1024;
/// Maximum HTTP response body size for public BTC fiat exchange rates (`64 KiB`, `H1`, `CR-SC-NB-02`).
pub const FIAT_RATES_MAX_BODY_BYTES: usize = 64 * 1024;
/// Maximum HTTP response body size for `GET /api/v1/member/me` (`64 KiB`).
pub const MEMBER_SELF_PROFILE_MAX_BODY_BYTES: usize = 64 * 1024;
/// Maximum HTTP request body size for `POST /api/v1/merchants/claims` (`4 KiB`, `ADR-0007` §10.3).
pub const MERCHANT_CLAIM_MAX_REQUEST_BYTES: usize = 4 * 1024;
/// Maximum HTTP request body size for `POST /api/v1/townsquare/report-signal` (`4 KiB`, `ADR-0006` §15.3 #1).
pub const TOWNSQUARE_REPORT_SIGNAL_MAX_REQUEST_BYTES: usize = 4 * 1024;
/// Maximum HTTP request body size for Classroom Admin `/complete` (`64 KiB`, `ADR-0006` §13.1).
pub const CLASSROOM_ADMIN_MAX_BODY_BYTES: usize = 64 * 1024;
/// Maximum HTTP request body size for Governance Admin `/complete` (`16 KiB`, `ADR-0006` §15.4 #6).
pub const GOVERNANCE_ADMIN_MAX_BODY_BYTES: usize = 16 * 1024;
/// Maximum HTTP response body size for `GET /api/v1/admin/classroom/sign-requests/pending` (`512 KiB`, `ADR-0006` §13.3).
pub const ADMIN_SIGN_REQUESTS_PENDING_MAX_BODY_BYTES: usize = 512 * 1024;
/// Maximum pending phone signing requests accepted per educator/admin (`16`, `ADR-0006` §13.3).
pub const MAX_PENDING_ADMIN_SIGN_REQUESTS: usize = 16;
/// Maximum number of roles accepted in `GET /api/v1/member/me`.
const MAX_MEMBER_SELF_ROLES: usize = 32;
/// Maximum number of enrolled cohorts accepted in `GET /api/v1/member/me`.
const MAX_MEMBER_SELF_COHORTS: usize = 64;
/// Maximum byte length of a single cohort identifier in `GET /api/v1/member/me`.
const MAX_MEMBER_SELF_COHORT_LEN: usize = 128;
/// Maximum merchant pins accepted in a single `GET /api/v1/map/merchants` response (`ADR-0007`).
pub const MAP_MERCHANTS_MAX_PINS: usize = 600;
/// Maximum HTTP/1.1 response header block byte ceiling (`16 KiB`).
pub const HTTP_MAX_HEADER_BUF_BYTES: usize = 16 * 1024;
/// Maximum permitted HTTP response header count (`<= 64`).
pub const HTTP_MAX_RESPONSE_HEADERS: usize = 64;
/// Maximum length of a single HTTP/1.1 chunk-size line.
#[cfg(feature = "live-relay-tls")]
const MAX_CHUNK_HEADER_LINE_BYTES: usize = 64;
/// Maximum length of any serialized outbound HTTP header value (`16 KiB`).
const MAX_OUTBOUND_HEADER_VALUE_BYTES: usize = 16 * 1024;

/// Single end-to-end deadline for NIP-11 fetch (`5 s`, `SEC-M22-02`).
pub const NIP11_TIMEOUT: Duration = Duration::from_secs(5);
/// Single end-to-end deadline for `/api/v1/admission/redeem` (`10 s`).
pub const ADMISSION_REDEEM_TIMEOUT: Duration = Duration::from_secs(10);
/// Single end-to-end deadline for `PUT /api/v1/handles/{slot}` (`10 s`).
pub const HANDLE_PUT_TIMEOUT: Duration = Duration::from_secs(10);
/// Single end-to-end deadline for `PUT`/`DELETE /api/v1/platform/nip05/{slot}` (`10 s`, `SEC-FC-11`).
pub const PLATFORM_NIP05_TIMEOUT: Duration = Duration::from_secs(10);
/// Single end-to-end deadline for `GET /api/v1/map/merchants` (`10 s`, `ADR-0007`).
pub const MAP_MERCHANTS_TIMEOUT: Duration = Duration::from_secs(10);
/// Single end-to-end deadline for `GET /api/v1/member/me` (`10 s`).
pub const MEMBER_SELF_PROFILE_TIMEOUT: Duration = Duration::from_secs(10);
/// Single end-to-end deadline for `POST /api/v1/admin/auth/qr-{resolve,approve}` (`10 s`, `ADR-0006` §12).
pub const ADMIN_QR_LOGIN_TIMEOUT: Duration = Duration::from_secs(10);
/// Single end-to-end deadline for `/api/v1/merchants/claims{,/me}` (`10 s`, `ADR-0007` §10.3).
pub const MERCHANT_CLAIMS_TIMEOUT: Duration = Duration::from_secs(10);
/// Single end-to-end deadline for `/api/v1/admin/classroom/sign-requests/*` (`10 s`, `ADR-0006` §13.3).
pub const ADMIN_SIGN_REQUESTS_TIMEOUT: Duration = Duration::from_secs(10);
/// Single end-to-end deadline for `POST /api/v1/townsquare/report-signal` (`10 s`, `ADR-0006` §15.3).
pub const TOWNSQUARE_REPORT_SIGNAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Single end-to-end deadline for public BTC fiat exchange rates (`6 s`, `H1`).
pub const FIAT_RATES_TIMEOUT: Duration = Duration::from_secs(6);
/// Hard response body cap for `GET https://<platform_domain>/download/latest.json` (`4 KiB`, `SEC-SJ-07`).
pub const APP_UPDATE_MANIFEST_MAX_BODY_BYTES: usize = 4 * 1024;
/// Single end-to-end deadline for privacy-preserving app update check (`6 s`, `SEC-SJ-07`).
pub const APP_UPDATE_TIMEOUT: Duration = Duration::from_secs(6);
/// Hard response body cap for historical BTC/USD rate charts (`64 KiB`, `SEC-SJ-08`).
pub const BTC_RATE_HISTORY_MAX_BODY_BYTES: usize = 64 * 1024;
/// Single end-to-end deadline for historical BTC/USD chart fetch (`6 s`, `SEC-SJ-08`).
pub const BTC_RATE_HISTORY_TIMEOUT: Duration = Duration::from_secs(6);
/// Maximum downsampled points returned per historical BTC rate series (`48`, `SEC-SJ-08`).
pub const BTC_RATE_HISTORY_MAX_POINTS: usize = 48;
/// Maximum plain-text length of `release_notes_short` in `latest.json` (`280` chars, `SEC-SJ-07`).
pub const APP_UPDATE_RELEASE_NOTES_MAX_CHARS: usize = 280;
/// Single end-to-end deadline for Blossom upload/download (`30 s`, `SEC-M22-04`).
pub const BLOSSOM_TIMEOUT: Duration = Duration::from_secs(30);

const COINBASE_RATES_HOST: &str = "api.coinbase.com";
#[cfg(feature = "live-relay-tls")]
const COINBASE_RATES_PATH: &str = "/v2/exchange-rates?currency=BTC";
const BLOCKCHAIN_INFO_CHARTS_HOST: &str = "api.blockchain.info";
const COINBASE_EXCHANGE_CANDLES_HOST: &str = "api.exchange.coinbase.com";
#[cfg(any(feature = "live-relay-tls", test))]
const COINBASE_EXCHANGE_CANDLES_1D_PATH: &str = "/products/BTC-USD/candles?granularity=3600";
#[cfg(any(feature = "live-relay-tls", test))]
const COINBASE_EXCHANGE_CANDLES_DAILY_PATH: &str = "/products/BTC-USD/candles?granularity=86400";
const PUBLIC_FIAT_RATES_ALLOWLIST: &[&str] = &[
    "USD", "EUR", "KES", "TZS", "UGX", "ZAR", "NGN", "GHS", "XOF", "PKR", "GBP", "CAD", "BRL",
    "MXN",
];
const MAX_SATS_PER_MAJOR_UNIT_X100: u64 = 100_000_000_000;

/// Validated NIP-11 fetch result including optional top-level `pubkey`, canonical bare `blossom_url`,
/// community `p2p_listing_expiry_days` (`1..=365`, default `30`), community `market_categories`
/// (`1..=20` unique plain-text categories, defaulting to the 12 canonical `MARKET_LISTING_CATEGORIES`),
/// and Sprint H §15.2 live profile overlay fields (`welcome_message`, `default_currency`,
/// `default_language`, `tourist_can_post_general`, `avatar_image_url`, `banner_image_url`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nip11FetchedDocument {
    pub canonical_wss_url: String,
    pub relay_host: String,
    pub canonical_blossom_url: String,
    pub pubkey: Option<String>,
    pub p2p_listing_expiry_days: u32,
    pub market_categories: Vec<String>,
    pub welcome_message: Option<String>,
    pub default_currency: Option<String>,
    pub default_language: Option<String>,
    pub tourist_can_post_general: Option<bool>,
    pub avatar_image_url: Option<String>,
    pub banner_image_url: Option<String>,
    pub doc: CircularEconomyNip11V1,
}

/// Validated `POST /api/v1/admission/redeem` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionRedeemWireResult {
    pub role: CommunityRole,
    pub admitted: bool,
}

/// Validated `PUT /blossom/upload` `200 OK` / `201 Created` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlossomUploadWireResult {
    pub sha256: String,
    pub storage_class: MediaClass,
    pub mime: String,
    pub size_bytes: u64,
    pub scan_status: String,
}

/// Hard per-image byte ceiling for `BUD-02` Public International Blossom uploads (`2 MiB`, `ADR-0006` §10.6 #5).
pub const PUBLIC_BLOSSOM_IMAGE_MAX_BYTES: u64 = 2 * 1024 * 1024;
/// Hard streaming byte cap for external avatar mirroring (`2 MiB`, `ADR-0006` §16.3).
pub const EXTERNAL_AVATAR_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Maximum HTTP redirect hops permitted for external avatar fetch (`2`, `ADR-0006` §16.3).
pub const EXTERNAL_AVATAR_MAX_REDIRECTS: usize = 2;
/// Default total timeout across all hops for external avatar fetch (`10 s`, `ADR-0006` §16.3).
pub const EXTERNAL_AVATAR_DEFAULT_TIMEOUT_SECS: u64 = 10;
/// Hard upper bound on total timeout across all hops for external avatar fetch (`10 s`, `ADR-0006` §16.3).
pub const EXTERNAL_AVATAR_MAX_TIMEOUT_SECS: u64 = 10;
#[cfg(feature = "live-relay-tls")]
const EXTERNAL_AVATAR_USER_AGENT: &str = "Kijiji-Avatar-Mirror/1.0";

/// Verified external avatar download result (`ADR-0006` §16.3):
/// `bytes` is strictly `1..=2_097_152` bytes and `mime` is magic-byte verified (`image/jpeg | image/png | image/webp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalAvatarFetchResult {
    pub mime: String,
    pub bytes: Vec<u8>,
}

/// Validated `BUD-02` `PUT /upload` `200 OK` / `201 Created` Blob Descriptor wire response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicBlossomUploadWireResult {
    pub url: String,
    pub sha256: String,
    pub mime: String,
    pub size_bytes: u64,
}

/// Verified `GET /blossom/{sha256}` `200 OK` response (SHA-256 & image magic bytes verified!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlossomFetchWireResult {
    pub sha256: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

/// Strictly typed community map bounding box matching `services/relay-server/src/map_tiles.rs::MapBoundingBoxDto`
/// (`ADR-0007` §§4.2, 4.4, 9.2, `SEC-ADR07-01`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapBoundingBoxWire {
    pub min_lat: f64,
    pub min_lon: f64,
    pub max_lat: f64,
    pub max_lon: f64,
    pub center_lat: f64,
    pub center_lon: f64,
    pub min_zoom: u8,
    pub max_zoom: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_zoom: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius_meters: Option<u32>,
}

impl MapBoundingBoxWire {
    #[must_use]
    pub const fn south_lat(&self) -> f64 {
        self.min_lat
    }

    #[must_use]
    pub const fn west_lon(&self) -> f64 {
        self.min_lon
    }

    #[must_use]
    pub const fn north_lat(&self) -> f64 {
        self.max_lat
    }

    #[must_use]
    pub const fn east_lon(&self) -> f64 {
        self.max_lon
    }
}

/// Trust-separation wire discriminator between Kijiji community-verified storefronts and
/// external OpenStreetMap Bitcoin shops (`ADR-0007` §9.1 #2).
///
/// Serializes strictly as `"community_verified"` or `"osm_external"`, while preserving
/// backwards-compatible deserialization of legacy `"btcmap_regional"` payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapMerchantSourceWire {
    CommunityVerified,
    #[serde(alias = "btcmap_regional")]
    OsmExternal,
}

impl MapMerchantSourceWire {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CommunityVerified => "community_verified",
            Self::OsmExternal => "osm_external",
        }
    }
}

/// Strictly typed merchant map pin matching `services/relay-server/src/map_merchants.rs::MapMerchantPinDto`
/// (`ADR-0007` §§4.3, 4.4, 9.1–9.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapMerchantPinWire {
    pub id: String,
    pub name: String,
    pub category: String,
    #[serde(default)]
    pub landmark_label: String,
    #[serde(default)]
    pub neighborhood: String,
    #[serde(default)]
    pub opening_hours: String,
    #[serde(default)]
    pub accepts_lightning: bool,
    #[serde(default)]
    pub accepts_onchain: bool,
    pub lat: f64,
    pub lon: f64,
    pub source: MapMerchantSourceWire,
    pub verified_by_community: bool,
    #[serde(default)]
    pub merchant_pubkey: Option<String>,
    #[serde(default)]
    pub osm_node_id: Option<i64>,
    pub updated_at_unix: i64,
}

/// Strictly typed `GET /api/v1/map/merchants` wire response (`ADR-0007` `SEC-ADR07-01`, §9.2).
/// Deliberately OMITS `tile_url_template`; `#[serde(deny_unknown_fields)]` rejects any server
/// attempting to inject a tile URL template!
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapMerchantsWireResponse {
    pub tile_proxy_enabled: bool,
    pub bbox: Option<MapBoundingBoxWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius_meters: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_zoom: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_osm_sync_unix: Option<i64>,
    pub merchants: Vec<MapMerchantPinWire>,
}

/// Validated `POST /api/v1/admin/auth/qr-resolve` response (`ADR-0006` §12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminQrResolveWireResponse {
    pub challenge_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_code: Option<String>,
    pub sas_code: String,
    pub relay_origin: String,
    pub expires_at_unix: i64,
}

/// Validated `POST /api/v1/admin/auth/qr-approve` response (`ADR-0006` §12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminQrApproveWireResponse {
    pub approved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<CommunityRole>>,
    pub expires_at_unix: i64,
}

/// Strictly typed canonical Member Shop Verification Claim wire DTO (`ADR-0007` §10.3 #1).
///
/// Manual `fmt::Debug` redacts `claim_id`, `claimant_pubkey`, `reviewed_by_pubkey`, and
/// `steward_note` so private verification notes and claim IDs (`mcl_*`) NEVER leak into logs!
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MerchantVerificationClaimWire {
    pub claim_id: String,
    pub claimant_pubkey: String,
    #[serde(default)]
    pub osm_node_id: Option<i64>,
    pub requested_shop_name: String,
    pub requested_category: String,
    pub requested_landmark: String,
    #[serde(default)]
    pub requested_lat_e5: Option<i32>,
    #[serde(default)]
    pub requested_lon_e5: Option<i32>,
    #[serde(default)]
    pub steward_note: String,
    pub status: String,
    #[serde(default)]
    pub reviewed_by_pubkey: Option<String>,
    #[serde(default)]
    pub review_reason: String,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

impl std::fmt::Debug for MerchantVerificationClaimWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MerchantVerificationClaimWire")
            .field("claim_id", &"<REDACTED_CLAIM_ID>")
            .field("claimant_pubkey", &"<REDACTED_PUBKEY>")
            .field("osm_node_id", &self.osm_node_id)
            .field("requested_shop_name", &self.requested_shop_name)
            .field("requested_category", &self.requested_category)
            .field("requested_landmark", &self.requested_landmark)
            .field("has_requested_coords", &(self.requested_lat_e5.is_some() && self.requested_lon_e5.is_some()))
            .field("steward_note", &"<REDACTED_STEWARD_NOTE>")
            .field("status", &self.status)
            .field(
                "reviewed_by_pubkey",
                &self.reviewed_by_pubkey.as_ref().map(|_| "<REDACTED_PUBKEY>"),
            )
            .field("has_review_reason", &(!self.review_reason.is_empty()))
            .field("created_at_unix", &self.created_at_unix)
            .field("updated_at_unix", &self.updated_at_unix)
            .finish()
    }
}

/// Strictly typed `GET /api/v1/merchants/claims/me` response (`ADR-0007` §10.3 #2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MerchantClaimMeWireResponse {
    pub claim: Option<MerchantVerificationClaimWire>,
}

/// Strictly typed `DELETE /api/v1/merchants/claims/me` & `201 Created` `POST /api/v1/merchants/claims`
/// response (`ADR-0007` §10.3 #2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MerchantClaimWithdrawWireResponse {
    pub claim: MerchantVerificationClaimWire,
}

/// Typed `POST /api/v1/merchants/claims` outcome preserving stable Sprint F conflict/rate-limit
/// codes (`MERCHANT_SHOP_ALREADY_CLAIMED`, `MERCHANT_CLAIM_ALREADY_PENDING`, `MERCHANT_CLAIM_RATE_LIMITED`)
/// across the FFI JSON boundary (`ADR-0007` §10.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MerchantClaimSubmitWireOutcome {
    pub claim: Option<MerchantVerificationClaimWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Strictly typed pending Classroom phone signing request wire DTO (`ADR-0006` §13.3 #2).
///
/// Manual `fmt::Debug` redacts `req_id` (`srq_*`) and `content`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingAdminSignRequestWire {
    pub req_id: String,
    pub kind: u16,
    pub summary_label: String,
    pub d_slug: String,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
}

impl std::fmt::Debug for PendingAdminSignRequestWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingAdminSignRequestWire")
            .field("req_id", &"<REDACTED_SIGN_REQ_ID>")
            .field("kind", &self.kind)
            .field("summary_label", &self.summary_label)
            .field("d_slug", &self.d_slug)
            .field("tags_len", &self.tags.len())
            .field("content", &"<REDACTED_CONTENT>")
            .field("created_at_unix", &self.created_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

/// Strictly typed `GET /api/v1/admin/classroom/sign-requests/pending` response (`ADR-0006` §13.3 #2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingAdminSignRequestsWireResponse {
    pub requests: Vec<PendingAdminSignRequestWire>,
}

/// Strictly typed `POST /api/v1/admin/classroom/sign-requests/{req_id}/complete` response
/// (`ADR-0006` §13.3 #2 & §17.2 #2).
///
/// Manual `fmt::Debug` redacts `req_id` (`srq_*`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteAdminSignRequestWireResponse {
    pub req_id: String,
    pub status: String,
    pub event_id: String,
    pub kind: u16,
    pub d_slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deleted_coords: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deleted_event_ids: Vec<String>,
}

impl std::fmt::Debug for CompleteAdminSignRequestWireResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompleteAdminSignRequestWireResponse")
            .field("req_id", &"<REDACTED_SIGN_REQ_ID>")
            .field("status", &self.status)
            .field("event_id", &self.event_id)
            .field("kind", &self.kind)
            .field("d_slug", &self.d_slug)
            .field("deleted_count", &self.deleted_count)
            .field("deleted_coords_len", &self.deleted_coords.len())
            .field("deleted_event_ids_len", &self.deleted_event_ids.len())
            .finish()
    }
}

/// Strictly typed `POST /api/v1/townsquare/report-signal` request body (`ADR-0006` §15.3 #1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TownsquareReportSignalWireRequest {
    pub target_event_id: String,
    pub category: String,
}

/// Strictly typed `POST /api/v1/townsquare/report-signal` response (`ADR-0006` §15.3 #1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TownsquareReportSignalWireResponse {
    pub status: String,
}

/// Strictly typed pending Governance phone signing request wire DTO (`ADR-0006` §15.4 #6).
///
/// Manual `fmt::Debug` redacts `req_id` (`gsq_*`) and `content` (`R3.3`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingGovernanceSignRequestWire {
    pub req_id: String,
    pub kind: u16,
    pub target_slug: String,
    pub summary_label: String,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    #[serde(default)]
    pub pin_after_publish: bool,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
}

impl std::fmt::Debug for PendingGovernanceSignRequestWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingGovernanceSignRequestWire")
            .field("req_id", &"<REDACTED_GOV_SIGN_REQ_ID>")
            .field("kind", &self.kind)
            .field("target_slug", &self.target_slug)
            .field("summary_label", &self.summary_label)
            .field("tags_len", &self.tags.len())
            .field("content", &"<REDACTED_CONTENT>")
            .field("pin_after_publish", &self.pin_after_publish)
            .field("created_at_unix", &self.created_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

/// Strictly typed `GET /api/v1/admin/governance/sign-requests/pending` response (`ADR-0006` §15.4 #6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingGovernanceSignRequestsWireResponse {
    pub requests: Vec<PendingGovernanceSignRequestWire>,
}

/// Strictly typed `POST /api/v1/admin/governance/sign-requests/{req_id}/complete` response (`ADR-0006` §15.4 #6).
///
/// Manual `fmt::Debug` redacts `req_id` (`gsq_*`, `R3.3`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteGovernanceSignRequestWireResponse {
    pub req_id: String,
    pub status: String,
    pub event_id: String,
    pub kind: u16,
    pub target_slug: String,
}

impl std::fmt::Debug for CompleteGovernanceSignRequestWireResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompleteGovernanceSignRequestWireResponse")
            .field("req_id", &"<REDACTED_GOV_SIGN_REQ_ID>")
            .field("status", &self.status)
            .field("event_id", &self.event_id)
            .field("kind", &self.kind)
            .field("target_slug", &self.target_slug)
            .finish()
    }
}

/// Strictly typed `PUT /api/v1/handles/{slot}` wire response matching
/// `services/relay-server/src/ws_transport/mod.rs` (`SEC-P4S5-09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandlePutWireResponse {
    pub handle_normalized: String,
    pub handle_skeleton: String,
    pub confusable_skeleton: String,
    pub profile_slot: String,
    pub status: String,
    pub lnurl_domain: String,
    pub lud16: Option<String>,
    pub reserved_until_unix: Option<i64>,
}

/// Validated `PUT /api/v1/platform/nip05/{slot}` wire response (`ADR-0006` §18.3 & §18.4, `SEC-FC-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformNip05PutWireResponse {
    #[serde(default, alias = "handle_normalized")]
    pub handle: String,
    #[serde(default, alias = "lnurl_domain")]
    pub domain: String,
    #[serde(default, alias = "profile_slot")]
    pub slot: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub expose_public_nip05: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nip05: Option<String>,
}

/// Validated `DELETE /api/v1/platform/nip05/{slot}` wire response (`ADR-0006` §18.3 & §18.4, `SEC-FC-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformNip05DeleteWireResponse {
    pub slot: String,
    pub released: bool,
}

/// Privacy-safe BTC fiat exchange rate quote parsed from a zero-auth public feed (`H1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicBtcFiatRateQuote {
    pub currency_code: String,
    pub sats_per_major_unit_x100: u64,
}

/// Validated `GET /api/v1/member/me` wire response with canonical highest-role calculation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberSelfProfileWireResult {
    pub pubkey: String,
    pub roles: Vec<CommunityRole>,
    pub primary_role: CommunityRole,
    pub enrolled_cohorts: Vec<String>,
    pub is_banned: bool,
}

#[derive(Deserialize)]
struct MemberSelfProfileServerJson {
    pubkey: String,
    #[serde(default)]
    roles: Vec<CommunityRole>,
    #[serde(default)]
    primary_role: Option<CommunityRole>,
    #[serde(default)]
    enrolled_cohorts: Vec<String>,
    #[serde(default)]
    is_banned: bool,
}

#[derive(Deserialize)]
struct BlossomUploadServerJson {
    sha256: String,
    storage_class: MediaClass,
    mime: String,
    size_bytes: u64,
    scan_status: String,
}

#[derive(Deserialize)]
struct PublicBlossomUploadServerJson {
    url: String,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default, rename = "type")]
    mime_type: Option<String>,
}

#[derive(Deserialize)]
struct AdmissionRedeemServerJson {
    #[serde(default)]
    role: Option<CommunityRole>,
}

/// Computes lowercase 64-char hex SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Zero-dependency RFC 4648 standard Base64 encoder for NIP-98 `Authorization: Nostr <base64>` headers.
#[must_use]
fn encode_base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Canonical precedence rank for `CommunityRole`:
/// `Owner > BoardAdmin > Moderator > Educator > VerifiedMerchant > ShopManager > CashierPos > ProgramMember > Neighbor > ProbationMember > Tourist`.
#[must_use]
const fn community_role_precedence(role: CommunityRole) -> u8 {
    match role {
        CommunityRole::Owner => 11,
        CommunityRole::BoardAdmin => 10,
        CommunityRole::Moderator => 9,
        CommunityRole::Educator => 8,
        CommunityRole::VerifiedMerchant => 7,
        CommunityRole::ShopManager => 6,
        CommunityRole::CashierPos => 5,
        CommunityRole::ProgramMember => 4,
        CommunityRole::Neighbor => 3,
        CommunityRole::ProbationMember => 2,
        CommunityRole::Tourist => 1,
    }
}

/// Selects the highest-precedence `CommunityRole` from `roles` using canonical precedence ordering.
#[must_use]
pub fn highest_community_role(roles: &[CommunityRole]) -> Option<CommunityRole> {
    roles
        .iter()
        .copied()
        .max_by_key(|&role| community_role_precedence(role))
}

/// Formats and strictly validates the NIP-98 `Authorization: Nostr <base64>` header value
/// (and optional raw `X-Nostr-Auth` JSON header when raw JSON was supplied).
fn build_nip98_authorization_headers<'a>(
    x_nostr_auth_json: &'a str,
    trace_id: &str,
) -> Result<(String, Option<&'a str>), DomainError> {
    validate_http_header_value_strict(
        x_nostr_auth_json,
        ErrorCode::RelayAuthChallengeFailed,
        trace_id,
    )?;
    if x_nostr_auth_json.starts_with("Nostr ") {
        Ok((x_nostr_auth_json.to_string(), None))
    } else {
        let encoded = format!("Nostr {}", encode_base64_standard(x_nostr_auth_json.as_bytes()));
        validate_http_header_value_strict(
            &encoded,
            ErrorCode::RelayAuthChallengeFailed,
            trace_id,
        )?;
        Ok((encoded, Some(x_nostr_auth_json)))
    }
}

/// Fails closed if any outbound HTTP header value contains `\r`, `\n`, `\0`, ASCII control bytes,
/// non-ASCII bytes, is empty, or exceeds `16 KiB` (`SEC-M22-SPEC-02`).
pub fn validate_http_header_value_strict(
    value: &str,
    error_code: ErrorCode,
    trace_id: &str,
) -> Result<(), DomainError> {
    if value.is_empty()
        || value.len() > MAX_OUTBOUND_HEADER_VALUE_BYTES
        || value
            .bytes()
            .any(|b| !(0x20..=0x7E).contains(&b))
    {
        return Err(DomainError::new(error_code, MODULE_BOUNDARY, trace_id)
            .with_detail("outbound HTTP header failed strict printable-ASCII CRLF/NUL hygiene"));
    }
    Ok(())
}

/// Strictly inspects decoded image magic bytes for JPEG, PNG, or WebP (`SEC-M22-04`, `NEG-M22-04`).
pub fn detect_image_magic_mime(bytes: &[u8], trace_id: &str) -> Result<&'static str, DomainError> {
    if bytes.starts_with(b"\xFF\xD8\xFF") {
        return Ok("image/jpeg");
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Ok("image/png");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Ok("image/webp");
    }
    Err(
        DomainError::new(ErrorCode::BlossomMimeRejected, MODULE_BOUNDARY, trace_id)
            .with_detail("downloaded blob failed JPEG/PNG/WebP magic-byte verification"),
    )
}

/// Validates a community relay URL (accepting canonical `wss://<fqdn>[/]` or `https://<fqdn>[/]`,
/// rejecting `http://`, `ws://`, non-443 ports, paths, queries, fragments, userinfo, and non-public FQDNs)
/// and returns `(canonical_wss_url, relay_host)`.
pub fn validate_relay_origin_for_https(
    raw_url: &str,
    trace_id: &str,
) -> Result<(String, String), DomainError> {
    if raw_url.len() >= 7 && raw_url[..7].eq_ignore_ascii_case("http://") {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("plaintext http:// relay URL blocked fail-closed"));
    }
    if raw_url.len() >= 5 && raw_url[..5].eq_ignore_ascii_case("ws://") {
        return Err(
            DomainError::new(ErrorCode::SignerRelayUrlMismatch, MODULE_BOUNDARY, trace_id)
                .with_detail("plaintext ws:// relay URL blocked fail-closed"),
        );
    }
    if raw_url.len() >= 8 && raw_url[..8].eq_ignore_ascii_case("https://") {
        let stripped = raw_url.strip_suffix('/').unwrap_or(raw_url);
        let lower_scheme = format!("https://{}", &stripped[8..]);
        let host = parse_and_validate_bare_https_origin(&lower_scheme, trace_id).map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("relay HTTPS origin failed strict port-443 public FQDN validation")
        })?;
        return Ok((format!("wss://{host}"), host));
    }

    let canonical_wss = crate::validate_raw_wss_relay_url(raw_url, trace_id)?;
    let (host, port) = crate::extract_canonical_wss_host_port(&canonical_wss, trace_id)?;
    if port != REQUIRED_HTTPS_PORT {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("relay origin must use port 443"));
    }
    Ok((canonical_wss, host))
}

/// Validates a Blossom bare HTTPS origin (`https://<public_fqdn>`, port 443, empty path) and returns `fqdn`.
pub fn validate_blossom_origin_for_https(
    raw_origin: &str,
    error_code: ErrorCode,
    trace_id: &str,
) -> Result<String, DomainError> {
    parse_and_validate_bare_https_origin(raw_origin, trace_id).map_err(|_| {
        DomainError::new(error_code, MODULE_BOUNDARY, trace_id)
            .with_detail("Blossom origin must be a bare https://<public_fqdn> port-443 origin")
    })
}

/// Post-DNS SSRF IP-pinning validator returning a single validated `SocketAddr` (`SEC-M22-01`).
pub fn select_pinned_https_dial_addr(
    fqdn: &str,
    resolved_ips: &[IpAddr],
    error_code: ErrorCode,
    trace_id: &str,
) -> Result<SocketAddr, DomainError> {
    if !is_valid_public_fqdn(fqdn) {
        return Err(DomainError::new(error_code, MODULE_BOUNDARY, trace_id)
            .with_detail("HTTPS dial target must be a valid public lowercase FQDN"));
    }
    let validated_ip =
        validate_resolved_dial_ips_with_code(resolved_ips, error_code, MODULE_BOUNDARY, trace_id)?;
    Ok(SocketAddr::new(validated_ip, REQUIRED_HTTPS_PORT))
}

fn normalize_blocked_host_entry(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if host_port.starts_with('[') {
        host_port
    } else {
        host_port.split_once(':').map_or(host_port, |(h, _)| h)
    };
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    (!lower.is_empty()).then_some(lower)
}

/// Validates an external avatar HTTPS URL (`ADR-0006` §16.3):
/// - Enforces strict `https://`, port `443`, public lowercase FQDN, zero userinfo/control/BiDi/backslash/fragment
///   via `core_protocol_engine::ssrf::validate_lnurl_https_url`.
/// - Fails closed with `ErrorCode::BlossomSsrfBlocked` if host matches any entry in `blocked_hosts`
///   (`known_private_hosts` or `active_blossom_host`).
pub fn validate_external_avatar_https_url(
    raw_url: &str,
    blocked_hosts: &[String],
    trace_id: &str,
) -> Result<ValidatedHttpsUrl, DomainError> {
    let validated = validate_lnurl_https_url(raw_url, trace_id).map_err(|_| {
        DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
            .with_detail("external avatar URL failed strict https:// port-443 public-FQDN validation")
    })?;
    let fqdn_norm = validated.fqdn.trim_end_matches('.');
    for blocked in blocked_hosts {
        if let Some(norm_blocked) = normalize_blocked_host_entry(blocked) {
            if norm_blocked == fqdn_norm {
                return Err(DomainError::new(
                    ErrorCode::BlossomSsrfBlocked,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "external avatar host collides with blocked private or active Blossom host",
                ));
            }
        }
    }
    Ok(validated)
}

/// Resolves a `301`/`302`/`303`/`307`/`308` HTTP `Location` header relative to `current_url` and
/// independently re-validates the resulting target via [`validate_external_avatar_https_url`] (`ADR-0006` §16.3).
pub fn resolve_external_avatar_redirect_location(
    current_url: &ValidatedHttpsUrl,
    raw_location: &str,
    blocked_hosts: &[String],
    trace_id: &str,
) -> Result<ValidatedHttpsUrl, DomainError> {
    let trimmed = raw_location.trim();
    if trimmed.is_empty()
        || trimmed.len() > 4_096
        || has_forbidden_control_or_bidi(trimmed, false)
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#')
    {
        return Err(
            DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("redirect Location header failed strict URI hygiene"),
        );
    }

    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else if trimmed.starts_with("//") {
        format!("https:{trimmed}")
    } else if trimmed.starts_with('/') {
        format!("https://{}{}", current_url.fqdn, trimmed)
    } else if trimmed.starts_with('?') {
        let base_path = current_url
            .path_and_query
            .split('?')
            .next()
            .unwrap_or("/");
        format!("https://{}{}{}", current_url.fqdn, base_path, trimmed)
    } else {
        let before_slash = trimmed.split('/').next().unwrap_or(trimmed);
        if before_slash.contains(':') {
            return Err(
                DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                    .with_detail("redirect Location uses unsupported non-HTTPS URI scheme"),
            );
        }
        let base_path = current_url
            .path_and_query
            .split('?')
            .next()
            .unwrap_or("/");
        let dir_prefix = match base_path.rfind('/') {
            Some(idx) => &base_path[..=idx],
            None => "/",
        };
        format!("https://{}{}{}", current_url.fqdn, dir_prefix, trimmed)
    };

    validate_external_avatar_https_url(&candidate, blocked_hosts, trace_id)
}

/// Parses and validates raw NIP-11 HTTP response bytes bound strictly to `relay_host` (`SEC-M22-02`).
pub fn parse_and_validate_nip11_response(
    relay_host: &str,
    body: &[u8],
    trace_id: &str,
) -> Result<Nip11FetchedDocument, DomainError> {
    if body.is_empty() || body.len() > NIP11_MAX_BODY_BYTES {
        return Err(DomainError::new(
            ErrorCode::RelayNip11NonCompliant,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("NIP-11 document empty or exceeded 64 KiB cap"));
    }

    let mut val: Value = serde_json::from_slice(body).map_err(|_| {
        DomainError::new(
            ErrorCode::RelayNip11NonCompliant,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("NIP-11 body is not valid JSON")
    })?;

    let optional_pubkey = match val.get("pubkey") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(DomainError::new(
                ErrorCode::RelayNip11NonCompliant,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("NIP-11 top-level pubkey must be a string"));
        }
    };

    // Extract & validate optional `circular_economy_profile.p2p_listing_expiry_days` (`1..=365`, default `30`)
    // before strict `CircularEconomyNip11V1` (`deny_unknown_fields`) deserialization.
    let p2p_listing_expiry_days = match val
        .get_mut("circular_economy_profile")
        .and_then(Value::as_object_mut)
        .and_then(|obj| obj.remove("p2p_listing_expiry_days"))
    {
        None | Some(Value::Null) => DEFAULT_MARKET_P2P_EXPIRY_DAYS,
        Some(Value::Number(num)) => {
            let days = num
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::RelayNip11NonCompliant,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("NIP-11 p2p_listing_expiry_days must be integer in 1..=365")
                })?;
            validate_market_p2p_expiry_days(days, trace_id).map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayNip11NonCompliant,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("NIP-11 p2p_listing_expiry_days must be within 1..=365")
            })?
        }
        Some(_) => {
            return Err(DomainError::new(
                ErrorCode::RelayNip11NonCompliant,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("NIP-11 p2p_listing_expiry_days must be integer in 1..=365"));
        }
    };

    // Extract & validate optional `market_categories` (`1..=20` unique plain-text labels,
    // `2..=32` chars each; absent/null/empty defaults to the 12 canonical `MARKET_LISTING_CATEGORIES`)
    // from `circular_economy_profile.market_categories` (removed before strict `deny_unknown_fields`
    // deserialization) or Sprint H §15.2 top-level `market_categories`.
    let profile_market_cats = val
        .get_mut("circular_economy_profile")
        .and_then(Value::as_object_mut)
        .and_then(|obj| obj.remove("market_categories"));
    let top_level_market_cats = val.get("market_categories").cloned();
    let effective_market_cats = match profile_market_cats {
        Some(Value::Null) | None => top_level_market_cats,
        other => other,
    };
    let market_categories = match effective_market_cats {
        None | Some(Value::Null) => default_market_listing_categories(),
        Some(Value::Array(arr)) if arr.is_empty() => default_market_listing_categories(),
        Some(Value::Array(arr)) => {
            if arr.len() > MARKET_LISTING_MAX_CUSTOM_CATEGORIES {
                return Err(DomainError::new(
                    ErrorCode::RelayNip11NonCompliant,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("NIP-11 market_categories exceeds maximum of 20 categories"));
            }
            let mut raw_cats = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::RelayNip11NonCompliant,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("NIP-11 market_categories entries must all be strings")
                })?;
                raw_cats.push(s.to_string());
            }
            validate_community_market_categories(&raw_cats, trace_id).map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayNip11NonCompliant,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "NIP-11 market_categories must contain 1..=20 unique 2..=32 char plain-text categories",
                )
            })?
        }
        Some(_) => {
            return Err(DomainError::new(
                ErrorCode::RelayNip11NonCompliant,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("NIP-11 market_categories must be an array of 1..=20 category strings"));
        }
    };

    // Extract & safely validate optional Sprint H §15.2 top-level live profile overlay fields
    // (absent/null/non-conforming optional fields safely resolve to `None` so older relays never fail).
    let welcome_message = val.get("welcome_message").and_then(Value::as_str).and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty()
            || trimmed.chars().count() > 500
            || has_forbidden_control_or_bidi(trimmed, true)
            || reject_raw_html_or_script(trimmed, trace_id).is_err()
            || validate_event_location_zero_gps(trimmed, trace_id).is_err()
        {
            None
        } else {
            Some(trimmed.to_string())
        }
    });
    let default_currency = val
        .get("default_currency")
        .and_then(Value::as_str)
        .and_then(|s| {
            let trimmed = s.trim();
            if (3..=4).contains(&trimmed.len())
                && trimmed.bytes().all(|b| b.is_ascii_uppercase())
            {
                Some(trimmed.to_string())
            } else {
                None
            }
        });
    let default_language = val
        .get("default_language")
        .and_then(Value::as_str)
        .and_then(|s| {
            let trimmed = s.trim();
            let bytes = trimmed.as_bytes();
            let valid_chars = (2..=16).contains(&bytes.len())
                && bytes[0].is_ascii_alphabetic()
                && !trimmed.ends_with('-')
                && !trimmed.contains("--")
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-');
            valid_chars.then(|| trimmed.to_string())
        });
    let tourist_can_post_general = val.get("tourist_can_post_general").and_then(Value::as_bool);
    let raw_avatar_image_url = val
        .get("avatar_image_url")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let raw_banner_image_url = val
        .get("banner_image_url")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    // Pre-validate `directory_card` raw JSON so injected GPS keys deterministically map to ZeroGpsViolation
    // and unknown PII keys map to DirectoryPiiSchemaViolation!
    if let Some(card_val) = val
        .get("circular_economy_profile")
        .and_then(|p| p.get("directory_card"))
    {
        let card_str = serde_json::to_string(card_val).map_err(|_| {
            DomainError::new(
                ErrorCode::DirectoryPiiSchemaViolation,
                MODULE_BOUNDARY,
                trace_id,
            )
        })?;
        let _ = parse_and_validate_directory_card(&card_str, trace_id)?;
    }

    let doc: CircularEconomyNip11V1 = serde_json::from_value(val).map_err(|_| {
        DomainError::new(
            ErrorCode::RelayNip11NonCompliant,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("NIP-11 JSON failed CircularEconomyNip11V1 schema validation")
    })?;

    let canonical_blossom_url = validate_nip11_compliance_for_relay_host(
        &doc,
        relay_host,
        optional_pubkey.as_deref(),
        trace_id,
    )?;

    let relay_origin_https = format!("https://{}", relay_host.to_ascii_lowercase());
    let validate_pinned_profile_media = |raw_opt: Option<String>| -> Option<String> {
        let raw = raw_opt?;
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > 512
            || has_forbidden_control_or_bidi(trimmed, false)
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.contains('\\')
        {
            return None;
        }
        let (origin_part, digest_part) = trimmed.split_once("/blossom/")?;
        if !is_canonical_hex64(digest_part) {
            return None;
        }
        let clean_origin = origin_part.trim_end_matches('/');
        let host = parse_and_validate_bare_https_origin(clean_origin, trace_id).ok()?;
        let normalized_origin = format!("https://{host}");
        if normalized_origin.eq_ignore_ascii_case(&canonical_blossom_url)
            || normalized_origin.eq_ignore_ascii_case(&relay_origin_https)
        {
            Some(format!("{normalized_origin}/blossom/{digest_part}"))
        } else {
            None
        }
    };
    let avatar_image_url = validate_pinned_profile_media(raw_avatar_image_url);
    let banner_image_url = validate_pinned_profile_media(raw_banner_image_url);

    Ok(Nip11FetchedDocument {
        canonical_wss_url: format!("wss://{}", relay_host.to_ascii_lowercase()),
        relay_host: relay_host.to_ascii_lowercase(),
        canonical_blossom_url,
        pubkey: optional_pubkey,
        p2p_listing_expiry_days,
        market_categories,
        welcome_message,
        default_currency,
        default_language,
        tourist_can_post_general,
        avatar_image_url,
        banner_image_url,
        doc,
    })
}

/// Maps HTTP status & body from `POST /api/v1/admission/redeem` with uniform anti-enumeration errors (`SEC-M22-03`).
pub fn map_admission_redeem_http_response(
    status: u16,
    body: &[u8],
    trace_id: &str,
) -> Result<AdmissionRedeemWireResult, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 | 201 => {
            let role = if body.is_empty() {
                CommunityRole::Neighbor
            } else {
                serde_json::from_slice::<AdmissionRedeemServerJson>(body)
                    .ok()
                    .and_then(|r| r.role)
                    .unwrap_or(CommunityRole::Neighbor)
            };
            Ok(AdmissionRedeemWireResult {
                role,
                admitted: true,
            })
        }
        400 | 401 | 403 | 404 => Err(DomainError::new(
            ErrorCode::AdmissionInviteInvalid,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admission invite code rejected")),
        429 => Err(DomainError::new(
            ErrorCode::AdmissionRateLimited,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admission invite claim rate-limited")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("admission redeem endpoint returned unexpected HTTP status"),
        ),
    }
}

/// Maps HTTP status & verifies JSON payload from `PUT /blossom/upload` (`SEC-M22-04`).
pub fn parse_blossom_upload_http_response(
    status: u16,
    body: &[u8],
    expected_sha256: &str,
    trace_id: &str,
) -> Result<BlossomUploadWireResult, DomainError> {
    if (300..400).contains(&status) {
        return Err(
            DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("HTTP redirects are strictly blocked on Blossom upload"),
        );
    }
    match status {
        200 | 201 => {
            let parsed: BlossomUploadServerJson = serde_json::from_slice(body).map_err(|_| {
                DomainError::new(ErrorCode::BlossomHashMismatch, MODULE_BOUNDARY, trace_id)
                    .with_detail("Blossom upload 2xx response failed JSON parsing")
            })?;
            if parsed.sha256 != expected_sha256 {
                return Err(DomainError::new(
                    ErrorCode::BlossomHashMismatch,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("Blossom server returned SHA-256 mismatched with local stripped bytes"));
            }
            if parsed.scan_status != "CLEAN" && parsed.scan_status != "QUARANTINED" {
                return Err(DomainError::new(
                    ErrorCode::ModerationScanQuarantined,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("Blossom server returned unrecognized scan_status"));
            }
            Ok(BlossomUploadWireResult {
                sha256: parsed.sha256,
                storage_class: parsed.storage_class,
                mime: parsed.mime,
                size_bytes: parsed.size_bytes,
                scan_status: parsed.scan_status,
            })
        }
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("Blossom upload NIP-98 authentication failed")),
        403 => {
            let err_code = extract_server_error_code(body).unwrap_or(ErrorCode::RelayChannelAclDenied);
            let mapped = match err_code {
                ErrorCode::BlossomHashDenylisted
                | ErrorCode::RelayMembershipDenied
                | ErrorCode::RelayChannelAclDenied
                | ErrorCode::ModerationScanQuarantined => err_code,
                _ => ErrorCode::RelayChannelAclDenied,
            };
            Err(DomainError::new(mapped, MODULE_BOUNDARY, trace_id)
                .with_detail("Blossom upload forbidden by relay ACL or moderation policy"))
        }
        409 => Err(
            DomainError::new(ErrorCode::BlossomHashMismatch, MODULE_BOUNDARY, trace_id)
                .with_detail("Blossom upload SHA-256 conflict (409)"),
        ),
        410 => Err(
            DomainError::new(ErrorCode::BlossomHashDenylisted, MODULE_BOUNDARY, trace_id)
                .with_detail("Blossom upload hash is permanently denylisted (410)"),
        ),
        413 => Err(
            DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                .with_detail("Blossom upload exceeded server quota or size limit"),
        ),
        429 => Err(
            DomainError::new(ErrorCode::RelayRateLimited, MODULE_BOUNDARY, trace_id)
                .with_detail("Blossom upload rate-limited"),
        ),
        400 => {
            let err_code = extract_server_error_code(body).unwrap_or(ErrorCode::BlossomMimeRejected);
            let mapped = match err_code {
                ErrorCode::BlossomExifStripFailed
                | ErrorCode::BlossomMimeRejected
                | ErrorCode::BlossomHashMismatch
                | ErrorCode::BlossomQuotaExceeded
                | ErrorCode::ModerationScanQuarantined => err_code,
                _ => ErrorCode::BlossomMimeRejected,
            };
            Err(DomainError::new(mapped, MODULE_BOUNDARY, trace_id)
                .with_detail("Blossom upload rejected by server validation"))
        }
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("Blossom upload returned unexpected HTTP status"),
        ),
    }
}

/// Maps HTTP status & verifies JSON Blob Descriptor payload from `BUD-02` `PUT /upload` (`ADR-0006` §10.6 #5).
pub fn parse_public_blossom_upload_http_response(
    status: u16,
    body: &[u8],
    expected_sha256: &str,
    fallback_mime: &str,
    fallback_size: u64,
    trace_id: &str,
) -> Result<PublicBlossomUploadWireResult, DomainError> {
    if (300..400).contains(&status) {
        return Err(
            DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("HTTP redirects are strictly blocked on public Blossom upload"),
        );
    }
    match status {
        200 | 201 => {
            let parsed: PublicBlossomUploadServerJson =
                serde_json::from_slice(body).map_err(|_| {
                    DomainError::new(ErrorCode::BlossomHashMismatch, MODULE_BOUNDARY, trace_id)
                        .with_detail("public Blossom upload 2xx response failed JSON parsing")
                })?;
            if let Some(ref returned_sha) = parsed.sha256 {
                if !returned_sha.trim().eq_ignore_ascii_case(expected_sha256) {
                    return Err(DomainError::new(
                        ErrorCode::BlossomHashMismatch,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail(
                        "public Blossom server returned SHA-256 mismatched with local stripped bytes",
                    ));
                }
            }
            let clean_url = parsed.url.trim();
            if clean_url.is_empty() {
                return Err(DomainError::new(
                    ErrorCode::BlossomOriginInsecure,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("public Blossom upload descriptor missing url"));
            }
            let mime = parsed
                .mime_type
                .map(|m| m.trim().to_ascii_lowercase())
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| fallback_mime.to_string());
            let size_bytes = parsed.size.unwrap_or(fallback_size);
            Ok(PublicBlossomUploadWireResult {
                url: clean_url.to_string(),
                sha256: expected_sha256.to_string(),
                mime,
                size_bytes,
            })
        }
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("public Blossom BUD-01 kind:24242 authentication failed")),
        403 => Err(DomainError::new(
            ErrorCode::RelayChannelAclDenied,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("public Blossom upload forbidden by server policy")),
        409 => Err(DomainError::new(
            ErrorCode::BlossomHashMismatch,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("public Blossom upload SHA-256 conflict (409)")),
        413 => Err(DomainError::new(
            ErrorCode::BlossomQuotaExceeded,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("public Blossom upload exceeded server size limit")),
        429 => Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("public Blossom upload rate-limited")),
        400 | 415 => Err(DomainError::new(
            ErrorCode::BlossomMimeRejected,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("public Blossom upload rejected by server validation")),
        _ => Err(DomainError::new(
            ErrorCode::RelayUnreachable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("public Blossom upload returned unexpected HTTP status")),
    }
}

/// Maps HTTP status & verifies SHA-256 + image magic bytes from `GET /blossom/{sha256}` (`SEC-M22-04`).
pub fn verify_blossom_fetch_http_response(
    status: u16,
    body: Vec<u8>,
    expected_sha256: &str,
    trace_id: &str,
) -> Result<BlossomFetchWireResult, DomainError> {
    if (300..400).contains(&status) {
        return Err(
            DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("HTTP redirects are strictly blocked on Blossom download"),
        );
    }
    match status {
        200 => {
            if body.is_empty() || (body.len() as u64) > MEDIA_IMAGE_MAX_BYTES {
                return Err(DomainError::new(
                    ErrorCode::BlossomQuotaExceeded,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("Blossom downloaded blob empty or exceeded 5 MiB cap"));
            }
            if sha256_hex(&body) != expected_sha256 {
                return Err(DomainError::new(
                    ErrorCode::BlossomHashMismatch,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("Blossom downloaded bytes failed SHA-256 verification"));
            }
            let detected_mime = detect_image_magic_mime(&body, trace_id)?;
            Ok(BlossomFetchWireResult {
                sha256: expected_sha256.to_string(),
                mime: detected_mime.to_string(),
                bytes: body,
            })
        }
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("Blossom download requires valid community member authentication")),
        403 => Err(DomainError::new(
            ErrorCode::ModerationScanQuarantined,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("Blossom blob is quarantined or access denied")),
        410 => Err(DomainError::new(
            ErrorCode::BlossomHashDenylisted,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("Blossom blob hash is permanently denylisted")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("Blossom download returned unexpected HTTP status"),
        ),
    }
}

/// Maps HTTP status & strictly validates `GET /api/v1/map/merchants` payload (`ADR-0007`, `SEC-ADR07-01`):
/// - Rejects `3xx` redirects fail-closed (`max_redirects = 0`).
/// - Rejects empty or `> 512 KiB` bodies, unknown fields (including any injected `tile_url_template`),
///   `merchants.len() > 600`, non-finite / out-of-range WGS-84 coordinates, invalid bbox bounds,
///   unknown `source` discriminators, `btcmap_regional` claiming `verified_by_community = true`,
///   and non-canonical `merchant_pubkey`.
/// - Maps `401` -> `RelayAuthChallengeFailed`, `403` -> `RelayMembershipDenied`, `429` -> `RelayRateLimited`.
pub fn parse_map_merchants_http_response(
    status: u16,
    body: &[u8],
    trace_id: &str,
) -> Result<MapMerchantsWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 => {
            if body.is_empty() || body.len() > MAP_MERCHANTS_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("map merchants response empty or exceeded 512 KiB cap"));
            }
            let parsed: MapMerchantsWireResponse = serde_json::from_slice(body).map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("map merchants response failed strict ADR-0007 schema validation")
            })?;
            if parsed.merchants.len() > MAP_MERCHANTS_MAX_PINS {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("map merchants response exceeded 600-pin cap"));
            }
            if let Some(rm) = parsed.radius_meters {
                if rm == 0 || rm > 100_000 {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("map merchants radius_meters out of valid bounds"));
                }
            }
            if let Some(dz) = parsed.default_zoom {
                if !(10..=17).contains(&dz) {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("map merchants default_zoom out of valid bounds"));
                }
            }
            if let Some(ref bbox) = parsed.bbox {
                let default_zoom_ok = bbox
                    .default_zoom
                    .is_none_or(|dz| dz >= bbox.min_zoom && dz <= bbox.max_zoom);
                let radius_ok = bbox
                    .radius_meters
                    .is_none_or(|rm| rm > 0 && rm <= 100_000);
                let valid_bbox = bbox.min_lat.is_finite()
                    && bbox.max_lat.is_finite()
                    && bbox.center_lat.is_finite()
                    && bbox.min_lon.is_finite()
                    && bbox.max_lon.is_finite()
                    && bbox.center_lon.is_finite()
                    && (-90.0..=90.0).contains(&bbox.min_lat)
                    && (-90.0..=90.0).contains(&bbox.max_lat)
                    && (-90.0..=90.0).contains(&bbox.center_lat)
                    && (-180.0..=180.0).contains(&bbox.min_lon)
                    && (-180.0..=180.0).contains(&bbox.max_lon)
                    && (-180.0..=180.0).contains(&bbox.center_lon)
                    && bbox.min_lat < bbox.max_lat
                    && bbox.min_lon < bbox.max_lon
                    && bbox.min_zoom <= bbox.max_zoom
                    && default_zoom_ok
                    && radius_ok;
                if !valid_bbox {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("map merchants bbox coordinates, radius, or zoom bounds are invalid"));
                }
            }
            for pin in &parsed.merchants {
                if pin.id.trim().is_empty()
                    || !pin.lat.is_finite()
                    || !pin.lon.is_finite()
                    || !(-90.0..=90.0).contains(&pin.lat)
                    || !(-180.0..=180.0).contains(&pin.lon)
                {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("map merchant pin has empty id or invalid WGS-84 coordinates"));
                }
                if pin.neighborhood.chars().count() > 160
                    || pin.opening_hours.chars().count() > 160
                    || has_forbidden_control_or_bidi(&pin.neighborhood, false)
                    || has_forbidden_control_or_bidi(&pin.opening_hours, false)
                {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("map merchant pin neighborhood or opening_hours failed hygiene validation"));
                }
                if pin.source == MapMerchantSourceWire::OsmExternal && pin.verified_by_community {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("external OpenStreetMap pin cannot claim verified_by_community=true"));
                }
                if let Some(ref pk) = pin.merchant_pubkey {
                    if !is_canonical_hex64(pk) {
                        return Err(DomainError::new(
                            ErrorCode::RelayFailClosedMisconfigured,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("map merchant pin has non-canonical merchant_pubkey"));
                    }
                }
            }
            Ok(parsed)
        }
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("map merchants NIP-98 authentication failed")),
        403 => Err(DomainError::new(
            ErrorCode::RelayMembershipDenied,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("map merchants access denied (membership or tourist standing required)")),
        429 => Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("map merchants endpoint rate-limited")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("map merchants endpoint returned unexpected HTTP status"),
        ),
    }
}

/// Builds the canonical compact JSON body for `PUT /api/v1/handles/{slot}` so NIP-98 `payload`
/// SHA-256 hashes computed by callers match outbound wire bytes identically.
#[must_use]
pub fn build_handle_put_request_body(handle: &str, status: &str) -> String {
    serde_json::json!({
        "handle": handle,
        "status": status,
    })
    .to_string()
}

/// Validates a neutral platform `NIP-05` host (strictly bare public lowercase FQDN, e.g. `getkijiji.com`).
pub fn validate_platform_nip05_domain(
    raw_domain: &str,
    trace_id: &str,
) -> Result<String, DomainError> {
    let trimmed = raw_domain.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || !trimmed.is_ascii()
        || has_forbidden_control_or_bidi(trimmed, false)
        || trimmed.ends_with('.')
        || trimmed.contains("://")
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'\\' | b'/' | b'?' | b'#' | b'@' | b':'))
    {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("platform NIP-05 domain failed strict public FQDN hygiene check"),
        );
    }
    let lower = trimmed.to_ascii_lowercase();
    if !is_valid_public_fqdn(&lower) {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("platform NIP-05 domain must be a valid public lowercase FQDN"),
        );
    }
    Ok(lower)
}

/// Builds canonical JSON request body for `PUT /api/v1/platform/nip05/{slot}` (`ADR-0006` §18.4 #1).
#[must_use]
pub fn build_platform_nip05_put_request_body(handle: &str, expose_public_nip05: bool) -> String {
    serde_json::json!({
        "handle": handle,
        "expose_public_nip05": expose_public_nip05,
    })
    .to_string()
}

/// Maps HTTP status & validates `PUT /api/v1/platform/nip05/{slot}` response fail-closed (`SEC-FC-11`).
pub fn parse_platform_nip05_put_http_response(
    status: u16,
    body: &[u8],
    expected_domain: &str,
    expected_slot: &str,
    expected_handle: &str,
    requested_expose: bool,
    trace_id: &str,
) -> Result<PlatformNip05PutWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 | 201 => {
            if body.is_empty() || body.len() > JSON_API_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("platform NIP-05 PUT response empty or exceeded 16 KiB cap"));
            }
            let mut parsed: PlatformNip05PutWireResponse =
                serde_json::from_slice(body).map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("platform NIP-05 PUT 2xx response failed JSON schema validation")
                })?;
            if parsed.slot.is_empty() {
                parsed.slot = expected_slot.to_string();
            } else if parsed.slot != expected_slot {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("platform NIP-05 PUT response slot mismatches requested slot"));
            }
            if parsed.domain.is_empty() {
                parsed.domain = expected_domain.to_string();
            } else {
                let dom_lower = parsed.domain.trim().to_ascii_lowercase();
                if !dom_lower.eq_ignore_ascii_case(expected_domain)
                    || !is_valid_public_fqdn(&dom_lower)
                {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("platform NIP-05 PUT response domain mismatches pinned host"));
                }
                parsed.domain = dom_lower;
            }
            if parsed.handle.is_empty() {
                parsed.handle = expected_handle.to_string();
            } else if !parsed.handle.eq_ignore_ascii_case(expected_handle) {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("platform NIP-05 PUT response handle mismatches requested handle"));
            }
            if parsed.status.is_empty() {
                parsed.status = if requested_expose {
                    "active".to_string()
                } else {
                    "reserved_pending_backup".to_string()
                };
            }
            parsed.expose_public_nip05 =
                parsed.expose_public_nip05 || parsed.status == "active";
            if parsed.expose_public_nip05 && parsed.nip05.is_none() {
                parsed.nip05 = Some(format!("{}@{}", parsed.handle, parsed.domain));
            }
            Ok(parsed)
        }
        400 => Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("platform NIP-05 PUT rejected invalid handle format or slot"),
        ),
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("platform NIP-05 PUT NIP-98 authentication failed")),
        403 => {
            let code = match extract_server_error_code(body) {
                Some(ErrorCode::HandleReservedOrImpersonation) => {
                    ErrorCode::HandleReservedOrImpersonation
                }
                _ => ErrorCode::RelayChannelAclDenied,
            };
            Err(DomainError::new(code, MODULE_BOUNDARY, trace_id)
                .with_detail("platform NIP-05 PUT forbidden or reserved handle"))
        }
        409 => {
            let body_str = std::str::from_utf8(body).unwrap_or("");
            let code = if body_str.contains("HANDLE_ALREADY_TAKEN") {
                ErrorCode::HandleAlreadyTaken
            } else {
                ErrorCode::HandleReservedOrImpersonation
            };
            Err(DomainError::new(code, MODULE_BOUNDARY, trace_id)
                .with_detail("platform NIP-05 PUT rejected due to handle collision or cooldown"))
        }
        429 => Err(
            DomainError::new(ErrorCode::RelayRateLimited, MODULE_BOUNDARY, trace_id)
                .with_detail("platform NIP-05 PUT rate-limited"),
        ),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("platform NIP-05 PUT endpoint returned unexpected HTTP status"),
        ),
    }
}

/// Maps HTTP status & validates `DELETE /api/v1/platform/nip05/{slot}` response fail-closed (`SEC-FC-11`).
pub fn parse_platform_nip05_delete_http_response(
    status: u16,
    body: &[u8],
    expected_slot: &str,
    trace_id: &str,
) -> Result<PlatformNip05DeleteWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        204 => Ok(PlatformNip05DeleteWireResponse {
            slot: expected_slot.to_string(),
            released: true,
        }),
        200 => {
            if body.len() > JSON_API_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("platform NIP-05 DELETE response exceeded 16 KiB cap"));
            }
            if body.is_empty() {
                return Ok(PlatformNip05DeleteWireResponse {
                    slot: expected_slot.to_string(),
                    released: true,
                });
            }
            let val: Value = serde_json::from_slice(body).map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("platform NIP-05 DELETE 200 response failed JSON validation")
            })?;
            let released = val
                .get("released")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            Ok(PlatformNip05DeleteWireResponse {
                slot: expected_slot.to_string(),
                released,
            })
        }
        404 => Ok(PlatformNip05DeleteWireResponse {
            slot: expected_slot.to_string(),
            released: false,
        }),
        400 => Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("platform NIP-05 DELETE rejected invalid slot"),
        ),
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("platform NIP-05 DELETE NIP-98 authentication failed")),
        403 => Err(
            DomainError::new(ErrorCode::RelayChannelAclDenied, MODULE_BOUNDARY, trace_id)
                .with_detail("platform NIP-05 DELETE forbidden"),
        ),
        429 => Err(
            DomainError::new(ErrorCode::RelayRateLimited, MODULE_BOUNDARY, trace_id)
                .with_detail("platform NIP-05 DELETE rate-limited"),
        ),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("platform NIP-05 DELETE endpoint returned unexpected HTTP status"),
        ),
    }
}

// =========================================================================
// Sprint J (`ADR-0006` §19): Physical QR, Admin Invites, App Update & BTC History
// =========================================================================

/// Validated `POST /api/v1/admission/physical-qr-invite` `201 Created` response (`SEC-SJ-04`).
/// Zeroizes `qr_uri` on drop and redacts it in `Debug`.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PhysicalQrInviteWireResponse {
    pub qr_uri: String,
    #[zeroize(skip)]
    pub token_preview: String,
    #[zeroize(skip)]
    pub issued_at_unix: i64,
    #[zeroize(skip)]
    pub expires_at_unix: i64,
    #[zeroize(skip)]
    pub ttl_seconds: i64,
}

impl fmt::Debug for PhysicalQrInviteWireResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhysicalQrInviteWireResponse")
            .field("qr_uri", &"<REDACTED_QR_URI>")
            .field("token_preview", &self.token_preview)
            .field("issued_at_unix", &self.issued_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("ttl_seconds", &self.ttl_seconds)
            .finish()
    }
}

/// Maps HTTP status & strictly validates `POST /api/v1/admission/physical-qr-invite` response (`SEC-SJ-04`).
pub fn parse_physical_qr_invite_http_response(
    status: u16,
    body: &[u8],
    expected_relay_host: &str,
    trace_id: &str,
) -> Result<PhysicalQrInviteWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 | 201 => {
            if body.is_empty() || body.len() > 4 * 1024 {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("physical QR invite response empty or exceeded 4 KiB cap"));
            }
            let parsed: PhysicalQrInviteWireResponse =
                serde_json::from_slice(body).map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("physical QR invite response failed strict schema validation")
                })?;
            let expected_prefix = format!(
                "nostr+community://{}?invite=inv_",
                expected_relay_host.to_ascii_lowercase()
            );
            let uri_suffix = parsed.qr_uri.strip_prefix(&expected_prefix);
            let valid_suffix = uri_suffix.is_some_and(|hex_part| {
                hex_part.len() == 32
                    && hex_part
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            });
            if parsed.ttl_seconds != 90
                || parsed.expires_at_unix.saturating_sub(parsed.issued_at_unix) != 90
                || !valid_suffix
                || has_forbidden_control_or_bidi(&parsed.qr_uri, false)
                || has_forbidden_control_or_bidi(&parsed.token_preview, false)
            {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("physical QR invite response violated canonical 90s URI/TTL contract"));
            }
            Ok(parsed)
        }
        400 => Err(DomainError::new(
            ErrorCode::AdmissionInviteMalformed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("physical QR invite request rejected as malformed")),
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("physical QR invite NIP-98 authentication failed")),
        403 => {
            let code = extract_server_error_code(body).unwrap_or(ErrorCode::RelayChannelAclDenied);
            Err(DomainError::new(code, MODULE_BOUNDARY, trace_id)
                .with_detail("physical QR invite forbidden by relay membership or role policy"))
        }
        429 => Err(
            DomainError::new(ErrorCode::RelayRateLimited, MODULE_BOUNDARY, trace_id)
                .with_detail("physical QR invite rate limit or active ceiling reached"),
        ),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("physical QR invite endpoint returned unexpected HTTP status"),
        ),
    }
}

/// Validated `POST /api/v1/admission/invites` `201 Created` response (`ADR-0006` §19.1 #2).
/// Zeroizes raw `invite_code` and `invite_uri` on drop and redacts them in `Debug`.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct AdminRemoteInviteWireResponse {
    pub invite_code: String,
    #[zeroize(skip)]
    pub code_sha256: String,
    #[zeroize(skip)]
    pub target_role: CommunityRole,
    #[zeroize(skip)]
    pub max_uses: u32,
    #[zeroize(skip)]
    pub expires_at_unix: i64,
    pub invite_uri: String,
}

impl fmt::Debug for AdminRemoteInviteWireResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminRemoteInviteWireResponse")
            .field("invite_code", &"<REDACTED_INVITE_CODE>")
            .field("code_sha256", &self.code_sha256)
            .field("target_role", &self.target_role)
            .field("max_uses", &self.max_uses)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("invite_uri", &"<REDACTED_INVITE_URI>")
            .finish()
    }
}

/// Builds canonical JSON body for `POST /api/v1/admission/invites`.
#[must_use]
pub fn build_admin_remote_invite_request_body(
    target_role_db_str: &str,
    ttl_seconds: u64,
    max_uses: u32,
) -> String {
    serde_json::json!({
        "target_role": target_role_db_str,
        "ttl_seconds": ttl_seconds,
        "max_uses": max_uses,
    })
    .to_string()
}

/// Maps HTTP status & strictly validates `POST /api/v1/admission/invites` response.
pub fn parse_admin_remote_invite_http_response(
    status: u16,
    body: &[u8],
    expected_relay_host: &str,
    trace_id: &str,
) -> Result<AdminRemoteInviteWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 | 201 => {
            if body.is_empty() || body.len() > JSON_API_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("admin invite response empty or exceeded 16 KiB cap"));
            }
            let parsed: AdminRemoteInviteWireResponse =
                serde_json::from_slice(body).map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("admin invite response failed strict schema validation")
                })?;
            let expected_uri = format!(
                "nostr+community://{}?invite={}",
                expected_relay_host.to_ascii_lowercase(),
                parsed.invite_code
            );
            let valid_code = parsed.invite_code.starts_with("inv_")
                && parsed.invite_code.len() <= 256
                && parsed
                    .invite_code
                    .bytes()
                    .all(|b| (0x21..=0x7E).contains(&b));
            if !valid_code
                || !is_canonical_hex64(&parsed.code_sha256)
                || parsed.max_uses == 0
                || parsed.invite_uri != expected_uri
            {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("admin invite response violated canonical invite code/URI contract"));
            }
            Ok(parsed)
        }
        400 => Err(DomainError::new(
            ErrorCode::AdmissionInviteMalformed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admin invite parameters rejected as malformed")),
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admin invite NIP-98 authentication failed")),
        403 => {
            let code = extract_server_error_code(body).unwrap_or(ErrorCode::RelayChannelAclDenied);
            Err(DomainError::new(code, MODULE_BOUNDARY, trace_id)
                .with_detail("admin invite forbidden by steward role policy"))
        }
        429 => Err(
            DomainError::new(ErrorCode::RelayRateLimited, MODULE_BOUNDARY, trace_id)
                .with_detail("active admission invite ceiling or rate limit reached"),
        ),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("admin invite endpoint returned unexpected HTTP status"),
        ),
    }
}

/// Strictly validated privacy-preserving update manifest from `GET https://<platform_domain>/download/latest.json`
/// (`ADR-0006` §19.2 #1, `SEC-SJ-07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppUpdateManifestWire {
    pub schema_version: u32,
    pub version: String,
    pub build_number: u32,
    pub sha256_arm64: String,
    pub sha256_armeabi: String,
    pub download_url_arm64: String,
    pub download_url_armeabi: String,
    pub release_notes_short: String,
}

/// Strict linear-time semver validator matching `^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$` (`SEC-SJ-07`).
#[must_use]
pub fn is_valid_strict_semver(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 32 || !raw.is_ascii() {
        return false;
    }
    let (core, pre_opt) = match raw.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (raw, None),
    };
    let mut parts = core.split('.');
    let (Some(maj), Some(min), Some(pat), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    for seg in [maj, min, pat] {
        if seg.is_empty() || seg.len() > 6 || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    if let Some(pre) = pre_opt {
        if pre.is_empty()
            || pre.starts_with('.')
            || pre.ends_with('.')
            || pre.contains("..")
            || !pre
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return false;
        }
    }
    true
}

/// Validates a pinned APK download URL matching `^https://<expected_domain>/download/[A-Za-z0-9][A-Za-z0-9._-]*\.apk$`
/// (`SEC-SJ-07`, rejecting `..`, query, fragment, userinfo, non-443 ports, and off-origin hosts).
#[must_use]
pub fn is_valid_pinned_apk_download_url(raw_url: &str, expected_domain: &str) -> bool {
    let domain_lower = expected_domain.trim().to_ascii_lowercase();
    if !is_valid_public_fqdn(&domain_lower) {
        return false;
    }
    let prefix = format!("https://{domain_lower}/download/");
    let Some(filename) = raw_url.strip_prefix(&prefix) else {
        return false;
    };
    if filename.len() < 5
        || filename.len() > 128
        || !filename.ends_with(".apk")
        || filename.contains("..")
    {
        return false;
    }
    let bytes = filename.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Rejects URI schemes, domain patterns (`foo.com`, `www.*`), raw HTML/script, control/BiDi chars,
/// and GPS patterns in `release_notes_short` (`<= 280` chars, `SEC-SJ-07`).
pub fn validate_release_notes_short_plain_text(
    raw: &str,
    trace_id: &str,
) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.chars().count() > APP_UPDATE_RELEASE_NOTES_MAX_CHARS
        || has_forbidden_control_or_bidi(trimmed, false)
    {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("app update release_notes_short failed length or control/BiDi hygiene"));
    }
    reject_raw_html_or_script(trimmed, trace_id).map_err(|_| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("app update release_notes_short rejected raw HTML or script")
    })?;
    validate_event_location_zero_gps(trimmed, trace_id).map_err(|_| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("app update release_notes_short rejected GPS pattern")
    })?;

    let lower = trimmed.to_ascii_lowercase();
    for forbidden_scheme in [
        "://",
        "http:",
        "https:",
        "lightning:",
        "nostr:",
        "bitcoin:",
        "mailto:",
        "javascript:",
        "data:",
        "tel:",
        "www.",
    ] {
        if lower.contains(forbidden_scheme) {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("app update release_notes_short forbids URI schemes and links"));
        }
    }

    // Reject bare domain-like tokens (e.g. `evil.com`, `getkijiji.com`, `bit.ly`) without false-positives on versions (`1.0.1`)
    for token in lower.split(|c: char| {
        c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '"' | '\'')
    }) {
        let cleaned = token.trim_matches('.');
        if cleaned.contains('.') {
            if let Some((left, right)) = cleaned.rsplit_once('.') {
                let left_has_alpha = left.bytes().any(|b| b.is_ascii_alphabetic());
                let left_valid_label = !left.is_empty()
                    && left
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'));
                let right_is_tld = (2..=12).contains(&right.len())
                    && right.bytes().all(|b| b.is_ascii_alphabetic());
                if left_has_alpha && left_valid_label && right_is_tld {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("app update release_notes_short forbids domain names"));
                }
            }
        }
    }

    Ok(trimmed.to_string())
}

/// Validates HTTP response from `GET https://<platform_domain>/download/latest.json` fail-closed (`SEC-SJ-07`).
pub fn parse_app_update_manifest_http_response(
    status: u16,
    content_type: Option<&str>,
    body: &[u8],
    expected_domain: &str,
    trace_id: &str,
) -> Result<AppUpdateManifestWire, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("app update manifest strictly forbids HTTP redirects (max_redirects=0)"));
    }
    if status != 200 {
        return Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("app update manifest endpoint returned non-200 HTTP status"),
        );
    }
    if let Some(ct) = content_type {
        let media = ct.split(';').next().unwrap_or("").trim();
        if !media.eq_ignore_ascii_case("application/json") {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("app update manifest Content-Type must be application/json"));
        }
    }
    if body.is_empty() || body.len() > APP_UPDATE_MANIFEST_MAX_BODY_BYTES {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("app update manifest empty or exceeded 4 KiB cap"));
    }
    let mut parsed: AppUpdateManifestWire = serde_json::from_slice(body).map_err(|_| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("app update manifest failed strict schema validation")
    })?;
    if parsed.schema_version != 1
        || parsed.build_number == 0
        || !is_valid_strict_semver(&parsed.version)
        || !is_canonical_hex64(&parsed.sha256_arm64)
        || !is_canonical_hex64(&parsed.sha256_armeabi)
        || !is_valid_pinned_apk_download_url(&parsed.download_url_arm64, expected_domain)
        || !is_valid_pinned_apk_download_url(&parsed.download_url_armeabi, expected_domain)
    {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("app update manifest failed semver, SHA-256, or pinned APK URL validation"));
    }
    parsed.release_notes_short =
        validate_release_notes_short_plain_text(&parsed.release_notes_short, trace_id)?;
    Ok(parsed)
}

/// Deterministic integer fixed-point historical BTC/USD closing sample (`SEC-SJ-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalBtcUsdPoint {
    pub timestamp_unix: i64,
    /// USD cents per 1 BTC (e.g., `$95,000.50` -> `9_500_050`). Always `>= 1`.
    pub usd_cents_per_btc: u64,
}

/// Maps Sprint J/K timeframe key (`"1d" | "1w" | "1m" | "1y"`) to `(blockchain_timespan, window_secs)`.
#[must_use]
pub fn parse_btc_history_timeframe(timeframe: &str) -> Option<(&'static str, i64)> {
    match timeframe {
        "1d" => Some(("1days", 86_400)),
        "1w" => Some(("7days", 7 * 86_400)),
        "1m" => Some(("30days", 30 * 86_400)),
        "1y" => Some(("1year", 365 * 86_400)),
        _ => None,
    }
}

/// Returns the Coinbase Exchange candles path for a validated timeframe (`3600s` hourly candles
/// for `"1d"` intraday resolution; `86400s` daily candles for `"1w" | "1m" | "1y"`).
#[cfg(any(feature = "live-relay-tls", test))]
#[must_use]
fn coinbase_candles_path_for_timeframe(timeframe: &str) -> &'static str {
    if timeframe == "1d" {
        COINBASE_EXCHANGE_CANDLES_1D_PATH
    } else {
        COINBASE_EXCHANGE_CANDLES_DAILY_PATH
    }
}

/// Deterministically downsamples an ascending series to at most `max_points` (`<= 48`),
/// always preserving the first and last sample.
#[must_use]
pub fn downsample_historical_btc_points(
    points: Vec<HistoricalBtcUsdPoint>,
    max_points: usize,
) -> Vec<HistoricalBtcUsdPoint> {
    if points.len() <= max_points || max_points < 2 {
        return points;
    }
    let last_idx = points.len() - 1;
    let denom = max_points - 1;
    let mut out = Vec::with_capacity(max_points);
    for i in 0..max_points {
        let idx = (i * last_idx) / denom;
        let candidate = points[idx];
        if out
            .last()
            .is_none_or(|prev: &HistoricalBtcUsdPoint| prev.timestamp_unix < candidate.timestamp_unix)
        {
            out.push(candidate);
        }
    }
    if out
        .last()
        .is_none_or(|prev| prev.timestamp_unix != points[last_idx].timestamp_unix)
    {
        if out.len() == max_points {
            let _ = out.pop();
        }
        out.push(points[last_idx]);
    }
    out
}

fn usd_float_to_checked_cents(raw: f64, trace_id: &str) -> Result<u64, DomainError> {
    if !raw.is_finite() || raw <= 0.0 || raw > 1_000_000_000.0 {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("historical BTC/USD price was non-finite or out of bounds"));
    }
    let scaled = (raw * 100.0).round();
    if !scaled.is_finite() || scaled < 1.0 || scaled > (u64::MAX as f64) {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("historical BTC/USD price failed checked fixed-point conversion"));
    }
    Ok(scaled as u64)
}

/// Parses primary `api.blockchain.info/charts/market-price` JSON fail-closed (`SEC-SJ-08`).
pub fn parse_blockchain_info_market_price_json(
    body: &[u8],
    trace_id: &str,
) -> Result<Vec<HistoricalBtcUsdPoint>, DomainError> {
    if body.is_empty() || body.len() > BTC_RATE_HISTORY_MAX_BODY_BYTES {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("blockchain.info market-price body empty or exceeded 64 KiB cap"));
    }
    let root: Value = serde_json::from_slice(body).map_err(|_| {
        DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("blockchain.info market-price JSON malformed")
    })?;
    let values = root
        .get("values")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("blockchain.info market-price missing values array")
        })?;
    if values.len() < 2 || values.len() > 2_048 {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("blockchain.info market-price series length out of bounds"));
    }
    let mut parsed = Vec::with_capacity(values.len());
    let mut prev_ts: Option<i64> = None;
    for entry in values {
        let ts = entry.get("x").and_then(Value::as_i64).ok_or_else(|| {
            DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("blockchain.info sample missing integer timestamp x")
        })?;
        let y = entry.get("y").and_then(Value::as_f64).ok_or_else(|| {
            DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("blockchain.info sample missing numeric price y")
        })?;
        if ts <= 0 || prev_ts.is_some_and(|p| ts <= p) {
            return Err(DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("blockchain.info timestamps must be strictly positive and monotonic"));
        }
        prev_ts = Some(ts);
        let usd_cents_per_btc = usd_float_to_checked_cents(y, trace_id)?;
        parsed.push(HistoricalBtcUsdPoint {
            timestamp_unix: ts,
            usd_cents_per_btc,
        });
    }
    Ok(downsample_historical_btc_points(
        parsed,
        BTC_RATE_HISTORY_MAX_POINTS,
    ))
}

/// Parses secondary fallback `api.exchange.coinbase.com/products/BTC-USD/candles?granularity=86400`
/// JSON fail-closed (`SEC-SJ-08`).
pub fn parse_coinbase_btc_usd_candles_json(
    body: &[u8],
    timeframe: &str,
    trace_id: &str,
) -> Result<Vec<HistoricalBtcUsdPoint>, DomainError> {
    let Some((_, window_secs)) = parse_btc_history_timeframe(timeframe) else {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("invalid historical BTC rate timeframe"));
    };
    if body.is_empty() || body.len() > BTC_RATE_HISTORY_MAX_BODY_BYTES {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("coinbase candles body empty or exceeded 64 KiB cap"));
    }
    let rows: Vec<Value> = serde_json::from_slice(body).map_err(|_| {
        DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("coinbase candles JSON malformed")
    })?;
    if rows.len() < 2 || rows.len() > 1_024 {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("coinbase candles array length out of bounds"));
    }
    let mut raw_points = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(arr) = row.as_array() else {
            return Err(DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("coinbase candle row is not an array"));
        };
        if arr.len() < 5 {
            return Err(DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("coinbase candle row missing close field"));
        }
        let ts = arr[0].as_i64().ok_or_else(|| {
            DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("coinbase candle missing integer timestamp")
        })?;
        let close = arr[4].as_f64().ok_or_else(|| {
            DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("coinbase candle missing numeric close")
        })?;
        if ts <= 0 {
            return Err(DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("coinbase candle timestamp must be positive"));
        }
        let usd_cents_per_btc = usd_float_to_checked_cents(close, trace_id)?;
        raw_points.push(HistoricalBtcUsdPoint {
            timestamp_unix: ts,
            usd_cents_per_btc,
        });
    }
    raw_points.sort_by_key(|p| p.timestamp_unix);
    for w in raw_points.windows(2) {
        if w[1].timestamp_unix <= w[0].timestamp_unix {
            return Err(DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("coinbase candles contained duplicate timestamps"));
        }
    }
    let newest_ts = raw_points[raw_points.len() - 1].timestamp_unix;
    let cutoff = newest_ts.saturating_sub(window_secs);
    let filtered: Vec<HistoricalBtcUsdPoint> = raw_points
        .into_iter()
        .filter(|p| p.timestamp_unix >= cutoff)
        .collect();
    if filtered.len() < 2 {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("coinbase candles had fewer than 2 samples in requested timeframe"));
    }
    Ok(downsample_historical_btc_points(
        filtered,
        BTC_RATE_HISTORY_MAX_POINTS,
    ))
}

/// Maps HTTP status & validates `PUT /api/v1/handles/{slot}` response fail-closed:
/// - `3xx` -> `RelayFailClosedMisconfigured` (`max_redirects = 0`)
/// - `200 | 201` -> strict `HandlePutWireResponse` (`deny_unknown_fields`)
/// - `401` -> `RelayAuthChallengeFailed`
/// - `403` -> `RelayChannelAclDenied`
/// - `409` -> `HandleReservedOrImpersonation`
/// - `429` -> `RelayRateLimited`
/// - `400` -> `HandleFormatInvalid`
pub fn parse_handle_put_http_response(
    status: u16,
    body: &[u8],
    expected_slot: &str,
    trace_id: &str,
) -> Result<HandlePutWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 | 201 => {
            if body.is_empty() || body.len() > JSON_API_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("handle PUT response empty or exceeded 16 KiB cap"));
            }
            let parsed: HandlePutWireResponse = serde_json::from_slice(body).map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("handle PUT 2xx response failed strict HandlePutWireResponse schema")
            })?;
            if parsed.profile_slot != expected_slot
                || !matches!(parsed.status.as_str(), "reserved_pending_backup" | "active")
                || parsed.handle_normalized.trim().is_empty()
                || !is_valid_public_fqdn(&parsed.lnurl_domain.to_ascii_lowercase())
            {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("handle PUT response contained invalid slot, status, handle, or domain"));
            }
            Ok(parsed)
        }
        400 => Err(DomainError::new(
            ErrorCode::HandleFormatInvalid,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("handle PUT rejected as invalid handle format or slot")),
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("handle PUT NIP-98 authentication failed")),
        403 => Err(DomainError::new(
            ErrorCode::RelayChannelAclDenied,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("handle PUT forbidden by community relay ACL")),
        409 => Err(DomainError::new(
            ErrorCode::HandleReservedOrImpersonation,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("handle PUT rejected due to reservation, collision, or impersonation conflict")),
        429 => Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("handle PUT rate-limited by community relay")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("handle PUT endpoint returned unexpected HTTP status"),
        ),
    }
}

/// Pure parser for Coinbase zero-auth public `GET /v2/exchange-rates?currency=BTC` JSON (`H1`).
/// Converts fiat-per-BTC prices strictly for allowlisted currencies into bounded integer
/// `sats_per_major_unit_x100` (`1..=100_000_000_000`), failing closed on malformed/empty/oversized
/// payloads or when zero valid allowlisted quotes can be extracted.
pub fn parse_coinbase_btc_rates_json(
    body: &[u8],
    trace_id: &str,
) -> Result<Vec<PublicBtcFiatRateQuote>, DomainError> {
    if body.is_empty() || body.len() > FIAT_RATES_MAX_BODY_BYTES {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("public BTC fiat rates body empty or exceeded 64 KiB cap"));
    }
    let val: Value = serde_json::from_slice(body).map_err(|_| {
        DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("public BTC fiat rates body is not valid JSON")
    })?;
    let data = val.get("data").and_then(Value::as_object).ok_or_else(|| {
        DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("public BTC fiat rates JSON missing data object")
    })?;
    if let Some(base_val) = data.get("currency") {
        let base_ok = base_val
            .as_str()
            .is_some_and(|c| c.trim().eq_ignore_ascii_case("BTC"));
        if !base_ok {
            return Err(DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("public BTC fiat rates base currency must be BTC"));
        }
    }
    let rates = data
        .get("rates")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("public BTC fiat rates JSON missing data.rates object")
        })?;

    let mut quotes = Vec::with_capacity(PUBLIC_FIAT_RATES_ALLOWLIST.len());
    for &ccy in PUBLIC_FIAT_RATES_ALLOWLIST {
        let Some(raw_val) = rates.get(ccy) else {
            continue;
        };
        let parsed_price = match raw_val {
            Value::String(s) => s.trim().parse::<f64>().ok(),
            Value::Number(n) => n.as_f64(),
            _ => None,
        };
        let Some(btc_price_in_ccy) = parsed_price else {
            continue;
        };
        if !btc_price_in_ccy.is_finite() || btc_price_in_ccy <= 0.0 {
            continue;
        }
        let raw_x100 = (100_000_000.0_f64 / btc_price_in_ccy) * 100.0_f64;
        if !raw_x100.is_finite()
            || raw_x100 <= 0.0
            || raw_x100 > (MAX_SATS_PER_MAJOR_UNIT_X100 as f64)
        {
            continue;
        }
        let rounded = raw_x100.round() as u64;
        if rounded == 0 || rounded > MAX_SATS_PER_MAJOR_UNIT_X100 {
            continue;
        }
        quotes.push(PublicBtcFiatRateQuote {
            currency_code: ccy.to_string(),
            sats_per_major_unit_x100: rounded,
        });
    }

    if quotes.is_empty() {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("public BTC fiat rates payload yielded zero valid allowlisted quotes"));
    }
    Ok(quotes)
}

/// Maps HTTP status & strictly validates `GET /api/v1/member/me` response fail-closed:
/// - Rejects `3xx` redirects (`max_redirects = 0` -> `RelayFailClosedMisconfigured`).
/// - Rejects empty or `> 64 KiB` bodies, non-canonical `pubkey`, oversized `roles`/`enrolled_cohorts`,
///   and control/BiDi characters in cohort identifiers.
/// - Computes `primary_role` strictly using canonical role precedence
///   (`Owner > BoardAdmin > Moderator > Educator > VerifiedMerchant > ShopManager > CashierPos > ProgramMember > Neighbor > ProbationMember > Tourist`).
/// - Maps `401` -> `RelayAuthChallengeFailed`, `403` -> `RelayMembershipDenied`, `429` -> `RelayRateLimited`,
///   `404`/other -> `RelayUnreachable`.
pub fn parse_member_self_profile_http_response(
    status: u16,
    body: &[u8],
    trace_id: &str,
) -> Result<MemberSelfProfileWireResult, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 => {
            if body.is_empty() || body.len() > MEMBER_SELF_PROFILE_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("member self-profile response empty or exceeded 64 KiB cap"));
            }
            let parsed: MemberSelfProfileServerJson = serde_json::from_slice(body).map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("member self-profile response failed JSON schema validation")
            })?;
            let pubkey = parsed.pubkey.trim().to_ascii_lowercase();
            if !is_canonical_hex64(&pubkey) {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("member self-profile pubkey must be canonical 64-char lowercase hex"));
            }
            if parsed.roles.len() > MAX_MEMBER_SELF_ROLES
                || parsed.enrolled_cohorts.len() > MAX_MEMBER_SELF_COHORTS
            {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("member self-profile roles or enrolled_cohorts exceeded safety cap"));
            }
            let mut clean_cohorts = Vec::with_capacity(parsed.enrolled_cohorts.len());
            for cohort in parsed.enrolled_cohorts {
                let trimmed = cohort.trim();
                if trimmed.is_empty()
                    || trimmed.len() > MAX_MEMBER_SELF_COHORT_LEN
                    || has_forbidden_control_or_bidi(trimmed, false)
                {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("member self-profile cohort identifier failed hygiene validation"));
                }
                clean_cohorts.push(trimmed.to_string());
            }
            let mut roles = parsed.roles;
            let primary_role = if let Some(highest) = highest_community_role(&roles) {
                highest
            } else if let Some(server_primary) = parsed.primary_role {
                roles.push(server_primary);
                server_primary
            } else if parsed.is_banned {
                CommunityRole::Neighbor
            } else {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("active member self-profile missing roles"));
            };
            Ok(MemberSelfProfileWireResult {
                pubkey,
                roles,
                primary_role,
                enrolled_cohorts: clean_cohorts,
                is_banned: parsed.is_banned,
            })
        }
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("member self-profile NIP-98 authentication failed")),
        403 => Err(DomainError::new(
            ErrorCode::RelayMembershipDenied,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("member self-profile access denied (membership revoked or banned)")),
        429 => Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("member self-profile endpoint rate-limited")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("member self-profile endpoint unavailable or unsupported"),
        ),
    }
}

/// Builds the canonical compact JSON body for `POST /api/v1/admin/auth/qr-resolve` so
/// NIP-98 `payload` SHA-256 digests match outbound wire bytes identically (`ADR-0006` §12,
/// matching `services/relay-server/src/admin_api/mod.rs` `AdminQrResolveRequest`).
#[must_use]
pub fn build_admin_qr_resolve_request_body(code: &str) -> String {
    let trimmed = code.trim();
    if trimmed.starts_with("qch_") {
        serde_json::json!({ "challenge_id": trimmed }).to_string()
    } else {
        serde_json::json!({ "short_code": trimmed }).to_string()
    }
}

/// Builds the canonical compact JSON body for `POST /api/v1/admin/auth/qr-approve` so
/// NIP-98 `payload` SHA-256 digests match outbound wire bytes identically (`ADR-0006` §12).
#[must_use]
pub fn build_admin_qr_approve_request_body(challenge_id: &str, sas_code: &str) -> String {
    serde_json::json!({
        "challenge_id": challenge_id,
        "sas_code": sas_code,
    })
    .to_string()
}

/// Validates a canonical admin QR challenge identifier (`8..=128` ASCII `[A-Za-z0-9_-]`).
#[must_use]
pub fn is_valid_admin_qr_challenge_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    (8..=128).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates a canonical 4-digit admin QR SAS verification code (`0000..=9999`).
#[must_use]
pub fn is_valid_admin_qr_sas_code(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 4 && trimmed.bytes().all(|b| b.is_ascii_digit())
}

/// Maps HTTP status & validates `POST /api/v1/admin/auth/qr-resolve` response fail-closed
/// (`ADR-0006` §12, enforcing strict active relay origin pinning against phishing!).
pub fn parse_admin_qr_resolve_http_response(
    status: u16,
    body: &[u8],
    expected_relay_host: &str,
    trace_id: &str,
) -> Result<AdminQrResolveWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 | 201 => {
            if body.is_empty() || body.len() > JSON_API_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("admin QR resolve response empty or exceeded 16 KiB cap"));
            }
            let parsed: AdminQrResolveWireResponse = serde_json::from_slice(body).map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("admin QR resolve 2xx response failed strict schema validation")
            })?;
            let clean_challenge = parsed.challenge_id.trim();
            let clean_sas = parsed.sas_code.trim();
            let clean_origin_raw = parsed.relay_origin.trim().trim_end_matches('/');
            if !is_valid_admin_qr_challenge_id(clean_challenge)
                || !is_valid_admin_qr_sas_code(clean_sas)
                || parsed.expires_at_unix <= 0
            {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("admin QR resolve returned invalid challenge_id, sas_code, or expires_at_unix"));
            }
            let returned_host =
                parse_and_validate_bare_https_origin(clean_origin_raw, trace_id).map_err(|_| {
                    DomainError::new(
                        ErrorCode::SignerRelayUrlMismatch,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("admin QR resolve returned invalid relay_origin")
                })?;
            if !returned_host.eq_ignore_ascii_case(expected_relay_host) {
                return Err(DomainError::new(
                    ErrorCode::SignerRelayUrlMismatch,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("admin QR resolve relay_origin did not match active community host"));
            }
            let clean_short_code = match parsed.short_code.as_deref().map(str::trim) {
                None | Some("") => None,
                Some(sc) => {
                    if sc.len() > 16 || !sc.bytes().all(|b| b.is_ascii_alphanumeric()) {
                        return Err(DomainError::new(
                            ErrorCode::RelayFailClosedMisconfigured,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("admin QR resolve returned malformed short_code"));
                    }
                    Some(sc.to_ascii_uppercase())
                }
            };
            Ok(AdminQrResolveWireResponse {
                challenge_id: clean_challenge.to_string(),
                short_code: clean_short_code,
                sas_code: clean_sas.to_string(),
                relay_origin: format!("https://{}", returned_host.to_ascii_lowercase()),
                expires_at_unix: parsed.expires_at_unix,
            })
        }
        400 | 404 | 409 | 410 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::AdmissionInviteInvalid),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admin login pairing code is invalid, unknown, or expired")),
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admin QR resolve NIP-98 authentication failed")),
        403 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::RelayChannelAclDenied),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admin QR resolve denied by community RBAC policy")),
        429 => Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admin QR resolve rate-limited")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("admin QR resolve endpoint returned unexpected HTTP status"),
        ),
    }
}

/// Maps HTTP status & validates `POST /api/v1/admin/auth/qr-approve` response fail-closed
/// (`ADR-0006` §12).
pub fn parse_admin_qr_approve_http_response(
    status: u16,
    body: &[u8],
    trace_id: &str,
) -> Result<AdminQrApproveWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 | 201 => {
            if body.is_empty() || body.len() > JSON_API_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("admin QR approve response empty or exceeded 16 KiB cap"));
            }
            let parsed: AdminQrApproveWireResponse = serde_json::from_slice(body).map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("admin QR approve 2xx response failed strict schema validation")
            })?;
            if !parsed.approved || parsed.expires_at_unix <= 0 {
                return Err(DomainError::new(
                    ErrorCode::RelayAuthChallengeFailed,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("admin QR approve response did not confirm approval"));
            }
            let clean_challenge_id = match parsed.challenge_id.as_deref().map(str::trim) {
                None | Some("") => None,
                Some(cid) => {
                    if !is_valid_admin_qr_challenge_id(cid) {
                        return Err(DomainError::new(
                            ErrorCode::RelayFailClosedMisconfigured,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("admin QR approve returned malformed challenge_id"));
                    }
                    Some(cid.to_string())
                }
            };
            let clean_pubkey = match parsed.pubkey.as_deref().map(str::trim) {
                None | Some("") => None,
                Some(pk) => {
                    if pk.len() != 64 || !pk.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(DomainError::new(
                            ErrorCode::RelayFailClosedMisconfigured,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("admin QR approve returned malformed pubkey"));
                    }
                    Some(pk.to_ascii_lowercase())
                }
            };
            Ok(AdminQrApproveWireResponse {
                approved: parsed.approved,
                challenge_id: clean_challenge_id,
                pubkey: clean_pubkey,
                roles: parsed.roles,
                expires_at_unix: parsed.expires_at_unix,
            })
        }
        400 | 404 | 409 | 410 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::AdmissionInviteInvalid),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admin login challenge is invalid, expired, or already used")),
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admin QR approve NIP-98 authentication failed")),
        403 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::RelayChannelAclDenied),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admin QR approve denied by community RBAC policy")),
        429 => Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admin QR approve rate-limited")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("admin QR approve endpoint returned unexpected HTTP status"),
        ),
    }
}

fn extract_server_error_code(body: &[u8]) -> Option<ErrorCode> {
    let val: Value = serde_json::from_slice(body).ok()?;
    let code_str = val
        .get("error")
        .or_else(|| val.get("error_code"))
        .or_else(|| val.get("code"))?
        .as_str()?;
    serde_json::from_value::<ErrorCode>(Value::String(code_str.to_string())).ok()
}

fn extract_raw_server_error_code_str(body: &[u8]) -> Option<String> {
    let val: Value = serde_json::from_slice(body).ok()?;
    let code_str = val
        .get("error")
        .or_else(|| val.get("error_code"))
        .or_else(|| val.get("code"))?
        .as_str()?
        .trim();
    if code_str.is_empty()
        || code_str.len() > 64
        || !code_str
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    Some(code_str.to_string())
}

/// Validates a canonical Member Merchant Verification Claim ID (`mcl_<24lowerhex>`, `ADR-0007` §10.1 #2).
#[must_use]
pub fn is_valid_merchant_claim_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 28
        && trimmed.starts_with("mcl_")
        && trimmed[4..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a canonical Classroom Phone Signing Request ID (`srq_<24lowerhex>`, `ADR-0006` §13.3 #1).
#[must_use]
pub fn is_valid_admin_sign_request_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 28
        && trimmed.starts_with("srq_")
        && trimmed[4..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a canonical Governance Phone Signing Request ID (`gsq_<24lowerhex>`, `ADR-0006` §15.4 #6).
#[must_use]
pub fn is_valid_governance_sign_request_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 28
        && trimmed.starts_with("gsq_")
        && trimmed[4..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a canonical Governance `target_slug` for `kind:1` announcements or `kind:30078` groups (`ADR-0006` §15.4 #6).
#[must_use]
pub fn is_valid_governance_target_slug(kind: u16, raw: &str) -> bool {
    let trimmed = raw.trim();
    match kind {
        1 => is_valid_classroom_d_slug(trimmed),
        30078 => !trimmed.starts_with('#') && is_valid_member_group_slug(trimmed),
        _ => false,
    }
}

/// Validates a canonical privacy-first Townsquare report signal category (`ADR-0006` §15.3 #1).
#[must_use]
pub fn is_valid_townsquare_report_signal_category(raw: &str) -> bool {
    matches!(
        raw.trim(),
        "spam" | "scam" | "harassment" | "illegal" | "off_topic"
    )
}

/// Builds the exact compact JSON body for `POST /api/v1/townsquare/report-signal` (`ADR-0006` §15.3 #1)
/// so NIP-98 `payload` SHA-256 digests match outbound wire bytes identically.
#[must_use]
pub fn build_townsquare_report_signal_request_body(
    target_event_id: &str,
    category: &str,
) -> String {
    let req = TownsquareReportSignalWireRequest {
        target_event_id: target_event_id.trim().to_ascii_lowercase(),
        category: category.trim().to_ascii_lowercase(),
    };
    serde_json::to_string(&req).unwrap_or_else(|_| {
        format!(
            "{{\"target_event_id\":\"{}\",\"category\":\"{}\"}}",
            req.target_event_id, req.category
        )
    })
}

/// Validates a canonical Classroom `d`-slug (`1..=128` chars, `^[a-z0-9][a-z0-9_-]{0,127}$`, `ADR-0006` §13.2 #2).
#[must_use]
pub fn is_valid_classroom_d_slug(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first_ok = matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9');
    first_ok
        && bytes
            .iter()
            .all(|&b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Builds the canonical compact JSON body for `POST /api/v1/merchants/claims` matching `ADR-0007` §10.3 #2
/// byte-for-byte so NIP-98 `payload` SHA-256 digests match outbound wire bytes identically.
/// Strictly omits `requested_lat_e5` / `requested_lon_e5` (Zero-GPS client invariant).
#[must_use]
pub fn build_merchant_claim_request_body(
    osm_node_id: Option<i64>,
    requested_shop_name: Option<&str>,
    requested_category: Option<&str>,
    requested_landmark: Option<&str>,
    steward_note: Option<&str>,
) -> String {
    let mut map = serde_json::Map::new();
    if let Some(id) = osm_node_id {
        map.insert("osm_node_id".to_string(), Value::from(id));
    }
    if let Some(name) = requested_shop_name.map(str::trim).filter(|s| !s.is_empty()) {
        map.insert("requested_shop_name".to_string(), Value::from(name));
    }
    if let Some(cat) = requested_category.map(str::trim).filter(|s| !s.is_empty()) {
        map.insert("requested_category".to_string(), Value::from(cat));
    }
    if let Some(lm) = requested_landmark.map(str::trim).filter(|s| !s.is_empty()) {
        map.insert("requested_landmark".to_string(), Value::from(lm));
    }
    if let Some(note) = steward_note.map(str::trim).filter(|s| !s.is_empty()) {
        map.insert("steward_note".to_string(), Value::from(note));
    }
    Value::Object(map).to_string()
}

/// Builds the exact compact JSON body `{"signed_event":<envelope>}` for
/// `POST /api/v1/admin/classroom/sign-requests/{req_id}/complete` (`ADR-0006` §13.3 #2)
/// so NIP-98 `payload` SHA-256 digests match outbound wire bytes identically.
#[must_use]
pub fn build_complete_admin_sign_request_body(signed_event_json: &str) -> String {
    let trimmed = signed_event_json.trim();
    if trimmed.starts_with("{\"signed_event\":") {
        trimmed.to_string()
    } else {
        format!("{{\"signed_event\":{trimmed}}}")
    }
}

fn validate_merchant_verification_claim(
    claim: &MerchantVerificationClaimWire,
    trace_id: &str,
) -> Result<(), DomainError> {
    if !is_valid_merchant_claim_id(&claim.claim_id)
        || !is_canonical_hex64(&claim.claimant_pubkey)
        || !matches!(
            claim.status.as_str(),
            "pending" | "approved" | "rejected" | "withdrawn"
        )
        || claim.requested_shop_name.trim().is_empty()
        || claim.requested_shop_name.chars().count() > 64
        || claim.requested_category.trim().is_empty()
        || claim.requested_category.chars().count() > 32
        || claim.requested_landmark.trim().is_empty()
        || claim.requested_landmark.chars().count() > 96
        || claim.steward_note.chars().count() > 280
        || claim.review_reason.chars().count() > 280
        || claim.created_at_unix <= 0
        || claim.updated_at_unix < claim.created_at_unix
        || has_forbidden_control_or_bidi(&claim.requested_shop_name, false)
        || has_forbidden_control_or_bidi(&claim.requested_category, false)
        || has_forbidden_control_or_bidi(&claim.requested_landmark, false)
        || has_forbidden_control_or_bidi(&claim.steward_note, true)
        || has_forbidden_control_or_bidi(&claim.review_reason, true)
    {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("merchant verification claim payload failed strict ADR-0007 validation"));
    }
    if let Some(ref reviewer) = claim.reviewed_by_pubkey {
        if !is_canonical_hex64(reviewer) {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("merchant verification claim reviewed_by_pubkey must be 64-hex"));
        }
    }
    if let Some(lat) = claim.requested_lat_e5 {
        if !(-8_505_110..=8_505_110).contains(&lat) {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("merchant verification claim requested_lat_e5 out of Web Mercator bounds"));
        }
    }
    if let Some(lon) = claim.requested_lon_e5 {
        if !(-18_000_000..=18_000_000).contains(&lon) {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("merchant verification claim requested_lon_e5 out of WGS-84 bounds"));
        }
    }
    Ok(())
}

/// Maps HTTP status & validates `POST /api/v1/merchants/claims` response fail-closed (`ADR-0007` §10.3–§10.4).
/// Preserves stable Sprint F conflict/rate-limit codes (`MERCHANT_SHOP_ALREADY_CLAIMED`,
/// `MERCHANT_CLAIM_ALREADY_PENDING`, `MERCHANT_CLAIM_RATE_LIMITED`) in `MerchantClaimSubmitWireOutcome.error_code`.
pub fn parse_submit_merchant_claim_http_response(
    status: u16,
    body: &[u8],
    trace_id: &str,
) -> Result<MerchantClaimSubmitWireOutcome, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 | 201 => {
            if body.is_empty() || body.len() > JSON_API_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("merchant claim submit response empty or exceeded 16 KiB cap"));
            }
            let parsed: MerchantClaimWithdrawWireResponse =
                serde_json::from_slice(body).map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("merchant claim submit 2xx response failed strict schema validation")
                })?;
            validate_merchant_verification_claim(&parsed.claim, trace_id)?;
            Ok(MerchantClaimSubmitWireOutcome {
                claim: Some(parsed.claim),
                error_code: None,
            })
        }
        409 => {
            if let Some(raw_code) = extract_raw_server_error_code_str(body) {
                if matches!(
                    raw_code.as_str(),
                    "MERCHANT_SHOP_ALREADY_CLAIMED" | "MERCHANT_CLAIM_ALREADY_PENDING"
                ) {
                    return Ok(MerchantClaimSubmitWireOutcome {
                        claim: None,
                        error_code: Some(raw_code),
                    });
                }
            }
            Err(DomainError::new(
                extract_server_error_code(body).unwrap_or(ErrorCode::RelayChannelAclDenied),
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("merchant shop verification claim conflicted with existing state"))
        }
        429 => {
            let raw_code = extract_raw_server_error_code_str(body);
            if raw_code.as_deref() == Some("MERCHANT_CLAIM_RATE_LIMITED") {
                return Ok(MerchantClaimSubmitWireOutcome {
                    claim: None,
                    error_code: Some("MERCHANT_CLAIM_RATE_LIMITED".to_string()),
                });
            }
            Err(DomainError::new(
                ErrorCode::RelayRateLimited,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("merchant shop verification claim rate-limited"))
        }
        400 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::ProfileMetadataInvalid),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("merchant shop verification claim rejected as invalid input")),
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("merchant claim NIP-98 authentication failed")),
        403 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::RelayChannelAclDenied),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("merchant shop verification claim denied by community RBAC policy")),
        404 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::AdmissionInviteInvalid),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("referenced OpenStreetMap shop was not found on this community server")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("merchant claim submit endpoint returned unexpected HTTP status"),
        ),
    }
}

/// Maps HTTP status & validates `GET /api/v1/merchants/claims/me` response fail-closed (`ADR-0007` §10.3 #2).
pub fn parse_my_merchant_claim_http_response(
    status: u16,
    body: &[u8],
    trace_id: &str,
) -> Result<MerchantClaimMeWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 => {
            if body.is_empty() || body.len() > JSON_API_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("my merchant claim response empty or exceeded 16 KiB cap"));
            }
            let parsed: MerchantClaimMeWireResponse =
                serde_json::from_slice(body).map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("my merchant claim response failed strict schema validation")
                })?;
            if let Some(ref claim) = parsed.claim {
                validate_merchant_verification_claim(claim, trace_id)?;
            }
            Ok(parsed)
        }
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("my merchant claim NIP-98 authentication failed")),
        403 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::RelayChannelAclDenied),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("my merchant claim access denied")),
        429 => Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("my merchant claim endpoint rate-limited")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("my merchant claim endpoint returned unexpected HTTP status"),
        ),
    }
}

/// Maps HTTP status & validates `DELETE /api/v1/merchants/claims/me` response fail-closed (`ADR-0007` §10.3 #2).
pub fn parse_withdraw_merchant_claim_http_response(
    status: u16,
    body: &[u8],
    trace_id: &str,
) -> Result<MerchantClaimWithdrawWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 => {
            if body.is_empty() || body.len() > JSON_API_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("withdraw merchant claim response empty or exceeded 16 KiB cap"));
            }
            let parsed: MerchantClaimWithdrawWireResponse =
                serde_json::from_slice(body).map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("withdraw merchant claim response failed strict schema validation")
                })?;
            validate_merchant_verification_claim(&parsed.claim, trace_id)?;
            if parsed.claim.status != "withdrawn" {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("withdraw merchant claim response status must be 'withdrawn'"));
            }
            Ok(parsed)
        }
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("withdraw merchant claim NIP-98 authentication failed")),
        403 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::RelayChannelAclDenied),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("withdraw merchant claim denied")),
        404 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::AdmissionInviteInvalid),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("no pending merchant verification claim found to withdraw")),
        429 => Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("withdraw merchant claim endpoint rate-limited")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("withdraw merchant claim endpoint returned unexpected HTTP status"),
        ),
    }
}

/// Maps HTTP status & strictly validates `GET /api/v1/admin/classroom/sign-requests/pending` (`ADR-0006` §13.3 #2).
pub fn parse_pending_admin_sign_requests_http_response(
    status: u16,
    body: &[u8],
    trace_id: &str,
) -> Result<PendingAdminSignRequestsWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 => {
            if body.is_empty() || body.len() > ADMIN_SIGN_REQUESTS_PENDING_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("pending admin sign requests response empty or exceeded 512 KiB cap"));
            }
            let parsed: PendingAdminSignRequestsWireResponse =
                serde_json::from_slice(body).map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("pending admin sign requests response failed strict schema validation")
                })?;
            if parsed.requests.len() > MAX_PENDING_ADMIN_SIGN_REQUESTS {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("pending admin sign requests exceeded 16-item ceiling"));
            }
            for req in &parsed.requests {
                let has_protected = req.tags.iter().any(|t| t.len() == 1 && t[0] == "-");
                let common_valid = is_valid_admin_sign_request_id(&req.req_id)
                    && matches!(
                        req.kind,
                        KIND_CLASSROOM_SYLLABUS | KIND_CLASSROOM_LESSON | KIND_CLASSROOM_DELETE
                    )
                    && is_valid_classroom_d_slug(&req.d_slug)
                    && !req.summary_label.trim().is_empty()
                    && req.summary_label.chars().count() <= 128
                    && !has_forbidden_control_or_bidi(&req.summary_label, false)
                    && req.created_at_unix > 0
                    && req.expires_at_unix > req.created_at_unix
                    && has_protected;

                let kind_specific_valid = if !common_valid {
                    false
                } else if req.kind == KIND_CLASSROOM_DELETE {
                    // SEC-FB-04 / ADR-0006 §17.2: Syntactic & 3-key strict allowlist check (`-`/`a`/`k`, <= 67)
                    // requiring `d_slug` to match primary target `d_slug` from first `a`-tag.
                    // Full caller RBAC author-binding (`target_pk == caller_pubkey`) runs in `workshop_settings.rs`.
                    validate_classroom_delete_kind5_tags_and_content(
                        &req.tags,
                        &req.content,
                        "",
                        true,
                        trace_id,
                    )
                    .is_ok_and(|plan| plan.primary_d_slug == req.d_slug)
                } else {
                    req.tags
                        .iter()
                        .any(|t| t.len() == 2 && t[0] == "d" && t[1] == req.d_slug)
                };

                if !kind_specific_valid {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail(
                        "pending admin sign request failed strict ADR-0006 §13.3 / §17.2 invariant validation",
                    ));
                }
            }
            Ok(parsed)
        }
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("pending admin sign requests NIP-98 authentication failed")),
        403 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::RelayChannelAclDenied),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("pending admin sign requests denied by Classroom RBAC policy")),
        429 => Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("pending admin sign requests rate-limited")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("pending admin sign requests endpoint returned unexpected HTTP status"),
        ),
    }
}

/// Maps HTTP status & strictly validates `POST /api/v1/admin/classroom/sign-requests/{req_id}/complete`
/// (`ADR-0006` §13.3 #2).
pub fn parse_complete_admin_sign_request_http_response(
    status: u16,
    body: &[u8],
    expected_req_id: &str,
    trace_id: &str,
) -> Result<CompleteAdminSignRequestWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 | 201 => {
            if body.is_empty() || body.len() > JSON_API_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("complete admin sign request response empty or exceeded 16 KiB cap"));
            }
            let parsed: CompleteAdminSignRequestWireResponse =
                serde_json::from_slice(body).map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("complete admin sign request response failed strict schema validation")
                })?;
            let delete_fields_valid = if parsed.kind == KIND_CLASSROOM_DELETE {
                parsed.deleted_coords.len() <= CLASSROOM_MAX_DELETE_TARGETS
                    && parsed.deleted_event_ids.len() <= CLASSROOM_MAX_DELETE_TARGETS
                    && parsed
                        .deleted_event_ids
                        .iter()
                        .all(|id| is_canonical_hex64(id))
                    && parsed
                        .deleted_count
                        .is_none_or(|n| n == parsed.deleted_event_ids.len())
            } else {
                true
            };
            if parsed.req_id != expected_req_id
                || parsed.status != "completed"
                || !is_canonical_hex64(&parsed.event_id)
                || !matches!(
                    parsed.kind,
                    KIND_CLASSROOM_SYLLABUS | KIND_CLASSROOM_LESSON | KIND_CLASSROOM_DELETE
                )
                || !is_valid_classroom_d_slug(&parsed.d_slug)
                || !delete_fields_valid
            {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "complete admin sign request returned mismatched req_id, status, event_id, kind, or d_slug",
                ));
            }
            Ok(parsed)
        }
        400 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::ClassroomRawHtmlRejected),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("signed Classroom event rejected by server validator")),
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("complete admin sign request NIP-98 authentication failed")),
        403 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::RelayChannelAclDenied),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("complete admin sign request denied by Classroom RBAC or author isolation")),
        404 | 409 | 410 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::AdmissionInviteInvalid),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admin sign request was not found, already completed, or expired")),
        429 => Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("complete admin sign request rate-limited")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("complete admin sign request endpoint returned unexpected HTTP status"),
        ),
    }
}

/// Maps HTTP status & strictly validates `POST /api/v1/townsquare/report-signal` response (`ADR-0006` §15.3 #1).
pub fn parse_townsquare_report_signal_http_response(
    status: u16,
    body: &[u8],
    trace_id: &str,
) -> Result<TownsquareReportSignalWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 | 201 => {
            if body.is_empty() || body.len() > JSON_API_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("townsquare report signal response empty or exceeded 16 KiB cap"));
            }
            let parsed: TownsquareReportSignalWireResponse =
                serde_json::from_slice(body).map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("townsquare report signal response failed strict schema validation")
                })?;
            if parsed.status != "recorded" {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("townsquare report signal response status must be 'recorded'"));
            }
            Ok(parsed)
        }
        400 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::ProfileMetadataInvalid),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("townsquare report signal rejected as invalid input")),
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("townsquare report signal NIP-98 authentication failed")),
        403 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::RelayChannelAclDenied),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("townsquare report signal denied by community RBAC policy")),
        404 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::AdmissionInviteInvalid),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("target Townsquare post was not found on this community server")),
        429 => Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("townsquare report signal rate-limited")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("townsquare report signal endpoint returned unexpected HTTP status"),
        ),
    }
}

/// Validates tags on a pending Governance sign request (`kind:1` announcement or `kind:30078` group)
/// before surfacing it to the mobile approval UI (`ADR-0006` §15.3 #7, §15.4 #2, §15.4 #6).
fn validate_pending_governance_sign_request_wire(
    req: &PendingGovernanceSignRequestWire,
) -> bool {
    if !is_valid_governance_sign_request_id(&req.req_id)
        || !matches!(req.kind, 1 | 30078)
        || !is_valid_governance_target_slug(req.kind, &req.target_slug)
        || req.summary_label.trim().is_empty()
        || req.summary_label.chars().count() > 128
        || has_forbidden_control_or_bidi(&req.summary_label, false)
        || req.created_at_unix <= 0
        || req.expires_at_unix <= req.created_at_unix
    {
        return false;
    }
    let has_protected = req.tags.iter().any(|t| t.len() == 1 && t[0] == "-");
    if !has_protected {
        return false;
    }
    match req.kind {
        1 => {
            let mut has_announcements_h = false;
            let mut has_announcement_t = false;
            for tag in &req.tags {
                match tag.first().map(String::as_str) {
                    Some("h") => {
                        if tag.len() == 2 && tag[1] == "announcements" {
                            has_announcements_h = true;
                        } else {
                            return false;
                        }
                    }
                    Some("t") if tag.len() >= 2 && tag[1] == "announcement" => {
                        has_announcement_t = true;
                    }
                    _ => {}
                }
            }
            has_announcements_h && has_announcement_t
        }
        30078 => {
            if req.pin_after_publish {
                return false;
            }
            if req.tags.iter().any(|t| {
                t.first().is_some_and(|k| {
                    k == "h" || k.eq_ignore_ascii_case("expiration")
                })
            }) {
                return false;
            }
            let d_tags: Vec<&str> = req
                .tags
                .iter()
                .filter(|t| t.len() == 2 && t[0] == "d")
                .map(|t| t[1].as_str())
                .collect();
            if d_tags.len() != 1 {
                return false;
            }
            let expected_prefix = format!("kijiji/group/{}", req.target_slug);
            d_tags[0] == expected_prefix
                || d_tags[0]
                    .strip_prefix(&format!("{expected_prefix}/"))
                    .is_some_and(is_canonical_hex64)
        }
        _ => false,
    }
}

/// Maps HTTP status & strictly validates `GET /api/v1/admin/governance/sign-requests/pending` (`ADR-0006` §15.4 #6).
pub fn parse_pending_governance_sign_requests_http_response(
    status: u16,
    body: &[u8],
    trace_id: &str,
) -> Result<PendingGovernanceSignRequestsWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 => {
            if body.is_empty() || body.len() > ADMIN_SIGN_REQUESTS_PENDING_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "pending governance sign requests response empty or exceeded 512 KiB cap",
                ));
            }
            let parsed: PendingGovernanceSignRequestsWireResponse =
                serde_json::from_slice(body).map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail(
                        "pending governance sign requests response failed strict schema validation",
                    )
                })?;
            if parsed.requests.len() > MAX_PENDING_ADMIN_SIGN_REQUESTS {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("pending governance sign requests exceeded 16-item ceiling"));
            }
            for req in &parsed.requests {
                if !validate_pending_governance_sign_request_wire(req) {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail(
                        "pending governance sign request failed strict ADR-0006 §15.4 invariant validation",
                    ));
                }
            }
            Ok(parsed)
        }
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("pending governance sign requests NIP-98 authentication failed")),
        403 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::RelayChannelAclDenied),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("pending governance sign requests denied by Owner/BoardAdmin RBAC policy")),
        429 => Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("pending governance sign requests rate-limited")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id).with_detail(
                "pending governance sign requests endpoint returned unexpected HTTP status",
            ),
        ),
    }
}

/// Maps HTTP status & strictly validates `POST /api/v1/admin/governance/sign-requests/{req_id}/complete`
/// (`ADR-0006` §15.4 #6).
pub fn parse_complete_governance_sign_request_http_response(
    status: u16,
    body: &[u8],
    expected_req_id: &str,
    trace_id: &str,
) -> Result<CompleteGovernanceSignRequestWireResponse, DomainError> {
    if (300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }
    match status {
        200 | 201 => {
            if body.is_empty() || body.len() > JSON_API_MAX_BODY_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "complete governance sign request response empty or exceeded 16 KiB cap",
                ));
            }
            let parsed: CompleteGovernanceSignRequestWireResponse =
                serde_json::from_slice(body).map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail(
                        "complete governance sign request response failed strict schema validation",
                    )
                })?;
            if parsed.req_id != expected_req_id
                || parsed.status != "completed"
                || !is_canonical_hex64(&parsed.event_id)
                || !matches!(parsed.kind, 1 | 30078)
                || !is_valid_governance_target_slug(parsed.kind, &parsed.target_slug)
            {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "complete governance sign request returned mismatched req_id, status, event_id, kind, or target_slug",
                ));
            }
            Ok(parsed)
        }
        400 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::ClassroomRawHtmlRejected),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("signed Governance event rejected by server validator")),
        401 => Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("complete governance sign request NIP-98 authentication failed")),
        403 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::RelayChannelAclDenied),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail(
            "complete governance sign request denied by Owner/BoardAdmin RBAC or author isolation",
        )),
        404 | 409 | 410 => Err(DomainError::new(
            extract_server_error_code(body).unwrap_or(ErrorCode::AdmissionInviteInvalid),
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("governance sign request was not found, already completed, or expired")),
        429 => Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("complete governance sign request rate-limited")),
        _ => Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id).with_detail(
                "complete governance sign request endpoint returned unexpected HTTP status",
            ),
        ),
    }
}

/// Pure-Rust SSRF-pinned HTTPS client for NIP-11, Admission Redeem, and Blossom (`ARCH-M2S2-001` §1.1–§1.3).
#[derive(Clone)]
pub struct PinnedRelayHttpsClient {
    #[cfg(feature = "live-relay-tls")]
    tls_connector: tokio_rustls::TlsConnector,
}

impl std::fmt::Debug for PinnedRelayHttpsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedRelayHttpsClient")
            .field("live_relay_tls", &cfg!(feature = "live-relay-tls"))
            .finish()
    }
}

impl PinnedRelayHttpsClient {
    /// Creates a production client backed by embedded Mozilla CAs (`webpki-roots`) + `ring`
    /// when `live-relay-tls` is enabled, or a fail-closed offline stub when disabled.
    pub fn new() -> Result<Self, DomainError> {
        #[cfg(feature = "live-relay-tls")]
        {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            Self::from_root_store(roots)
        }
        #[cfg(not(feature = "live-relay-tls"))]
        {
            Ok(Self {})
        }
    }

    #[cfg(all(test, feature = "live-relay-tls"))]
    fn with_root_store(roots: rustls::RootCertStore) -> Result<Self, DomainError> {
        Self::from_root_store(roots)
    }

    #[cfg(feature = "live-relay-tls")]
    fn from_root_store(roots: rustls::RootCertStore) -> Result<Self, DomainError> {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, "rustls-cfg")
                    .with_detail("failed configuring TLS 1.3/1.2 rustls provider")
            })?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            tls_connector: tokio_rustls::TlsConnector::from(Arc::new(cfg)),
        })
    }

    /// Fetches and validates a Community Relay's `NIP-11` document over SSRF-pinned `https://<relay_host>/`.
    pub async fn fetch_nip11_preview(
        &self,
        relay_url: &str,
        trace_id: &str,
    ) -> Result<Nip11FetchedDocument, DomainError> {
        let (_canonical_wss, host) = validate_relay_origin_for_https(relay_url, trace_id)?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = host;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.fetch_nip11_preview_pinned_addr(pinned_addr, &host, trace_id)
                    .await
            };
            tokio::time::timeout(NIP11_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("NIP-11 HTTPS fetch exceeded 5s deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic offline `NEG-M22-01` DNS-rebind tests.
    pub async fn fetch_nip11_preview_with_resolved_ips(
        &self,
        relay_url: &str,
        resolved_ips: &[IpAddr],
        trace_id: &str,
    ) -> Result<Nip11FetchedDocument, DomainError> {
        let (_canonical_wss, host) = validate_relay_origin_for_https(relay_url, trace_id)?;
        let pinned_addr = select_pinned_https_dial_addr(
            &host,
            resolved_ips,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = pinned_addr;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                NIP11_TIMEOUT,
                self.fetch_nip11_preview_pinned_addr(pinned_addr, &host, trace_id),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("NIP-11 HTTPS fetch exceeded 5s deadline")
            })?
        }
    }

    /// Redeems a community admission invite code via `POST https://<relay_host>/api/v1/admission/redeem`
    /// with claimant-signed `X-Nostr-Auth` (`kind:27235`).
    pub async fn redeem_admission_invite(
        &self,
        relay_url: &str,
        invite_code: &str,
        x_nostr_auth_json: &str,
        trace_id: &str,
    ) -> Result<AdmissionRedeemWireResult, DomainError> {
        let (_canonical_wss, host) = validate_relay_origin_for_https(relay_url, trace_id)?;
        let trimmed = invite_code.trim();
        if trimmed.is_empty() || trimmed.len() > 256 || trimmed.bytes().any(|b| b <= 0x1F || b == 0x7F) {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteInvalid,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("invalid admission invite code format"));
        }
        validate_http_header_value_strict(
            x_nostr_auth_json,
            ErrorCode::RelayAuthChallengeFailed,
            trace_id,
        )?;
        let body = Zeroizing::new(serde_json::json!({ "invite_code": trimmed }).to_string());

        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (&host, &body);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.redeem_admission_invite_pinned_addr(
                    pinned_addr,
                    &host,
                    body.as_bytes(),
                    x_nostr_auth_json,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(ADMISSION_REDEEM_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("admission redeem HTTPS request timed out")
                })?
        }
    }

    /// Uploads EXIF-stripped image bytes to `PUT <blossom_origin>/blossom/upload` with `X-Nostr-Auth`
    /// (`kind:27235` signed post-hash within `±60 s`) and `X-Blossom-Class` (`"A"` or `"B-1"`).
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_blossom_bytes(
        &self,
        blossom_origin: &str,
        storage_class: MediaClass,
        mime: &str,
        stripped_bytes: &[u8],
        expected_sha256: &str,
        x_nostr_auth_json: &str,
        trace_id: &str,
    ) -> Result<BlossomUploadWireResult, DomainError> {
        let host =
            validate_blossom_origin_for_https(blossom_origin, ErrorCode::BlossomSsrfBlocked, trace_id)?;
        let class_hdr = match storage_class {
            MediaClass::ClassA => "A",
            MediaClass::ClassB1 => "B-1",
            MediaClass::ClassB2 => {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("Class B-2 is not permitted on plaintext Blossom image upload"));
            }
        };
        let norm_mime = mime.trim().to_ascii_lowercase();
        if !matches!(norm_mime.as_str(), "image/jpeg" | "image/png" | "image/webp") {
            return Err(
                DomainError::new(ErrorCode::BlossomMimeRejected, MODULE_BOUNDARY, trace_id)
                    .with_detail("unsupported Blossom image MIME type"),
            );
        }
        if stripped_bytes.is_empty() || (stripped_bytes.len() as u64) > MEDIA_IMAGE_MAX_BYTES {
            return Err(
                DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                    .with_detail("Blossom upload size must be within 1..=5_242_880 bytes"),
            );
        }
        if !is_canonical_hex64(expected_sha256) || sha256_hex(stripped_bytes) != expected_sha256 {
            return Err(
                DomainError::new(ErrorCode::BlossomHashMismatch, MODULE_BOUNDARY, trace_id)
                    .with_detail("local SHA-256 mismatch prior to Blossom upload"),
            );
        }
        validate_http_header_value_strict(
            x_nostr_auth_json,
            ErrorCode::RelayAuthChallengeFailed,
            trace_id,
        )?;
        validate_http_header_value_strict(&norm_mime, ErrorCode::BlossomMimeRejected, trace_id)?;

        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (&host, class_hdr);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::BlossomSsrfBlocked,
                    trace_id,
                )?;
                self.upload_blossom_bytes_pinned_addr(
                    pinned_addr,
                    &host,
                    class_hdr,
                    &norm_mime,
                    stripped_bytes,
                    expected_sha256,
                    x_nostr_auth_json,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(BLOSSOM_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("Blossom upload exceeded 30s deadline")
                })?
        }
    }

    /// Uploads EXIF-stripped `<= 2 MiB` image bytes to a public `BUD-02` Blossom server at
    /// `PUT <blossom_origin>/upload` with `Authorization: Nostr <base64(kind:24242)>` and `Content-Type: <mime>`
    /// (`ADR-0006` §10.6 #5). Strictly SSRF-pinned (`is_valid_public_fqdn` + global-unicast IPv4/IPv6) and
    /// never follows HTTP redirects.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_public_blossom_bytes(
        &self,
        blossom_origin: &str,
        mime: &str,
        stripped_bytes: &[u8],
        expected_sha256: &str,
        authorization_header: &str,
        trace_id: &str,
    ) -> Result<PublicBlossomUploadWireResult, DomainError> {
        let host =
            validate_blossom_origin_for_https(blossom_origin, ErrorCode::BlossomSsrfBlocked, trace_id)?;
        let norm_mime = mime.trim().to_ascii_lowercase();
        if !matches!(norm_mime.as_str(), "image/jpeg" | "image/png" | "image/webp") {
            return Err(
                DomainError::new(ErrorCode::BlossomMimeRejected, MODULE_BOUNDARY, trace_id)
                    .with_detail("unsupported public Blossom image MIME type"),
            );
        }
        if stripped_bytes.is_empty() || (stripped_bytes.len() as u64) > PUBLIC_BLOSSOM_IMAGE_MAX_BYTES
        {
            return Err(
                DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                    .with_detail("public Blossom upload size must be within 1..=2_097_152 bytes"),
            );
        }
        if !is_canonical_hex64(expected_sha256) || sha256_hex(stripped_bytes) != expected_sha256 {
            return Err(
                DomainError::new(ErrorCode::BlossomHashMismatch, MODULE_BOUNDARY, trace_id)
                    .with_detail("local SHA-256 mismatch prior to public Blossom upload"),
            );
        }
        if !authorization_header.starts_with("Nostr ") {
            return Err(DomainError::new(
                ErrorCode::RelayAuthChallengeFailed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("public Blossom Authorization header must use 'Nostr <base64>' scheme"));
        }
        validate_http_header_value_strict(
            authorization_header,
            ErrorCode::RelayAuthChallengeFailed,
            trace_id,
        )?;
        validate_http_header_value_strict(&norm_mime, ErrorCode::BlossomMimeRejected, trace_id)?;

        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = &host;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::BlossomSsrfBlocked,
                    trace_id,
                )?;
                self.upload_public_blossom_bytes_pinned_addr(
                    pinned_addr,
                    &host,
                    &norm_mime,
                    stripped_bytes,
                    expected_sha256,
                    authorization_header,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(BLOSSOM_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("public Blossom upload exceeded 30s deadline")
                })?
        }
    }

    /// Downloads and verifies image bytes from `GET <blossom_origin>/blossom/<sha256>` (`<= 5 MiB`,
    /// `0` redirects, exact SHA-256 + image magic-byte check).
    pub async fn fetch_blossom_bytes(
        &self,
        blossom_origin: &str,
        sha256: &str,
        storage_class: MediaClass,
        x_nostr_auth_json: Option<&str>,
        trace_id: &str,
    ) -> Result<BlossomFetchWireResult, DomainError> {
        let host = validate_blossom_fetch_args(
            blossom_origin,
            sha256,
            storage_class,
            x_nostr_auth_json,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = host;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::BlossomSsrfBlocked,
                    trace_id,
                )?;
                self.fetch_blossom_bytes_pinned_addr(
                    pinned_addr,
                    &host,
                    sha256,
                    x_nostr_auth_json,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(BLOSSOM_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("Blossom download exceeded 30s deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for Blossom fetch (`NEG-M22-01` offline SSRF tests).
    pub async fn fetch_blossom_bytes_with_resolved_ips(
        &self,
        blossom_origin: &str,
        resolved_ips: &[IpAddr],
        sha256: &str,
        storage_class: MediaClass,
        x_nostr_auth_json: Option<&str>,
        trace_id: &str,
    ) -> Result<BlossomFetchWireResult, DomainError> {
        let host = validate_blossom_fetch_args(
            blossom_origin,
            sha256,
            storage_class,
            x_nostr_auth_json,
            trace_id,
        )?;
        let pinned_addr =
            select_pinned_https_dial_addr(&host, resolved_ips, ErrorCode::BlossomSsrfBlocked, trace_id)?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = pinned_addr;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                BLOSSOM_TIMEOUT,
                self.fetch_blossom_bytes_pinned_addr(
                    pinned_addr,
                    &host,
                    sha256,
                    x_nostr_auth_json,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("Blossom download exceeded 30s deadline")
            })?
        }
    }

    /// Fetches authenticated merchant map pins & bounding box via `GET https://<relay_host>/api/v1/map/merchants`
    /// with NIP-98 `X-Nostr-Auth` (`kind:27235` JSON bound to `GET https://<relay_host>/api/v1/map/merchants`)
    /// (`ADR-0007` §§4.4, 7, `SEC-ADR07-01`).
    pub async fn fetch_map_merchants(
        &self,
        relay_wss_url: &str,
        nip98_auth_header: &str,
        trace_id: &str,
    ) -> Result<MapMerchantsWireResponse, DomainError> {
        let (_canonical_wss, host) = validate_relay_origin_for_https(relay_wss_url, trace_id)?;
        validate_http_header_value_strict(
            nip98_auth_header,
            ErrorCode::RelayAuthChallengeFailed,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = host;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.fetch_map_merchants_pinned_addr(
                    pinned_addr,
                    &host,
                    nip98_auth_header,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(MAP_MERCHANTS_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("map merchants HTTPS fetch exceeded 10s deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic offline SSRF / DNS-rebind tests
    /// against `GET /api/v1/map/merchants`.
    pub async fn fetch_map_merchants_with_resolved_ips(
        &self,
        relay_wss_url: &str,
        resolved_ips: &[IpAddr],
        nip98_auth_header: &str,
        trace_id: &str,
    ) -> Result<MapMerchantsWireResponse, DomainError> {
        let (_canonical_wss, host) = validate_relay_origin_for_https(relay_wss_url, trace_id)?;
        validate_http_header_value_strict(
            nip98_auth_header,
            ErrorCode::RelayAuthChallengeFailed,
            trace_id,
        )?;
        let pinned_addr = select_pinned_https_dial_addr(
            &host,
            resolved_ips,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = pinned_addr;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                MAP_MERCHANTS_TIMEOUT,
                self.fetch_map_merchants_pinned_addr(
                    pinned_addr,
                    &host,
                    nip98_auth_header,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("map merchants HTTPS fetch exceeded 10s deadline")
            })?
        }
    }

    /// Registers or updates a community handle via `PUT https://<relay_host>/api/v1/handles/{slot}`
    /// (`slot` strictly `"personal" | "shop"`) with NIP-98 `X-Nostr-Auth` (`kind:27235`),
    /// `max_redirects = 0`, bounded response `<= 16 KiB`, and `10 s` deadline.
    #[allow(clippy::too_many_arguments)]
    pub async fn put_community_handle(
        &self,
        relay_wss_url: &str,
        slot: &str,
        handle: &str,
        status: &str,
        nip98_auth_header: &str,
        trace_id: &str,
    ) -> Result<HandlePutWireResponse, DomainError> {
        let (host, trimmed_handle) = validate_handle_put_args(
            relay_wss_url,
            slot,
            handle,
            status,
            nip98_auth_header,
            trace_id,
        )?;
        let body = Zeroizing::new(build_handle_put_request_body(trimmed_handle, status));
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (&host, &body);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.put_community_handle_pinned_addr(
                    pinned_addr,
                    &host,
                    slot,
                    body.as_bytes(),
                    nip98_auth_header,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(HANDLE_PUT_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("community handle PUT HTTPS request exceeded 10s deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic offline SSRF / DNS-rebind tests
    /// against `PUT /api/v1/handles/{slot}`.
    #[allow(clippy::too_many_arguments)]
    pub async fn put_community_handle_with_resolved_ips(
        &self,
        relay_wss_url: &str,
        resolved_ips: &[IpAddr],
        slot: &str,
        handle: &str,
        status: &str,
        nip98_auth_header: &str,
        trace_id: &str,
    ) -> Result<HandlePutWireResponse, DomainError> {
        let (host, trimmed_handle) = validate_handle_put_args(
            relay_wss_url,
            slot,
            handle,
            status,
            nip98_auth_header,
            trace_id,
        )?;
        let pinned_addr = select_pinned_https_dial_addr(
            &host,
            resolved_ips,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )?;
        let body = Zeroizing::new(build_handle_put_request_body(trimmed_handle, status));
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (pinned_addr, &body);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                HANDLE_PUT_TIMEOUT,
                self.put_community_handle_pinned_addr(
                    pinned_addr,
                    &host,
                    slot,
                    body.as_bytes(),
                    nip98_auth_header,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("community handle PUT HTTPS request exceeded 10s deadline")
            })?
        }
    }

    /// Registers or toggles opt-in public platform `NIP-05` exposure via
    /// `PUT https://<platform_domain>/api/v1/platform/nip05/{slot}` (`slot` in `{"personal","shop"}`)
    /// with Rust-signed `NIP-98` `Authorization: Nostr <base64>`, SSRF post-DNS IP-pinning,
    /// `max_redirects = 0`, bounded response `<= 16 KiB`, and `10 s` deadline (`SEC-FC-11`).
    #[allow(clippy::too_many_arguments)]
    pub async fn put_platform_nip05(
        &self,
        platform_domain: &str,
        slot: &str,
        handle: &str,
        expose_public_nip05: bool,
        nip98_auth_header: &str,
        trace_id: &str,
    ) -> Result<PlatformNip05PutWireResponse, DomainError> {
        let (host, trimmed_handle) = validate_platform_nip05_put_args(
            platform_domain,
            slot,
            handle,
            nip98_auth_header,
            trace_id,
        )?;
        let body = Zeroizing::new(build_platform_nip05_put_request_body(
            trimmed_handle,
            expose_public_nip05,
        ));
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (&host, &body);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::WalletLnurlSsrfBlocked,
                    trace_id,
                )?;
                self.put_platform_nip05_pinned_addr(
                    pinned_addr,
                    &host,
                    slot,
                    trimmed_handle,
                    expose_public_nip05,
                    body.as_bytes(),
                    nip98_auth_header,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(PLATFORM_NIP05_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("platform NIP-05 PUT HTTPS request exceeded 10s deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic offline SSRF / DNS-rebind tests
    /// against `PUT /api/v1/platform/nip05/{slot}` (`SEC-FC-11`).
    #[allow(clippy::too_many_arguments)]
    pub async fn put_platform_nip05_with_resolved_ips(
        &self,
        platform_domain: &str,
        resolved_ips: &[IpAddr],
        slot: &str,
        handle: &str,
        expose_public_nip05: bool,
        nip98_auth_header: &str,
        trace_id: &str,
    ) -> Result<PlatformNip05PutWireResponse, DomainError> {
        let (host, trimmed_handle) = validate_platform_nip05_put_args(
            platform_domain,
            slot,
            handle,
            nip98_auth_header,
            trace_id,
        )?;
        let pinned_addr = select_pinned_https_dial_addr(
            &host,
            resolved_ips,
            ErrorCode::WalletLnurlSsrfBlocked,
            trace_id,
        )?;
        let body = Zeroizing::new(build_platform_nip05_put_request_body(
            trimmed_handle,
            expose_public_nip05,
        ));
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (pinned_addr, &body);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                PLATFORM_NIP05_TIMEOUT,
                self.put_platform_nip05_pinned_addr(
                    pinned_addr,
                    &host,
                    slot,
                    trimmed_handle,
                    expose_public_nip05,
                    body.as_bytes(),
                    nip98_auth_header,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("platform NIP-05 PUT HTTPS request exceeded 10s deadline")
            })?
        }
    }

    /// Releases a caller-owned platform `NIP-05` binding via
    /// `DELETE https://<platform_domain>/api/v1/platform/nip05/{slot}` (`slot` in `{"personal","shop"}`)
    /// with Rust-signed `NIP-98` `Authorization: Nostr <base64>`, SSRF post-DNS IP-pinning,
    /// `max_redirects = 0`, and `10 s` deadline (`SEC-FC-11`).
    pub async fn delete_platform_nip05(
        &self,
        platform_domain: &str,
        slot: &str,
        nip98_auth_header: &str,
        trace_id: &str,
    ) -> Result<PlatformNip05DeleteWireResponse, DomainError> {
        let host =
            validate_platform_nip05_delete_args(platform_domain, slot, nip98_auth_header, trace_id)?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = &host;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::WalletLnurlSsrfBlocked,
                    trace_id,
                )?;
                self.delete_platform_nip05_pinned_addr(
                    pinned_addr,
                    &host,
                    slot,
                    nip98_auth_header,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(PLATFORM_NIP05_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("platform NIP-05 DELETE HTTPS request exceeded 10s deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic offline SSRF / DNS-rebind tests
    /// against `DELETE /api/v1/platform/nip05/{slot}` (`SEC-FC-11`).
    pub async fn delete_platform_nip05_with_resolved_ips(
        &self,
        platform_domain: &str,
        resolved_ips: &[IpAddr],
        slot: &str,
        nip98_auth_header: &str,
        trace_id: &str,
    ) -> Result<PlatformNip05DeleteWireResponse, DomainError> {
        let host =
            validate_platform_nip05_delete_args(platform_domain, slot, nip98_auth_header, trace_id)?;
        let pinned_addr = select_pinned_https_dial_addr(
            &host,
            resolved_ips,
            ErrorCode::WalletLnurlSsrfBlocked,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = pinned_addr;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                PLATFORM_NIP05_TIMEOUT,
                self.delete_platform_nip05_pinned_addr(
                    pinned_addr,
                    &host,
                    slot,
                    nip98_auth_header,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("platform NIP-05 DELETE HTTPS request exceeded 10s deadline")
            })?
        }
    }

    /// Issues a server-hardcoded `90 s` single-use physical QR invite via
    /// `POST https://<relay_host>/api/v1/admission/physical-qr-invite` (`ADR-0006` §19.1 #1, `SEC-SJ-04`).
    pub async fn issue_physical_qr_invite(
        &self,
        relay_url: &str,
        x_nostr_auth_json: &str,
        trace_id: &str,
    ) -> Result<PhysicalQrInviteWireResponse, DomainError> {
        let (_canonical_wss, host) = validate_relay_origin_for_https(relay_url, trace_id)?;
        validate_http_header_value_strict(
            x_nostr_auth_json,
            ErrorCode::RelayAuthChallengeFailed,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = &host;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.issue_physical_qr_invite_pinned_addr(
                    pinned_addr,
                    &host,
                    x_nostr_auth_json,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(ADMISSION_REDEEM_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("physical QR invite HTTPS request timed out")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic SSRF tests on `POST /api/v1/admission/physical-qr-invite`.
    pub async fn issue_physical_qr_invite_with_resolved_ips(
        &self,
        relay_url: &str,
        resolved_ips: &[IpAddr],
        x_nostr_auth_json: &str,
        trace_id: &str,
    ) -> Result<PhysicalQrInviteWireResponse, DomainError> {
        let (_canonical_wss, host) = validate_relay_origin_for_https(relay_url, trace_id)?;
        validate_http_header_value_strict(
            x_nostr_auth_json,
            ErrorCode::RelayAuthChallengeFailed,
            trace_id,
        )?;
        let pinned_addr = select_pinned_https_dial_addr(
            &host,
            resolved_ips,
            ErrorCode::WalletLnurlSsrfBlocked,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = pinned_addr;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                ADMISSION_REDEEM_TIMEOUT,
                self.issue_physical_qr_invite_pinned_addr(
                    pinned_addr,
                    &host,
                    x_nostr_auth_json,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("physical QR invite HTTPS request timed out")
            })?
        }
    }

    /// Issues an Admin-only remote invite via `POST https://<relay_host>/api/v1/admission/invites`
    /// (`ADR-0006` §19.1 #2).
    pub async fn issue_admin_remote_invite(
        &self,
        relay_url: &str,
        target_role_db_str: &str,
        ttl_seconds: u64,
        max_uses: u32,
        x_nostr_auth_json: &str,
        trace_id: &str,
    ) -> Result<AdminRemoteInviteWireResponse, DomainError> {
        let (_canonical_wss, host) = validate_relay_origin_for_https(relay_url, trace_id)?;
        validate_http_header_value_strict(
            x_nostr_auth_json,
            ErrorCode::RelayAuthChallengeFailed,
            trace_id,
        )?;
        let body = build_admin_remote_invite_request_body(target_role_db_str, ttl_seconds, max_uses);
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (&host, &body);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.issue_admin_remote_invite_pinned_addr(
                    pinned_addr,
                    &host,
                    body.as_bytes(),
                    x_nostr_auth_json,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(ADMISSION_REDEEM_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("admin remote invite HTTPS request timed out")
                })?
        }
    }

    /// Fetches the privacy-preserving update manifest `GET https://<platform_domain>/download/latest.json`
    /// (`max_redirects = 0`, `<= 4 KiB`, `6 s`, zero auth/cookies/tracking headers — `SEC-SJ-07`).
    pub async fn fetch_app_update_manifest(
        &self,
        platform_domain: &str,
        trace_id: &str,
    ) -> Result<AppUpdateManifestWire, DomainError> {
        let host = platform_domain.trim().to_ascii_lowercase();
        if !is_valid_public_fqdn(&host) {
            return Err(DomainError::new(
                ErrorCode::WalletLnurlSsrfBlocked,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("app update manifest domain failed public FQDN check"));
        }
        #[cfg(not(feature = "live-relay-tls"))]
        {
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::WalletLnurlSsrfBlocked,
                    trace_id,
                )?;
                self.fetch_app_update_manifest_pinned_addr(pinned_addr, &host, trace_id)
                    .await
            };
            tokio::time::timeout(APP_UPDATE_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("app update manifest HTTPS fetch exceeded 6s deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic SSRF tests on `GET /download/latest.json` (`SEC-SJ-07`).
    pub async fn fetch_app_update_manifest_with_resolved_ips(
        &self,
        platform_domain: &str,
        resolved_ips: &[IpAddr],
        trace_id: &str,
    ) -> Result<AppUpdateManifestWire, DomainError> {
        let host = platform_domain.trim().to_ascii_lowercase();
        if !is_valid_public_fqdn(&host) {
            return Err(DomainError::new(
                ErrorCode::WalletLnurlSsrfBlocked,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("app update manifest domain failed public FQDN check"));
        }
        let pinned_addr = select_pinned_https_dial_addr(
            &host,
            resolved_ips,
            ErrorCode::WalletLnurlSsrfBlocked,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = pinned_addr;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                APP_UPDATE_TIMEOUT,
                self.fetch_app_update_manifest_pinned_addr(pinned_addr, &host, trace_id),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("app update manifest HTTPS fetch exceeded 6s deadline")
            })?
        }
    }

    /// Fetches on-demand historical BTC/USD closing points (`1w` | `1m` | `1y`) via pure-Rust SSRF-pinned
    /// HTTPS (`max_redirects = 0`, `<= 64 KiB`, `6 s` shared deadline, zero auth/cookies — `SEC-SJ-08`):
    /// - `"1d"`: Primary `api.exchange.coinbase.com/products/BTC-USD/candles?granularity=3600` (hourly intraday),
    ///   secondary fallback `api.blockchain.info/charts/market-price?timespan=1days`.
    /// - `"1w" | "1m" | "1y"`: Primary `api.blockchain.info/charts/market-price`, secondary fallback
    ///   `api.exchange.coinbase.com/products/BTC-USD/candles?granularity=86400`.
    pub async fn fetch_btc_usd_rate_history(
        &self,
        timeframe: &str,
        trace_id: &str,
    ) -> Result<Vec<HistoricalBtcUsdPoint>, DomainError> {
        let Some((bc_timespan, _)) = parse_btc_history_timeframe(timeframe) else {
            return Err(DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("unsupported historical BTC rate timeframe"));
        };
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = bc_timespan;
            Err(
                DomainError::new(ErrorCode::ExchangeRateUnavailable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let bc_path = format!(
                    "/charts/market-price?timespan={bc_timespan}&sampled=true&format=json"
                );
                if timeframe == "1d" {
                    // Sprint K Bug #4: Coinbase hourly candles primary for crisp 24h intraday curve!
                    if let Ok(cb_ips) = resolve_host_ips(
                        COINBASE_EXCHANGE_CANDLES_HOST,
                        REQUIRED_HTTPS_PORT,
                        trace_id,
                    )
                    .await
                    {
                        if let Ok(cb_pinned) = select_pinned_https_dial_addr(
                            COINBASE_EXCHANGE_CANDLES_HOST,
                            &cb_ips,
                            ErrorCode::ExchangeRateUnavailable,
                            trace_id,
                        ) {
                            if let Ok(pts) = self
                                .fetch_coinbase_candles_history_pinned_addr(
                                    cb_pinned,
                                    COINBASE_EXCHANGE_CANDLES_HOST,
                                    timeframe,
                                    trace_id,
                                )
                                .await
                            {
                                return Ok(pts);
                            }
                        }
                    }
                    let bc_ips = resolve_host_ips(
                        BLOCKCHAIN_INFO_CHARTS_HOST,
                        REQUIRED_HTTPS_PORT,
                        trace_id,
                    )
                    .await
                    .map_err(|_| {
                        DomainError::new(
                            ErrorCode::ExchangeRateUnavailable,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("DNS resolution failed for secondary 1d BTC rate history host")
                    })?;
                    let bc_pinned = select_pinned_https_dial_addr(
                        BLOCKCHAIN_INFO_CHARTS_HOST,
                        &bc_ips,
                        ErrorCode::ExchangeRateUnavailable,
                        trace_id,
                    )?;
                    return self
                        .fetch_blockchain_info_history_pinned_addr(
                            bc_pinned,
                            BLOCKCHAIN_INFO_CHARTS_HOST,
                            &bc_path,
                            trace_id,
                        )
                        .await;
                }

                if let Ok(ips) =
                    resolve_host_ips(BLOCKCHAIN_INFO_CHARTS_HOST, REQUIRED_HTTPS_PORT, trace_id)
                        .await
                {
                    if let Ok(pinned) = select_pinned_https_dial_addr(
                        BLOCKCHAIN_INFO_CHARTS_HOST,
                        &ips,
                        ErrorCode::ExchangeRateUnavailable,
                        trace_id,
                    ) {
                        if let Ok(pts) = self
                            .fetch_blockchain_info_history_pinned_addr(
                                pinned,
                                BLOCKCHAIN_INFO_CHARTS_HOST,
                                &bc_path,
                                trace_id,
                            )
                            .await
                        {
                            return Ok(pts);
                        }
                    }
                }
                let cb_ips = resolve_host_ips(
                    COINBASE_EXCHANGE_CANDLES_HOST,
                    REQUIRED_HTTPS_PORT,
                    trace_id,
                )
                .await
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::ExchangeRateUnavailable,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("DNS resolution failed for secondary BTC rate history host")
                })?;
                let cb_pinned = select_pinned_https_dial_addr(
                    COINBASE_EXCHANGE_CANDLES_HOST,
                    &cb_ips,
                    ErrorCode::ExchangeRateUnavailable,
                    trace_id,
                )?;
                self.fetch_coinbase_candles_history_pinned_addr(
                    cb_pinned,
                    COINBASE_EXCHANGE_CANDLES_HOST,
                    timeframe,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(BTC_RATE_HISTORY_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::ExchangeRateUnavailable,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("historical BTC/USD rate fetch exceeded 6s shared deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic SSRF tests on historical BTC rate fetches (`SEC-SJ-08`).
    pub async fn fetch_btc_usd_rate_history_with_resolved_ips(
        &self,
        timeframe: &str,
        resolved_ips: &[IpAddr],
        trace_id: &str,
    ) -> Result<Vec<HistoricalBtcUsdPoint>, DomainError> {
        let Some((bc_timespan, _)) = parse_btc_history_timeframe(timeframe) else {
            return Err(DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("unsupported historical BTC rate timeframe"));
        };
        let target_host = if timeframe == "1d" {
            COINBASE_EXCHANGE_CANDLES_HOST
        } else {
            BLOCKCHAIN_INFO_CHARTS_HOST
        };
        let pinned_addr = select_pinned_https_dial_addr(
            target_host,
            resolved_ips,
            ErrorCode::WalletLnurlSsrfBlocked,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (bc_timespan, pinned_addr);
            Err(
                DomainError::new(ErrorCode::ExchangeRateUnavailable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            if timeframe == "1d" {
                return tokio::time::timeout(
                    BTC_RATE_HISTORY_TIMEOUT,
                    self.fetch_coinbase_candles_history_pinned_addr(
                        pinned_addr,
                        COINBASE_EXCHANGE_CANDLES_HOST,
                        timeframe,
                        trace_id,
                    ),
                )
                .await
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::ExchangeRateUnavailable,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("historical 1d BTC/USD rate fetch exceeded 6s deadline")
                })?;
            }
            let primary_path = format!(
                "/charts/market-price?timespan={bc_timespan}&sampled=true&format=json"
            );
            tokio::time::timeout(
                BTC_RATE_HISTORY_TIMEOUT,
                self.fetch_blockchain_info_history_pinned_addr(
                    pinned_addr,
                    BLOCKCHAIN_INFO_CHARTS_HOST,
                    &primary_path,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::ExchangeRateUnavailable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("historical BTC/USD rate fetch exceeded 6s deadline")
            })?
        }
    }

    /// Fetches zero-auth privacy-safe BTC fiat exchange rates from
    /// `GET https://api.coinbase.com/v2/exchange-rates?currency=BTC` (`H1`):
    /// SSRF-pinned post-DNS, `max_redirects = 0`, `<= 64 KiB` body, `6 s` deadline,
    /// `User-Agent: Kijiji/0.5`, ZERO cookies, ZERO user/pubkey/community headers.
    pub async fn fetch_public_btc_fiat_rates(
        &self,
        trace_id: &str,
    ) -> Result<Vec<PublicBtcFiatRateQuote>, DomainError> {
        #[cfg(not(feature = "live-relay-tls"))]
        {
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(COINBASE_RATES_HOST, REQUIRED_HTTPS_PORT, trace_id)
                    .await
                    .map_err(|_| {
                        DomainError::new(
                            ErrorCode::ExchangeRateUnavailable,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("DNS resolution failed for public BTC fiat rates host")
                    })?;
                let pinned_addr = select_pinned_https_dial_addr(
                    COINBASE_RATES_HOST,
                    &ips,
                    ErrorCode::ExchangeRateUnavailable,
                    trace_id,
                )?;
                self.fetch_public_btc_fiat_rates_pinned_addr(
                    pinned_addr,
                    COINBASE_RATES_HOST,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(FIAT_RATES_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::ExchangeRateUnavailable,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("public BTC fiat rates HTTPS fetch exceeded 6s deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic offline SSRF / DNS-rebind tests
    /// against `GET https://api.coinbase.com/v2/exchange-rates?currency=BTC` (`H1`).
    pub async fn fetch_public_btc_fiat_rates_with_resolved_ips(
        &self,
        resolved_ips: &[IpAddr],
        trace_id: &str,
    ) -> Result<Vec<PublicBtcFiatRateQuote>, DomainError> {
        let pinned_addr = select_pinned_https_dial_addr(
            COINBASE_RATES_HOST,
            resolved_ips,
            ErrorCode::ExchangeRateUnavailable,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = pinned_addr;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                FIAT_RATES_TIMEOUT,
                self.fetch_public_btc_fiat_rates_pinned_addr(
                    pinned_addr,
                    COINBASE_RATES_HOST,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::ExchangeRateUnavailable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("public BTC fiat rates HTTPS fetch exceeded 6s deadline")
            })?
        }
    }

    /// Fetches the authenticated member's authoritative roles, cohorts, and ban status via
    /// `GET https://<relay_host>/api/v1/member/me` with `Authorization: Nostr <base64>`
    /// (strict `max_redirects = 0`, `<= 64 KiB` body cap, canonical highest-role calculation).
    pub async fn fetch_member_self_profile(
        &self,
        relay_url: &str,
        x_nostr_auth_json: &str,
        trace_id: &str,
    ) -> Result<MemberSelfProfileWireResult, DomainError> {
        let (_canonical_wss, host) = validate_relay_origin_for_https(relay_url, trace_id)?;
        let (authorization_header, raw_x_nostr_auth) =
            build_nip98_authorization_headers(x_nostr_auth_json, trace_id)?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (&host, &authorization_header, raw_x_nostr_auth);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.fetch_member_self_profile_pinned_addr(
                    pinned_addr,
                    &host,
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(MEMBER_SELF_PROFILE_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("member self-profile HTTPS fetch exceeded 10s deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic offline SSRF / DNS-rebind tests
    /// against `GET /api/v1/member/me`.
    pub async fn fetch_member_self_profile_with_resolved_ips(
        &self,
        relay_url: &str,
        resolved_ips: &[IpAddr],
        x_nostr_auth_json: &str,
        trace_id: &str,
    ) -> Result<MemberSelfProfileWireResult, DomainError> {
        let (_canonical_wss, host) = validate_relay_origin_for_https(relay_url, trace_id)?;
        let (authorization_header, raw_x_nostr_auth) =
            build_nip98_authorization_headers(x_nostr_auth_json, trace_id)?;
        let pinned_addr = select_pinned_https_dial_addr(
            &host,
            resolved_ips,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (pinned_addr, &authorization_header, raw_x_nostr_auth);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                MEMBER_SELF_PROFILE_TIMEOUT,
                self.fetch_member_self_profile_pinned_addr(
                    pinned_addr,
                    &host,
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("member self-profile HTTPS fetch exceeded 10s deadline")
            })?
        }
    }

    /// Resolves a compact 8-character admin dashboard pairing code via
    /// `POST https://<relay_host>/api/v1/admin/auth/qr-resolve` with NIP-98 authentication
    /// (`ADR-0006` §12, SSRF-pinned post-DNS, `max_redirects = 0`, `<= 16 KiB` cap).
    pub async fn resolve_admin_qr_login(
        &self,
        relay_wss_url: &str,
        code: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<AdminQrResolveWireResponse, DomainError> {
        let (host, normalized_code, authorization_header, raw_x_nostr_auth) =
            validate_admin_qr_resolve_args(relay_wss_url, code, nip98_auth_json, trace_id)?;
        let body = Zeroizing::new(build_admin_qr_resolve_request_body(&normalized_code));
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (&host, &body, &authorization_header, raw_x_nostr_auth);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.resolve_admin_qr_login_pinned_addr(
                    pinned_addr,
                    &host,
                    body.as_bytes(),
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(ADMIN_QR_LOGIN_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("admin QR resolve HTTPS request exceeded 10s deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic offline SSRF / DNS-rebind tests
    /// against `POST /api/v1/admin/auth/qr-resolve`.
    pub async fn resolve_admin_qr_login_with_resolved_ips(
        &self,
        relay_wss_url: &str,
        resolved_ips: &[IpAddr],
        code: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<AdminQrResolveWireResponse, DomainError> {
        let (host, normalized_code, authorization_header, raw_x_nostr_auth) =
            validate_admin_qr_resolve_args(relay_wss_url, code, nip98_auth_json, trace_id)?;
        let pinned_addr = select_pinned_https_dial_addr(
            &host,
            resolved_ips,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )?;
        let body = Zeroizing::new(build_admin_qr_resolve_request_body(&normalized_code));
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (pinned_addr, &body, &authorization_header, raw_x_nostr_auth);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                ADMIN_QR_LOGIN_TIMEOUT,
                self.resolve_admin_qr_login_pinned_addr(
                    pinned_addr,
                    &host,
                    body.as_bytes(),
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("admin QR resolve HTTPS request exceeded 10s deadline")
            })?
        }
    }

    /// Approves an admin dashboard QR login challenge via
    /// `POST https://<relay_host>/api/v1/admin/auth/qr-approve` with fresh single-use NIP-98
    /// (`ADR-0006` §12, SSRF-pinned post-DNS, `max_redirects = 0`, `<= 16 KiB` cap).
    pub async fn approve_admin_qr_login(
        &self,
        relay_wss_url: &str,
        challenge_id: &str,
        sas_code: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<AdminQrApproveWireResponse, DomainError> {
        let (host, clean_challenge, clean_sas, authorization_header, raw_x_nostr_auth) =
            validate_admin_qr_approve_args(
                relay_wss_url,
                challenge_id,
                sas_code,
                nip98_auth_json,
                trace_id,
            )?;
        let body = Zeroizing::new(build_admin_qr_approve_request_body(
            clean_challenge,
            clean_sas,
        ));
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (&host, &body, &authorization_header, raw_x_nostr_auth);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.approve_admin_qr_login_pinned_addr(
                    pinned_addr,
                    &host,
                    body.as_bytes(),
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(ADMIN_QR_LOGIN_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("admin QR approve HTTPS request exceeded 10s deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic offline SSRF / DNS-rebind tests
    /// against `POST /api/v1/admin/auth/qr-approve`.
    #[allow(clippy::too_many_arguments)]
    pub async fn approve_admin_qr_login_with_resolved_ips(
        &self,
        relay_wss_url: &str,
        resolved_ips: &[IpAddr],
        challenge_id: &str,
        sas_code: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<AdminQrApproveWireResponse, DomainError> {
        let (host, clean_challenge, clean_sas, authorization_header, raw_x_nostr_auth) =
            validate_admin_qr_approve_args(
                relay_wss_url,
                challenge_id,
                sas_code,
                nip98_auth_json,
                trace_id,
            )?;
        let pinned_addr = select_pinned_https_dial_addr(
            &host,
            resolved_ips,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )?;
        let body = Zeroizing::new(build_admin_qr_approve_request_body(
            clean_challenge,
            clean_sas,
        ));
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (pinned_addr, &body, &authorization_header, raw_x_nostr_auth);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                ADMIN_QR_LOGIN_TIMEOUT,
                self.approve_admin_qr_login_pinned_addr(
                    pinned_addr,
                    &host,
                    body.as_bytes(),
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("admin QR approve HTTPS request exceeded 10s deadline")
            })?
        }
    }

    /// Submits a member shop verification claim via `POST https://<relay_host>/api/v1/merchants/claims`
    /// (`ADR-0007` §10.3 #2, SSRF-pinned post-DNS, `max_redirects = 0`, `<= 4 KiB` request body, `10 s` deadline).
    pub async fn submit_merchant_claim(
        &self,
        relay_wss_url: &str,
        request_json: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<MerchantClaimSubmitWireOutcome, DomainError> {
        let (host, authorization_header, raw_x_nostr_auth) =
            validate_merchant_claim_submit_args(relay_wss_url, request_json, nip98_auth_json, trace_id)?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (&host, &authorization_header, raw_x_nostr_auth);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.submit_merchant_claim_pinned_addr(
                    pinned_addr,
                    &host,
                    request_json.as_bytes(),
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(MERCHANT_CLAIMS_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("merchant claim submit HTTPS request exceeded 10s deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic offline SSRF / DNS-rebind tests
    /// against `POST /api/v1/merchants/claims`.
    pub async fn submit_merchant_claim_with_resolved_ips(
        &self,
        relay_wss_url: &str,
        resolved_ips: &[IpAddr],
        request_json: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<MerchantClaimSubmitWireOutcome, DomainError> {
        let (host, authorization_header, raw_x_nostr_auth) =
            validate_merchant_claim_submit_args(relay_wss_url, request_json, nip98_auth_json, trace_id)?;
        let pinned_addr = select_pinned_https_dial_addr(
            &host,
            resolved_ips,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (pinned_addr, &authorization_header, raw_x_nostr_auth);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                MERCHANT_CLAIMS_TIMEOUT,
                self.submit_merchant_claim_pinned_addr(
                    pinned_addr,
                    &host,
                    request_json.as_bytes(),
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("merchant claim submit HTTPS request exceeded 10s deadline")
            })?
        }
    }

    /// Fetches the authenticated member's active or most recent shop verification claim via
    /// `GET https://<relay_host>/api/v1/merchants/claims/me` (`ADR-0007` §10.3 #2).
    pub async fn fetch_my_merchant_claim(
        &self,
        relay_wss_url: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<MerchantClaimMeWireResponse, DomainError> {
        let (_canonical_wss, host) = validate_relay_origin_for_https(relay_wss_url, trace_id)?;
        let (authorization_header, raw_x_nostr_auth) =
            build_nip98_authorization_headers(nip98_auth_json, trace_id)?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (&host, &authorization_header, raw_x_nostr_auth);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.fetch_my_merchant_claim_pinned_addr(
                    pinned_addr,
                    &host,
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(MERCHANT_CLAIMS_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("my merchant claim HTTPS fetch exceeded 10s deadline")
                })?
        }
    }

    /// Withdraws the authenticated member's active pending shop verification claim via
    /// `DELETE https://<relay_host>/api/v1/merchants/claims/me` (`ADR-0007` §10.3 #2).
    pub async fn withdraw_my_merchant_claim(
        &self,
        relay_wss_url: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<MerchantClaimWithdrawWireResponse, DomainError> {
        let (_canonical_wss, host) = validate_relay_origin_for_https(relay_wss_url, trace_id)?;
        let (authorization_header, raw_x_nostr_auth) =
            build_nip98_authorization_headers(nip98_auth_json, trace_id)?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (&host, &authorization_header, raw_x_nostr_auth);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.withdraw_my_merchant_claim_pinned_addr(
                    pinned_addr,
                    &host,
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(MERCHANT_CLAIMS_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("withdraw merchant claim HTTPS request exceeded 10s deadline")
                })?
        }
    }

    /// Fetches pending unexpired Classroom phone signing requests for the authenticated educator/admin
    /// via `GET https://<relay_host>/api/v1/admin/classroom/sign-requests/pending` (`ADR-0006` §13.3 #2).
    pub async fn fetch_pending_admin_sign_requests(
        &self,
        relay_wss_url: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<PendingAdminSignRequestsWireResponse, DomainError> {
        let (_canonical_wss, host) = validate_relay_origin_for_https(relay_wss_url, trace_id)?;
        let (authorization_header, raw_x_nostr_auth) =
            build_nip98_authorization_headers(nip98_auth_json, trace_id)?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (&host, &authorization_header, raw_x_nostr_auth);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.fetch_pending_admin_sign_requests_pinned_addr(
                    pinned_addr,
                    &host,
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(ADMIN_SIGN_REQUESTS_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("pending admin sign requests HTTPS fetch exceeded 10s deadline")
                })?
        }
    }

    /// Completes a Classroom phone signing request by submitting the locally BIP-340-signed event to
    /// `POST https://<relay_host>/api/v1/admin/classroom/sign-requests/{req_id}/complete` (`ADR-0006` §13.3 #2).
    pub async fn complete_admin_sign_request(
        &self,
        relay_wss_url: &str,
        req_id: &str,
        signed_event_json: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<CompleteAdminSignRequestWireResponse, DomainError> {
        let validated = validate_complete_admin_sign_request_args(
            relay_wss_url,
            req_id,
            signed_event_json,
            nip98_auth_json,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = validated;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let ValidatedCompleteSignArgs {
                host,
                clean_req_id,
                request_body,
                authorization_header,
                raw_x_nostr_auth,
            } = validated;
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.complete_admin_sign_request_pinned_addr(
                    pinned_addr,
                    &host,
                    clean_req_id,
                    request_body.as_bytes(),
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(ADMIN_SIGN_REQUESTS_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("complete admin sign request HTTPS POST exceeded 10s deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic offline SSRF / DNS-rebind tests
    /// against `POST /api/v1/admin/classroom/sign-requests/{req_id}/complete`.
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_admin_sign_request_with_resolved_ips(
        &self,
        relay_wss_url: &str,
        resolved_ips: &[IpAddr],
        req_id: &str,
        signed_event_json: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<CompleteAdminSignRequestWireResponse, DomainError> {
        let ValidatedCompleteSignArgs {
            host,
            clean_req_id,
            request_body,
            authorization_header,
            raw_x_nostr_auth,
        } = validate_complete_admin_sign_request_args(
            relay_wss_url,
            req_id,
            signed_event_json,
            nip98_auth_json,
            trace_id,
        )?;
        let pinned_addr = select_pinned_https_dial_addr(
            &host,
            resolved_ips,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (
                pinned_addr,
                clean_req_id,
                &request_body,
                &authorization_header,
                raw_x_nostr_auth,
            );
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                ADMIN_SIGN_REQUESTS_TIMEOUT,
                self.complete_admin_sign_request_pinned_addr(
                    pinned_addr,
                    &host,
                    clean_req_id,
                    request_body.as_bytes(),
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("complete admin sign request HTTPS POST exceeded 10s deadline")
            })?
        }
    }

    /// Submits a privacy-first anonymous Townsquare report signal to
    /// `POST https://<relay_host>/api/v1/townsquare/report-signal` (`ADR-0006` §15.3 #1).
    pub async fn submit_townsquare_report_signal(
        &self,
        relay_wss_url: &str,
        target_event_id: &str,
        category: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<TownsquareReportSignalWireResponse, DomainError> {
        let validated = validate_townsquare_report_signal_args(
            relay_wss_url,
            target_event_id,
            category,
            nip98_auth_json,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = validated;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let ValidatedReportSignalArgs {
                host,
                request_body,
                authorization_header,
                raw_x_nostr_auth,
            } = validated;
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.submit_townsquare_report_signal_pinned_addr(
                    pinned_addr,
                    &host,
                    request_body.as_bytes(),
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(TOWNSQUARE_REPORT_SIGNAL_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("townsquare report signal HTTPS POST exceeded 10s deadline")
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic offline SSRF / DNS-rebind tests
    /// against `POST /api/v1/townsquare/report-signal`.
    #[allow(clippy::too_many_arguments)]
    pub async fn submit_townsquare_report_signal_with_resolved_ips(
        &self,
        relay_wss_url: &str,
        resolved_ips: &[IpAddr],
        target_event_id: &str,
        category: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<TownsquareReportSignalWireResponse, DomainError> {
        let ValidatedReportSignalArgs {
            host,
            request_body,
            authorization_header,
            raw_x_nostr_auth,
        } = validate_townsquare_report_signal_args(
            relay_wss_url,
            target_event_id,
            category,
            nip98_auth_json,
            trace_id,
        )?;
        let pinned_addr = select_pinned_https_dial_addr(
            &host,
            resolved_ips,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (pinned_addr, &request_body, &authorization_header, raw_x_nostr_auth);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                TOWNSQUARE_REPORT_SIGNAL_TIMEOUT,
                self.submit_townsquare_report_signal_pinned_addr(
                    pinned_addr,
                    &host,
                    request_body.as_bytes(),
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("townsquare report signal HTTPS POST exceeded 10s deadline")
            })?
        }
    }

    /// Fetches pending unexpired Governance phone signing requests belonging strictly to the caller via
    /// `GET https://<relay_host>/api/v1/admin/governance/sign-requests/pending` (`ADR-0006` §15.4 #6).
    pub async fn fetch_pending_governance_sign_requests(
        &self,
        relay_wss_url: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<PendingGovernanceSignRequestsWireResponse, DomainError> {
        let (_canonical_wss, host) = validate_relay_origin_for_https(relay_wss_url, trace_id)?;
        let (authorization_header, raw_x_nostr_auth) =
            build_nip98_authorization_headers(nip98_auth_json, trace_id)?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (&host, &authorization_header, raw_x_nostr_auth);
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.fetch_pending_governance_sign_requests_pinned_addr(
                    pinned_addr,
                    &host,
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(ADMIN_SIGN_REQUESTS_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail(
                            "pending governance sign requests HTTPS fetch exceeded 10s deadline",
                        )
                })?
        }
    }

    /// Completes a Governance phone signing request by submitting the locally BIP-340-signed event to
    /// `POST https://<relay_host>/api/v1/admin/governance/sign-requests/{req_id}/complete`
    /// (`ADR-0006` §15.4 #6).
    pub async fn complete_governance_sign_request(
        &self,
        relay_wss_url: &str,
        req_id: &str,
        signed_event_json: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<CompleteGovernanceSignRequestWireResponse, DomainError> {
        let validated = validate_complete_governance_sign_request_args(
            relay_wss_url,
            req_id,
            signed_event_json,
            nip98_auth_json,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = validated;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let ValidatedCompleteSignArgs {
                host,
                clean_req_id,
                request_body,
                authorization_header,
                raw_x_nostr_auth,
            } = validated;
            let fut = async {
                let ips = resolve_host_ips(&host, REQUIRED_HTTPS_PORT, trace_id).await?;
                let pinned_addr = select_pinned_https_dial_addr(
                    &host,
                    &ips,
                    ErrorCode::RelayFailClosedMisconfigured,
                    trace_id,
                )?;
                self.complete_governance_sign_request_pinned_addr(
                    pinned_addr,
                    &host,
                    clean_req_id,
                    request_body.as_bytes(),
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                )
                .await
            };
            tokio::time::timeout(ADMIN_SIGN_REQUESTS_TIMEOUT, fut)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail(
                            "complete governance sign request HTTPS POST exceeded 10s deadline",
                        )
                })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic offline SSRF / DNS-rebind tests
    /// against `POST /api/v1/admin/governance/sign-requests/{req_id}/complete`.
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_governance_sign_request_with_resolved_ips(
        &self,
        relay_wss_url: &str,
        resolved_ips: &[IpAddr],
        req_id: &str,
        signed_event_json: &str,
        nip98_auth_json: &str,
        trace_id: &str,
    ) -> Result<CompleteGovernanceSignRequestWireResponse, DomainError> {
        let ValidatedCompleteSignArgs {
            host,
            clean_req_id,
            request_body,
            authorization_header,
            raw_x_nostr_auth,
        } = validate_complete_governance_sign_request_args(
            relay_wss_url,
            req_id,
            signed_event_json,
            nip98_auth_json,
            trace_id,
        )?;
        let pinned_addr = select_pinned_https_dial_addr(
            &host,
            resolved_ips,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (
                pinned_addr,
                clean_req_id,
                &request_body,
                &authorization_header,
                raw_x_nostr_auth,
            );
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            tokio::time::timeout(
                ADMIN_SIGN_REQUESTS_TIMEOUT,
                self.complete_governance_sign_request_pinned_addr(
                    pinned_addr,
                    &host,
                    clean_req_id,
                    request_body.as_bytes(),
                    &authorization_header,
                    raw_x_nostr_auth,
                    trace_id,
                ),
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail(
                        "complete governance sign request HTTPS POST exceeded 10s deadline",
                    )
            })?
        }
    }

    /// SSRF-hardened pure-Rust external avatar image downloader (`ADR-0006` §16.3):
    /// strict `https://` port-443 public FQDN, post-DNS IP pinning, explicit `max_redirects = 2`
    /// with independent per-hop validation + DNS pinning, `<= 10 s` total deadline across all hops,
    /// streaming `<= 2 MiB` cap, generic `User-Agent`, zero auth/cookie/referer headers, and strict
    /// `image/jpeg | image/png | image/webp` magic-byte check.
    pub async fn fetch_external_avatar_image_bytes(
        &self,
        url: &str,
        timeout_secs: u64,
        trace_id: &str,
    ) -> Result<ExternalAvatarFetchResult, DomainError> {
        self.fetch_external_avatar_image_bytes_excluding_hosts(url, &[], timeout_secs, trace_id)
            .await
    }

    /// SSRF-hardened external avatar image downloader additionally rejecting `blocked_hosts`
    /// (`known_private_hosts` + `active_blossom_host`) on the initial URL and every redirect hop (`ADR-0006` §16.3).
    pub async fn fetch_external_avatar_image_bytes_excluding_hosts(
        &self,
        url: &str,
        blocked_hosts: &[String],
        timeout_secs: u64,
        trace_id: &str,
    ) -> Result<ExternalAvatarFetchResult, DomainError> {
        let _initial = validate_external_avatar_https_url(url, blocked_hosts, trace_id)?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = timeout_secs;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let timeout = Duration::from_secs(timeout_secs.clamp(1, EXTERNAL_AVATAR_MAX_TIMEOUT_SECS));
            let tid = trace_id.to_string();
            fetch_external_avatar_loop(
                url,
                blocked_hosts,
                timeout,
                trace_id,
                |host| {
                    let tid = tid.clone();
                    async move { resolve_host_ips(&host, REQUIRED_HTTPS_PORT, &tid).await }
                },
                |pinned_addr, host| {
                    let tid = tid.clone();
                    async move { self.connect_tls_pinned(pinned_addr, &host, &tid).await }
                },
            )
            .await
        }
    }

    /// Deterministic offline post-DNS IP-pinning seam for external avatar SSRF & redirect tests (`ADR-0006` §16.3).
    pub async fn fetch_external_avatar_image_bytes_with_resolved_ips(
        &self,
        url: &str,
        resolved_ips: &[IpAddr],
        blocked_hosts: &[String],
        timeout_secs: u64,
        trace_id: &str,
    ) -> Result<ExternalAvatarFetchResult, DomainError> {
        let validated = validate_external_avatar_https_url(url, blocked_hosts, trace_id)?;
        let _pinned = select_pinned_https_dial_addr(
            &validated.fqdn,
            resolved_ips,
            ErrorCode::BlossomSsrfBlocked,
            trace_id,
        )?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = timeout_secs;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-relay-tls feature not enabled"),
            )
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let timeout = Duration::from_secs(timeout_secs.clamp(1, EXTERNAL_AVATAR_MAX_TIMEOUT_SECS));
            let ips_owned = resolved_ips.to_vec();
            let tid = trace_id.to_string();
            fetch_external_avatar_loop(
                url,
                blocked_hosts,
                timeout,
                trace_id,
                |_host| {
                    let ips = ips_owned.clone();
                    async move { Ok(ips) }
                },
                |pinned_addr, host| {
                    let tid = tid.clone();
                    async move { self.connect_tls_pinned(pinned_addr, &host, &tid).await }
                },
            )
            .await
        }
    }

    #[cfg(all(test, feature = "live-relay-tls"))]
    async fn fetch_external_avatar_image_bytes_with_test_resolver_and_dialer<R, RFut, D, DFut, S>(
        url: &str,
        blocked_hosts: &[String],
        timeout_secs: u64,
        trace_id: &str,
        resolve_ips: R,
        dial_pinned: D,
    ) -> Result<ExternalAvatarFetchResult, DomainError>
    where
        R: FnMut(String) -> RFut,
        RFut: std::future::Future<Output = Result<Vec<IpAddr>, DomainError>>,
        D: FnMut(SocketAddr, String) -> DFut,
        DFut: std::future::Future<Output = Result<S, DomainError>>,
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let timeout = Duration::from_secs(timeout_secs.clamp(1, EXTERNAL_AVATAR_MAX_TIMEOUT_SECS));
        fetch_external_avatar_loop(url, blocked_hosts, timeout, trace_id, resolve_ips, dial_pinned)
            .await
    }

    #[cfg(feature = "live-relay-tls")]
    async fn connect_tls_pinned(
        &self,
        pinned_addr: SocketAddr,
        verified_fqdn: &str,
        trace_id: &str,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, DomainError> {
        if verified_fqdn.parse::<IpAddr>().is_ok() {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("TLS SNI hostname must be a DNS FQDN"));
        }
        let dns_name = rustls_pki_types::DnsName::try_from(verified_fqdn.to_string()).map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("invalid TLS DNS ServerName")
        })?;
        let server_name = rustls_pki_types::ServerName::DnsName(dns_name);

        let tcp = TcpStream::connect(pinned_addr).await.map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("pinned HTTPS TCP connect failed")
        })?;
        let _ = tcp.set_nodelay(true);

        self.tls_connector
            .connect(server_name, tcp)
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("HTTPS TLS handshake or certificate verification failed")
            })
    }

    #[cfg(feature = "live-relay-tls")]
    async fn fetch_nip11_preview_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        trace_id: &str,
    ) -> Result<Nip11FetchedDocument, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let resp = send_http11_request_over_stream(
            &mut tls,
            "GET",
            host,
            "/",
            &[("Accept", "application/nostr+json")],
            &[],
            NIP11_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayNip11NonCompliant,
            trace_id,
        )
        .await?;

        if resp.status != 200 {
            return Err(
                DomainError::new(ErrorCode::RelayNip11NonCompliant, MODULE_BOUNDARY, trace_id)
                    .with_detail("NIP-11 endpoint returned non-200 HTTP status"),
            );
        }
        let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
            let media = ct.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("application/nostr+json")
                || media.eq_ignore_ascii_case("application/json")
        });
        if !ct_ok {
            return Err(
                DomainError::new(ErrorCode::RelayNip11NonCompliant, MODULE_BOUNDARY, trace_id)
                    .with_detail("NIP-11 Content-Type must be application/nostr+json or application/json"),
            );
        }
        parse_and_validate_nip11_response(host, &resp.body, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn redeem_admission_invite_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        body: &[u8],
        x_nostr_auth_json: &str,
        trace_id: &str,
    ) -> Result<AdmissionRedeemWireResult, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let resp = send_http11_request_over_stream(
            &mut tls,
            "POST",
            host,
            "/api/v1/admission/redeem",
            &[
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
                ("X-Nostr-Auth", x_nostr_auth_json),
            ],
            body,
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayUnreachable,
            trace_id,
        )
        .await?;
        map_admission_redeem_http_response(resp.status, &resp.body, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    #[allow(clippy::too_many_arguments)]
    async fn upload_blossom_bytes_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        class_hdr: &str,
        mime: &str,
        stripped_bytes: &[u8],
        expected_sha256: &str,
        x_nostr_auth_json: &str,
        trace_id: &str,
    ) -> Result<BlossomUploadWireResult, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let resp = send_http11_request_over_stream(
            &mut tls,
            "PUT",
            host,
            "/blossom/upload",
            &[
                ("Content-Type", mime),
                ("Accept", "application/json"),
                ("X-Blossom-Class", class_hdr),
                ("X-Nostr-Auth", x_nostr_auth_json),
            ],
            stripped_bytes,
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::BlossomSsrfBlocked,
            ErrorCode::BlossomQuotaExceeded,
            trace_id,
        )
        .await?;
        parse_blossom_upload_http_response(resp.status, &resp.body, expected_sha256, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    #[allow(clippy::too_many_arguments)]
    async fn upload_public_blossom_bytes_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        mime: &str,
        stripped_bytes: &[u8],
        expected_sha256: &str,
        authorization_header: &str,
        trace_id: &str,
    ) -> Result<PublicBlossomUploadWireResult, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let resp = send_http11_request_over_stream(
            &mut tls,
            "PUT",
            host,
            "/upload",
            &[
                ("Content-Type", mime),
                ("Accept", "application/json"),
                ("Authorization", authorization_header),
            ],
            stripped_bytes,
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::BlossomSsrfBlocked,
            ErrorCode::BlossomQuotaExceeded,
            trace_id,
        )
        .await?;
        parse_public_blossom_upload_http_response(
            resp.status,
            &resp.body,
            expected_sha256,
            mime,
            stripped_bytes.len() as u64,
            trace_id,
        )
    }

    #[cfg(feature = "live-relay-tls")]
    async fn fetch_blossom_bytes_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        sha256: &str,
        x_nostr_auth_json: Option<&str>,
        trace_id: &str,
    ) -> Result<BlossomFetchWireResult, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let path = format!("/blossom/{sha256}");
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(2);
        if let Some(auth) = x_nostr_auth_json {
            headers.push(("X-Nostr-Auth", auth));
        }
        let resp = send_http11_request_over_stream(
            &mut tls,
            "GET",
            host,
            &path,
            &headers,
            &[],
            MEDIA_IMAGE_MAX_BYTES as usize,
            ErrorCode::BlossomSsrfBlocked,
            ErrorCode::BlossomQuotaExceeded,
            trace_id,
        )
        .await?;
        verify_blossom_fetch_http_response(resp.status, resp.body, sha256, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn fetch_map_merchants_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        nip98_auth_header: &str,
        trace_id: &str,
    ) -> Result<MapMerchantsWireResponse, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let resp = send_http11_request_over_stream(
            &mut tls,
            "GET",
            host,
            "/api/v1/map/merchants",
            &[
                ("Accept", "application/json"),
                ("X-Nostr-Auth", nip98_auth_header),
            ],
            &[],
            MAP_MERCHANTS_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        if resp.status == 200 {
            let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
                let media = ct.split(';').next().unwrap_or("").trim();
                media.eq_ignore_ascii_case("application/json")
            });
            if !ct_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("map merchants 200 OK Content-Type must be application/json"));
            }
        }
        parse_map_merchants_http_response(resp.status, &resp.body, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn put_community_handle_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        slot: &str,
        body: &[u8],
        nip98_auth_header: &str,
        trace_id: &str,
    ) -> Result<HandlePutWireResponse, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let path = format!("/api/v1/handles/{slot}");
        let resp = send_http11_request_over_stream(
            &mut tls,
            "PUT",
            host,
            &path,
            &[
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
                ("X-Nostr-Auth", nip98_auth_header),
            ],
            body,
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        if matches!(resp.status, 200 | 201) {
            let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
                let media = ct.split(';').next().unwrap_or("").trim();
                media.eq_ignore_ascii_case("application/json")
            });
            if !ct_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("handle PUT 2xx Content-Type must be application/json"));
            }
        }
        parse_handle_put_http_response(resp.status, &resp.body, slot, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    #[allow(clippy::too_many_arguments)]
    async fn put_platform_nip05_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        slot: &str,
        handle: &str,
        expose_public_nip05: bool,
        body: &[u8],
        nip98_auth_header: &str,
        trace_id: &str,
    ) -> Result<PlatformNip05PutWireResponse, DomainError> {
        let (auth_header, raw_header_opt) =
            build_nip98_authorization_headers(nip98_auth_header, trace_id)?;
        let mut headers: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
            ("Authorization", auth_header.as_str()),
        ];
        if let Some(raw_h) = raw_header_opt {
            headers.push(("X-Nostr-Auth", raw_h));
        }
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let path = format!("/api/v1/platform/nip05/{slot}");
        let resp = send_http11_request_over_stream(
            &mut tls,
            "PUT",
            host,
            &path,
            &headers,
            body,
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        parse_platform_nip05_put_http_response(
            resp.status,
            &resp.body,
            host,
            slot,
            handle,
            expose_public_nip05,
            trace_id,
        )
    }

    #[cfg(feature = "live-relay-tls")]
    async fn delete_platform_nip05_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        slot: &str,
        nip98_auth_header: &str,
        trace_id: &str,
    ) -> Result<PlatformNip05DeleteWireResponse, DomainError> {
        let (auth_header, raw_header_opt) =
            build_nip98_authorization_headers(nip98_auth_header, trace_id)?;
        let mut headers: Vec<(&str, &str)> = vec![
            ("Accept", "application/json"),
            ("Authorization", auth_header.as_str()),
        ];
        if let Some(raw_h) = raw_header_opt {
            headers.push(("X-Nostr-Auth", raw_h));
        }
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let path = format!("/api/v1/platform/nip05/{slot}");
        let resp = send_http11_request_over_stream(
            &mut tls,
            "DELETE",
            host,
            &path,
            &headers,
            &[],
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        parse_platform_nip05_delete_http_response(resp.status, &resp.body, slot, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn fetch_public_btc_fiat_rates_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        trace_id: &str,
    ) -> Result<Vec<PublicBtcFiatRateQuote>, DomainError> {
        let mut tls = self
            .connect_tls_pinned(pinned_addr, host, trace_id)
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::ExchangeRateUnavailable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("public BTC fiat rates TLS connect failed")
            })?;
        // Privacy-safe zero-auth GET: ONLY Accept + static User-Agent (ZERO cookies, ZERO pubkey/community headers!).
        let resp = send_http11_request_over_stream(
            &mut tls,
            "GET",
            host,
            COINBASE_RATES_PATH,
            &[
                ("Accept", "application/json"),
                ("User-Agent", "Kijiji/0.5"),
            ],
            &[],
            FIAT_RATES_MAX_BODY_BYTES,
            ErrorCode::ExchangeRateUnavailable,
            ErrorCode::ExchangeRateUnavailable,
            trace_id,
        )
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("public BTC fiat rates HTTP request failed")
        })?;
        if resp.status != 200 {
            return Err(DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("public BTC fiat rates endpoint returned non-200 HTTP status"));
        }
        let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
            let media = ct.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("application/json")
        });
        if !ct_ok {
            return Err(DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("public BTC fiat rates Content-Type must be application/json"));
        }
        parse_coinbase_btc_rates_json(&resp.body, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn issue_physical_qr_invite_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        x_nostr_auth_json: &str,
        trace_id: &str,
    ) -> Result<PhysicalQrInviteWireResponse, DomainError> {
        let (auth_header, raw_header_opt) =
            build_nip98_authorization_headers(x_nostr_auth_json, trace_id)?;
        let mut headers: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
            ("Authorization", auth_header.as_str()),
        ];
        if let Some(raw_h) = raw_header_opt {
            headers.push(("X-Nostr-Auth", raw_h));
        }
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let resp = send_http11_request_over_stream(
            &mut tls,
            "POST",
            host,
            "/api/v1/admission/physical-qr-invite",
            &headers,
            b"{}",
            4 * 1024,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        parse_physical_qr_invite_http_response(resp.status, &resp.body, host, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn issue_admin_remote_invite_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        body: &[u8],
        x_nostr_auth_json: &str,
        trace_id: &str,
    ) -> Result<AdminRemoteInviteWireResponse, DomainError> {
        let (auth_header, raw_header_opt) =
            build_nip98_authorization_headers(x_nostr_auth_json, trace_id)?;
        let mut headers: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
            ("Authorization", auth_header.as_str()),
        ];
        if let Some(raw_h) = raw_header_opt {
            headers.push(("X-Nostr-Auth", raw_h));
        }
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let resp = send_http11_request_over_stream(
            &mut tls,
            "POST",
            host,
            "/api/v1/admission/invites",
            &headers,
            body,
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        parse_admin_remote_invite_http_response(resp.status, &resp.body, host, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn fetch_app_update_manifest_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        trace_id: &str,
    ) -> Result<AppUpdateManifestWire, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        // Privacy-safe zero-auth GET: ONLY Accept + static User-Agent (`SEC-SJ-07`)
        let resp = send_http11_request_over_stream(
            &mut tls,
            "GET",
            host,
            "/download/latest.json",
            &[("Accept", "application/json"), ("User-Agent", "Kijiji/1.0")],
            &[],
            APP_UPDATE_MANIFEST_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        parse_app_update_manifest_http_response(
            resp.status,
            resp.content_type.as_deref(),
            &resp.body,
            host,
            trace_id,
        )
    }

    #[cfg(feature = "live-relay-tls")]
    async fn fetch_blockchain_info_history_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        path: &str,
        trace_id: &str,
    ) -> Result<Vec<HistoricalBtcUsdPoint>, DomainError> {
        let mut tls = self
            .connect_tls_pinned(pinned_addr, host, trace_id)
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::ExchangeRateUnavailable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("blockchain.info TLS connect failed")
            })?;
        let resp = send_http11_request_over_stream(
            &mut tls,
            "GET",
            host,
            path,
            &[("Accept", "application/json"), ("User-Agent", "Kijiji/1.0")],
            &[],
            BTC_RATE_HISTORY_MAX_BODY_BYTES,
            ErrorCode::ExchangeRateUnavailable,
            ErrorCode::ExchangeRateUnavailable,
            trace_id,
        )
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("blockchain.info HTTP request failed")
        })?;
        if resp.status != 200 {
            return Err(DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("blockchain.info returned non-200 HTTP status"));
        }
        parse_blockchain_info_market_price_json(&resp.body, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn fetch_coinbase_candles_history_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        timeframe: &str,
        trace_id: &str,
    ) -> Result<Vec<HistoricalBtcUsdPoint>, DomainError> {
        let mut tls = self
            .connect_tls_pinned(pinned_addr, host, trace_id)
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::ExchangeRateUnavailable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("coinbase exchange candles TLS connect failed")
            })?;
        let resp = send_http11_request_over_stream(
            &mut tls,
            "GET",
            host,
            coinbase_candles_path_for_timeframe(timeframe),
            &[("Accept", "application/json"), ("User-Agent", "Kijiji/1.0")],
            &[],
            BTC_RATE_HISTORY_MAX_BODY_BYTES,
            ErrorCode::ExchangeRateUnavailable,
            ErrorCode::ExchangeRateUnavailable,
            trace_id,
        )
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("coinbase exchange candles HTTP request failed")
        })?;
        if resp.status != 200 {
            return Err(DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("coinbase exchange candles returned non-200 HTTP status"));
        }
        parse_coinbase_btc_usd_candles_json(&resp.body, timeframe, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn fetch_member_self_profile_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        authorization_header: &str,
        raw_x_nostr_auth: Option<&str>,
        trace_id: &str,
    ) -> Result<MemberSelfProfileWireResult, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(3);
        headers.push(("Accept", "application/json"));
        headers.push(("Authorization", authorization_header));
        if let Some(raw_json) = raw_x_nostr_auth {
            headers.push(("X-Nostr-Auth", raw_json));
        }
        let resp = send_http11_request_over_stream(
            &mut tls,
            "GET",
            host,
            "/api/v1/member/me",
            &headers,
            &[],
            MEMBER_SELF_PROFILE_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        if resp.status == 200 {
            let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
                let media = ct.split(';').next().unwrap_or("").trim();
                media.eq_ignore_ascii_case("application/json")
            });
            if !ct_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("member self-profile 200 OK Content-Type must be application/json"));
            }
        }
        parse_member_self_profile_http_response(resp.status, &resp.body, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn resolve_admin_qr_login_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        body: &[u8],
        authorization_header: &str,
        raw_x_nostr_auth: Option<&str>,
        trace_id: &str,
    ) -> Result<AdminQrResolveWireResponse, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let origin_header = format!("https://{host}");
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(6);
        headers.push(("Content-Type", "application/json"));
        headers.push(("Accept", "application/json"));
        headers.push(("Origin", &origin_header));
        headers.push(("Sec-Fetch-Site", "same-origin"));
        headers.push(("Authorization", authorization_header));
        if let Some(raw_json) = raw_x_nostr_auth {
            headers.push(("X-Nostr-Auth", raw_json));
        }
        let resp = send_http11_request_over_stream(
            &mut tls,
            "POST",
            host,
            "/api/v1/admin/auth/qr-resolve",
            &headers,
            body,
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        if matches!(resp.status, 200 | 201) {
            let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
                let media = ct.split(';').next().unwrap_or("").trim();
                media.eq_ignore_ascii_case("application/json")
            });
            if !ct_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("admin QR resolve 2xx Content-Type must be application/json"));
            }
        }
        parse_admin_qr_resolve_http_response(resp.status, &resp.body, host, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn approve_admin_qr_login_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        body: &[u8],
        authorization_header: &str,
        raw_x_nostr_auth: Option<&str>,
        trace_id: &str,
    ) -> Result<AdminQrApproveWireResponse, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let origin_header = format!("https://{host}");
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(6);
        headers.push(("Content-Type", "application/json"));
        headers.push(("Accept", "application/json"));
        headers.push(("Origin", &origin_header));
        headers.push(("Sec-Fetch-Site", "same-origin"));
        headers.push(("Authorization", authorization_header));
        if let Some(raw_json) = raw_x_nostr_auth {
            headers.push(("X-Nostr-Auth", raw_json));
        }
        let resp = send_http11_request_over_stream(
            &mut tls,
            "POST",
            host,
            "/api/v1/admin/auth/qr-approve",
            &headers,
            body,
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        if matches!(resp.status, 200 | 201) {
            let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
                let media = ct.split(';').next().unwrap_or("").trim();
                media.eq_ignore_ascii_case("application/json")
            });
            if !ct_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("admin QR approve 2xx Content-Type must be application/json"));
            }
        }
        parse_admin_qr_approve_http_response(resp.status, &resp.body, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn submit_merchant_claim_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        body: &[u8],
        authorization_header: &str,
        raw_x_nostr_auth: Option<&str>,
        trace_id: &str,
    ) -> Result<MerchantClaimSubmitWireOutcome, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let origin_header = format!("https://{host}");
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(6);
        headers.push(("Content-Type", "application/json"));
        headers.push(("Accept", "application/json"));
        headers.push(("Origin", &origin_header));
        headers.push(("Sec-Fetch-Site", "same-origin"));
        headers.push(("Authorization", authorization_header));
        if let Some(raw_json) = raw_x_nostr_auth {
            headers.push(("X-Nostr-Auth", raw_json));
        }
        let resp = send_http11_request_over_stream(
            &mut tls,
            "POST",
            host,
            "/api/v1/merchants/claims",
            &headers,
            body,
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        if matches!(resp.status, 200 | 201) {
            let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
                let media = ct.split(';').next().unwrap_or("").trim();
                media.eq_ignore_ascii_case("application/json")
            });
            if !ct_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("merchant claim submit 2xx Content-Type must be application/json"));
            }
        }
        parse_submit_merchant_claim_http_response(resp.status, &resp.body, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn fetch_my_merchant_claim_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        authorization_header: &str,
        raw_x_nostr_auth: Option<&str>,
        trace_id: &str,
    ) -> Result<MerchantClaimMeWireResponse, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let origin_header = format!("https://{host}");
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(5);
        headers.push(("Accept", "application/json"));
        headers.push(("Origin", &origin_header));
        headers.push(("Sec-Fetch-Site", "same-origin"));
        headers.push(("Authorization", authorization_header));
        if let Some(raw_json) = raw_x_nostr_auth {
            headers.push(("X-Nostr-Auth", raw_json));
        }
        let resp = send_http11_request_over_stream(
            &mut tls,
            "GET",
            host,
            "/api/v1/merchants/claims/me",
            &headers,
            &[],
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        if resp.status == 200 {
            let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
                let media = ct.split(';').next().unwrap_or("").trim();
                media.eq_ignore_ascii_case("application/json")
            });
            if !ct_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("my merchant claim 200 Content-Type must be application/json"));
            }
        }
        parse_my_merchant_claim_http_response(resp.status, &resp.body, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn withdraw_my_merchant_claim_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        authorization_header: &str,
        raw_x_nostr_auth: Option<&str>,
        trace_id: &str,
    ) -> Result<MerchantClaimWithdrawWireResponse, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let origin_header = format!("https://{host}");
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(5);
        headers.push(("Accept", "application/json"));
        headers.push(("Origin", &origin_header));
        headers.push(("Sec-Fetch-Site", "same-origin"));
        headers.push(("Authorization", authorization_header));
        if let Some(raw_json) = raw_x_nostr_auth {
            headers.push(("X-Nostr-Auth", raw_json));
        }
        let resp = send_http11_request_over_stream(
            &mut tls,
            "DELETE",
            host,
            "/api/v1/merchants/claims/me",
            &headers,
            &[],
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        if resp.status == 200 {
            let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
                let media = ct.split(';').next().unwrap_or("").trim();
                media.eq_ignore_ascii_case("application/json")
            });
            if !ct_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("withdraw merchant claim 200 Content-Type must be application/json"));
            }
        }
        parse_withdraw_merchant_claim_http_response(resp.status, &resp.body, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn fetch_pending_admin_sign_requests_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        authorization_header: &str,
        raw_x_nostr_auth: Option<&str>,
        trace_id: &str,
    ) -> Result<PendingAdminSignRequestsWireResponse, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let origin_header = format!("https://{host}");
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(5);
        headers.push(("Accept", "application/json"));
        headers.push(("Origin", &origin_header));
        headers.push(("Sec-Fetch-Site", "same-origin"));
        headers.push(("Authorization", authorization_header));
        if let Some(raw_json) = raw_x_nostr_auth {
            headers.push(("X-Nostr-Auth", raw_json));
        }
        let resp = send_http11_request_over_stream(
            &mut tls,
            "GET",
            host,
            "/api/v1/admin/classroom/sign-requests/pending",
            &headers,
            &[],
            ADMIN_SIGN_REQUESTS_PENDING_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        if resp.status == 200 {
            let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
                let media = ct.split(';').next().unwrap_or("").trim();
                media.eq_ignore_ascii_case("application/json")
            });
            if !ct_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("pending admin sign requests 200 Content-Type must be application/json"));
            }
        }
        parse_pending_admin_sign_requests_http_response(resp.status, &resp.body, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    #[allow(clippy::too_many_arguments)]
    async fn complete_admin_sign_request_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        req_id: &str,
        body: &[u8],
        authorization_header: &str,
        raw_x_nostr_auth: Option<&str>,
        trace_id: &str,
    ) -> Result<CompleteAdminSignRequestWireResponse, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let origin_header = format!("https://{host}");
        let path = format!("/api/v1/admin/classroom/sign-requests/{req_id}/complete");
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(6);
        headers.push(("Content-Type", "application/json"));
        headers.push(("Accept", "application/json"));
        headers.push(("Origin", &origin_header));
        headers.push(("Sec-Fetch-Site", "same-origin"));
        headers.push(("Authorization", authorization_header));
        if let Some(raw_json) = raw_x_nostr_auth {
            headers.push(("X-Nostr-Auth", raw_json));
        }
        let resp = send_http11_request_over_stream(
            &mut tls,
            "POST",
            host,
            &path,
            &headers,
            body,
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        if matches!(resp.status, 200 | 201) {
            let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
                let media = ct.split(';').next().unwrap_or("").trim();
                media.eq_ignore_ascii_case("application/json")
            });
            if !ct_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("complete admin sign request 2xx Content-Type must be application/json"));
            }
        }
        parse_complete_admin_sign_request_http_response(resp.status, &resp.body, req_id, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    #[allow(clippy::too_many_arguments)]
    async fn submit_townsquare_report_signal_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        body: &[u8],
        authorization_header: &str,
        raw_x_nostr_auth: Option<&str>,
        trace_id: &str,
    ) -> Result<TownsquareReportSignalWireResponse, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let origin_header = format!("https://{host}");
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(6);
        headers.push(("Content-Type", "application/json"));
        headers.push(("Accept", "application/json"));
        headers.push(("Origin", &origin_header));
        headers.push(("Sec-Fetch-Site", "same-origin"));
        headers.push(("Authorization", authorization_header));
        if let Some(raw_json) = raw_x_nostr_auth {
            headers.push(("X-Nostr-Auth", raw_json));
        }
        let resp = send_http11_request_over_stream(
            &mut tls,
            "POST",
            host,
            "/api/v1/townsquare/report-signal",
            &headers,
            body,
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        if matches!(resp.status, 200 | 201) {
            let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
                let media = ct.split(';').next().unwrap_or("").trim();
                media.eq_ignore_ascii_case("application/json")
            });
            if !ct_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "townsquare report signal 2xx Content-Type must be application/json",
                ));
            }
        }
        parse_townsquare_report_signal_http_response(resp.status, &resp.body, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    async fn fetch_pending_governance_sign_requests_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        authorization_header: &str,
        raw_x_nostr_auth: Option<&str>,
        trace_id: &str,
    ) -> Result<PendingGovernanceSignRequestsWireResponse, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let origin_header = format!("https://{host}");
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(5);
        headers.push(("Accept", "application/json"));
        headers.push(("Origin", &origin_header));
        headers.push(("Sec-Fetch-Site", "same-origin"));
        headers.push(("Authorization", authorization_header));
        if let Some(raw_json) = raw_x_nostr_auth {
            headers.push(("X-Nostr-Auth", raw_json));
        }
        let resp = send_http11_request_over_stream(
            &mut tls,
            "GET",
            host,
            "/api/v1/admin/governance/sign-requests/pending",
            &headers,
            &[],
            ADMIN_SIGN_REQUESTS_PENDING_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        if resp.status == 200 {
            let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
                let media = ct.split(';').next().unwrap_or("").trim();
                media.eq_ignore_ascii_case("application/json")
            });
            if !ct_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "pending governance sign requests 200 Content-Type must be application/json",
                ));
            }
        }
        parse_pending_governance_sign_requests_http_response(resp.status, &resp.body, trace_id)
    }

    #[cfg(feature = "live-relay-tls")]
    #[allow(clippy::too_many_arguments)]
    async fn complete_governance_sign_request_pinned_addr(
        &self,
        pinned_addr: SocketAddr,
        host: &str,
        req_id: &str,
        body: &[u8],
        authorization_header: &str,
        raw_x_nostr_auth: Option<&str>,
        trace_id: &str,
    ) -> Result<CompleteGovernanceSignRequestWireResponse, DomainError> {
        let mut tls = self.connect_tls_pinned(pinned_addr, host, trace_id).await?;
        let origin_header = format!("https://{host}");
        let path = format!("/api/v1/admin/governance/sign-requests/{req_id}/complete");
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(6);
        headers.push(("Content-Type", "application/json"));
        headers.push(("Accept", "application/json"));
        headers.push(("Origin", &origin_header));
        headers.push(("Sec-Fetch-Site", "same-origin"));
        headers.push(("Authorization", authorization_header));
        if let Some(raw_json) = raw_x_nostr_auth {
            headers.push(("X-Nostr-Auth", raw_json));
        }
        let resp = send_http11_request_over_stream(
            &mut tls,
            "POST",
            host,
            &path,
            &headers,
            body,
            JSON_API_MAX_BODY_BYTES,
            ErrorCode::RelayFailClosedMisconfigured,
            ErrorCode::RelayFailClosedMisconfigured,
            trace_id,
        )
        .await?;
        if matches!(resp.status, 200 | 201) {
            let ct_ok = resp.content_type.as_deref().is_some_and(|ct| {
                let media = ct.split(';').next().unwrap_or("").trim();
                media.eq_ignore_ascii_case("application/json")
            });
            if !ct_ok {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail(
                    "complete governance sign request 2xx Content-Type must be application/json",
                ));
            }
        }
        parse_complete_governance_sign_request_http_response(
            resp.status,
            &resp.body,
            req_id,
            trace_id,
        )
    }
}

fn validate_merchant_claim_submit_args<'a>(
    relay_wss_url: &str,
    request_json: &str,
    nip98_auth_json: &'a str,
    trace_id: &str,
) -> Result<(String, String, Option<&'a str>), DomainError> {
    let (_canonical_wss, host) = validate_relay_origin_for_https(relay_wss_url, trace_id)?;
    let bytes = request_json.as_bytes();
    if bytes.is_empty() || bytes.len() > MERCHANT_CLAIM_MAX_REQUEST_BYTES {
        return Err(DomainError::new(
            ErrorCode::ProfileMetadataInvalid,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("merchant claim request body must be within 1..=4096 bytes"));
    }
    let val: Value = serde_json::from_slice(bytes).map_err(|_| {
        DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
            .with_detail("merchant claim request body must be valid JSON")
    })?;
    if !val.is_object() {
        return Err(DomainError::new(
            ErrorCode::ProfileMetadataInvalid,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("merchant claim request body must be a JSON object"));
    }
    let (auth_hdr, raw_opt) = build_nip98_authorization_headers(nip98_auth_json, trace_id)?;
    Ok((host, auth_hdr, raw_opt))
}

struct ValidatedCompleteSignArgs<'a> {
    host: String,
    clean_req_id: &'a str,
    request_body: Zeroizing<String>,
    authorization_header: String,
    raw_x_nostr_auth: Option<&'a str>,
}

fn validate_complete_admin_sign_request_args<'a>(
    relay_wss_url: &str,
    req_id: &'a str,
    signed_event_json: &str,
    nip98_auth_json: &'a str,
    trace_id: &str,
) -> Result<ValidatedCompleteSignArgs<'a>, DomainError> {
    let (_canonical_wss, host) = validate_relay_origin_for_https(relay_wss_url, trace_id)?;
    let clean_req_id = req_id.trim();
    if !is_valid_admin_sign_request_id(clean_req_id) {
        return Err(DomainError::new(
            ErrorCode::AdmissionInviteMalformed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admin sign request req_id must match srq_<24lowerhex>"));
    }
    let request_body = Zeroizing::new(build_complete_admin_sign_request_body(signed_event_json));
    if request_body.is_empty() || request_body.len() > CLASSROOM_ADMIN_MAX_BODY_BYTES {
        return Err(DomainError::new(
            ErrorCode::ClassroomRawHtmlRejected,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("signed Classroom event payload exceeded 64 KiB cap"));
    }
    let val: Value = serde_json::from_str(&request_body).map_err(|_| {
        DomainError::new(
            ErrorCode::ClassroomRawHtmlRejected,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("signed Classroom event payload must be valid JSON")
    })?;
    if !val.get("signed_event").is_some_and(Value::is_object) {
        return Err(DomainError::new(
            ErrorCode::ClassroomRawHtmlRejected,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("complete admin sign request payload must wrap signed_event object"));
    }
    let (authorization_header, raw_x_nostr_auth) =
        build_nip98_authorization_headers(nip98_auth_json, trace_id)?;
    Ok(ValidatedCompleteSignArgs {
        host,
        clean_req_id,
        request_body,
        authorization_header,
        raw_x_nostr_auth,
    })
}

struct ValidatedReportSignalArgs<'a> {
    host: String,
    request_body: String,
    authorization_header: String,
    raw_x_nostr_auth: Option<&'a str>,
}

fn validate_townsquare_report_signal_args<'a>(
    relay_wss_url: &str,
    target_event_id: &str,
    category: &str,
    nip98_auth_json: &'a str,
    trace_id: &str,
) -> Result<ValidatedReportSignalArgs<'a>, DomainError> {
    let (_canonical_wss, host) = validate_relay_origin_for_https(relay_wss_url, trace_id)?;
    let clean_target = target_event_id.trim().to_ascii_lowercase();
    if !is_canonical_hex64(&clean_target) {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("townsquare report signal target_event_id must be 64-lower-hex"),
        );
    }
    let clean_cat = category.trim().to_ascii_lowercase();
    if !is_valid_townsquare_report_signal_category(&clean_cat) {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail(
                    "townsquare report signal category must be spam, scam, harassment, illegal, or off_topic",
                ),
        );
    }
    let request_body = build_townsquare_report_signal_request_body(&clean_target, &clean_cat);
    if request_body.is_empty() || request_body.len() > TOWNSQUARE_REPORT_SIGNAL_MAX_REQUEST_BYTES {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("townsquare report signal request body exceeded 4 KiB cap"),
        );
    }
    let (authorization_header, raw_x_nostr_auth) =
        build_nip98_authorization_headers(nip98_auth_json, trace_id)?;
    Ok(ValidatedReportSignalArgs {
        host,
        request_body,
        authorization_header,
        raw_x_nostr_auth,
    })
}

fn validate_complete_governance_sign_request_args<'a>(
    relay_wss_url: &str,
    req_id: &'a str,
    signed_event_json: &str,
    nip98_auth_json: &'a str,
    trace_id: &str,
) -> Result<ValidatedCompleteSignArgs<'a>, DomainError> {
    let (_canonical_wss, host) = validate_relay_origin_for_https(relay_wss_url, trace_id)?;
    let clean_req_id = req_id.trim();
    if !is_valid_governance_sign_request_id(clean_req_id) {
        return Err(DomainError::new(
            ErrorCode::AdmissionInviteMalformed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("governance sign request req_id must match gsq_<24lowerhex>"));
    }
    let request_body = Zeroizing::new(build_complete_admin_sign_request_body(signed_event_json));
    if request_body.is_empty() || request_body.len() > GOVERNANCE_ADMIN_MAX_BODY_BYTES {
        return Err(DomainError::new(
            ErrorCode::ClassroomRawHtmlRejected,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("signed Governance event payload exceeded 16 KiB cap"));
    }
    let val: Value = serde_json::from_str(&request_body).map_err(|_| {
        DomainError::new(
            ErrorCode::ClassroomRawHtmlRejected,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("signed Governance event payload must be valid JSON")
    })?;
    if !val.get("signed_event").is_some_and(Value::is_object) {
        return Err(DomainError::new(
            ErrorCode::ClassroomRawHtmlRejected,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("complete governance sign request payload must wrap signed_event object"));
    }
    let (authorization_header, raw_x_nostr_auth) =
        build_nip98_authorization_headers(nip98_auth_json, trace_id)?;
    Ok(ValidatedCompleteSignArgs {
        host,
        clean_req_id,
        request_body,
        authorization_header,
        raw_x_nostr_auth,
    })
}

fn validate_admin_qr_resolve_args<'a>(
    relay_wss_url: &str,
    code: &str,
    nip98_auth_json: &'a str,
    trace_id: &str,
) -> Result<(String, String, String, Option<&'a str>), DomainError> {
    let (_canonical_wss, host) = validate_relay_origin_for_https(relay_wss_url, trace_id)?;
    let trimmed = code.trim();
    let normalized = if trimmed.starts_with("qch_") {
        if !is_valid_admin_qr_challenge_id(trimmed) {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("invalid admin login challenge_id format"));
        }
        trimmed.to_string()
    } else {
        let sc: String = trimmed
            .chars()
            .filter(|c| !matches!(c, '-' | ' '))
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if sc.len() != 8 || !sc.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteMalformed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("admin login pairing code must be 8 alphanumeric characters"));
        }
        sc
    };
    let (auth_hdr, raw_opt) = build_nip98_authorization_headers(nip98_auth_json, trace_id)?;
    Ok((host, normalized, auth_hdr, raw_opt))
}

fn validate_admin_qr_approve_args<'a>(
    relay_wss_url: &str,
    challenge_id: &'a str,
    sas_code: &'a str,
    nip98_auth_json: &'a str,
    trace_id: &str,
) -> Result<(String, &'a str, &'a str, String, Option<&'a str>), DomainError> {
    let (_canonical_wss, host) = validate_relay_origin_for_https(relay_wss_url, trace_id)?;
    let clean_challenge = challenge_id.trim();
    let clean_sas = sas_code.trim();
    if !is_valid_admin_qr_challenge_id(clean_challenge) {
        return Err(DomainError::new(
            ErrorCode::AdmissionInviteMalformed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("invalid admin login challenge_id format"));
    }
    if !is_valid_admin_qr_sas_code(clean_sas) {
        return Err(DomainError::new(
            ErrorCode::AdmissionInviteMalformed,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("admin login SAS code must be exactly 4 digits"));
    }
    let (auth_hdr, raw_opt) = build_nip98_authorization_headers(nip98_auth_json, trace_id)?;
    Ok((host, clean_challenge, clean_sas, auth_hdr, raw_opt))
}

fn validate_platform_nip05_put_args<'a>(
    platform_domain: &str,
    slot: &str,
    handle: &'a str,
    nip98_auth_header: &str,
    trace_id: &str,
) -> Result<(String, &'a str), DomainError> {
    let host = validate_platform_nip05_domain(platform_domain, trace_id)?;
    if !matches!(slot, "personal" | "shop") {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("platform NIP-05 slot must be strictly 'personal' or 'shop'"),
        );
    }
    if handle.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("handle contains forbidden control characters"),
        );
    }
    let trimmed_handle = handle.trim();
    if trimmed_handle.is_empty() || trimmed_handle.len() > 64 {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("handle must be 1..=64 printable bytes"),
        );
    }
    validate_http_header_value_strict(
        nip98_auth_header,
        ErrorCode::RelayAuthChallengeFailed,
        trace_id,
    )?;
    Ok((host, trimmed_handle))
}

fn validate_platform_nip05_delete_args(
    platform_domain: &str,
    slot: &str,
    nip98_auth_header: &str,
    trace_id: &str,
) -> Result<String, DomainError> {
    let host = validate_platform_nip05_domain(platform_domain, trace_id)?;
    if !matches!(slot, "personal" | "shop") {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("platform NIP-05 slot must be strictly 'personal' or 'shop'"),
        );
    }
    validate_http_header_value_strict(
        nip98_auth_header,
        ErrorCode::RelayAuthChallengeFailed,
        trace_id,
    )?;
    Ok(host)
}

fn validate_handle_put_args<'a>(
    relay_wss_url: &str,
    slot: &str,
    handle: &'a str,
    status: &str,
    nip98_auth_header: &str,
    trace_id: &str,
) -> Result<(String, &'a str), DomainError> {
    let (_canonical_wss, host) = validate_relay_origin_for_https(relay_wss_url, trace_id)?;
    if !matches!(slot, "personal" | "shop") {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("handle PUT slot must be strictly 'personal' or 'shop'"),
        );
    }
    if !matches!(status, "reserved_pending_backup" | "active") {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("handle PUT status must be 'reserved_pending_backup' or 'active'"),
        );
    }
    if handle.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("handle contains forbidden control characters"),
        );
    }
    let trimmed_handle = handle.trim();
    if trimmed_handle.is_empty() || trimmed_handle.len() > 64 {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("handle must be 1..=64 printable characters"),
        );
    }
    validate_http_header_value_strict(
        nip98_auth_header,
        ErrorCode::RelayAuthChallengeFailed,
        trace_id,
    )?;
    Ok((host, trimmed_handle))
}

fn validate_blossom_fetch_args(
    blossom_origin: &str,
    sha256: &str,
    storage_class: MediaClass,
    x_nostr_auth_json: Option<&str>,
    trace_id: &str,
) -> Result<String, DomainError> {
    let host =
        validate_blossom_origin_for_https(blossom_origin, ErrorCode::BlossomSsrfBlocked, trace_id)?;
    if !is_canonical_hex64(sha256) {
        return Err(
            DomainError::new(ErrorCode::BlossomHashMismatch, MODULE_BOUNDARY, trace_id)
                .with_detail("Blossom sha256 must be canonical 64-char lowercase hex"),
        );
    }
    match storage_class {
        MediaClass::ClassB1 => {
            let Some(auth) = x_nostr_auth_json else {
                return Err(DomainError::new(
                    ErrorCode::RelayAuthChallengeFailed,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("Class B-1 Blossom download requires X-Nostr-Auth"));
            };
            validate_http_header_value_strict(
                auth,
                ErrorCode::RelayAuthChallengeFailed,
                trace_id,
            )?;
        }
        MediaClass::ClassA => {
            if let Some(auth) = x_nostr_auth_json {
                validate_http_header_value_strict(
                    auth,
                    ErrorCode::RelayAuthChallengeFailed,
                    trace_id,
                )?;
            }
        }
        MediaClass::ClassB2 => {
            return Err(
                DomainError::new(ErrorCode::BlossomMimeRejected, MODULE_BOUNDARY, trace_id)
                    .with_detail("Class B-2 is not permitted on plaintext Blossom image download"),
            );
        }
    }
    Ok(host)
}

#[cfg(feature = "live-relay-tls")]
async fn resolve_host_ips(
    fqdn: &str,
    port: u16,
    trace_id: &str,
) -> Result<Vec<IpAddr>, DomainError> {
    let addrs = tokio::net::lookup_host((fqdn, port)).await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("DNS resolution failed")
    })?;
    Ok(addrs.map(|sa| sa.ip()).collect())
}

#[cfg(feature = "live-relay-tls")]
struct RawHttp11Response {
    status: u16,
    content_type: Option<String>,
    location: Option<String>,
    body: Vec<u8>,
}

#[cfg(feature = "live-relay-tls")]
#[allow(clippy::too_many_arguments)]
async fn send_http11_request_over_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    host_header: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    max_response_bytes: usize,
    ssrf_err_code: ErrorCode,
    overflow_err_code: ErrorCode,
    trace_id: &str,
) -> Result<RawHttp11Response, DomainError> {
    send_http11_request_over_stream_inner(
        stream,
        method,
        host_header,
        path,
        extra_headers,
        body,
        max_response_bytes,
        ssrf_err_code,
        overflow_err_code,
        false,
        trace_id,
    )
    .await
}

#[cfg(feature = "live-relay-tls")]
#[allow(clippy::too_many_arguments)]
async fn send_http11_request_over_stream_with_redirect_capture<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    host_header: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    max_response_bytes: usize,
    ssrf_err_code: ErrorCode,
    overflow_err_code: ErrorCode,
    trace_id: &str,
) -> Result<RawHttp11Response, DomainError> {
    send_http11_request_over_stream_inner(
        stream,
        method,
        host_header,
        path,
        extra_headers,
        body,
        max_response_bytes,
        ssrf_err_code,
        overflow_err_code,
        true,
        trace_id,
    )
    .await
}

#[cfg(feature = "live-relay-tls")]
#[allow(clippy::too_many_arguments)]
async fn send_http11_request_over_stream_inner<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    host_header: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    max_response_bytes: usize,
    ssrf_err_code: ErrorCode,
    overflow_err_code: ErrorCode,
    allow_redirect_capture: bool,
    trace_id: &str,
) -> Result<RawHttp11Response, DomainError> {
    validate_http_header_value_strict(host_header, ssrf_err_code, trace_id)?;
    validate_http_header_value_strict(path, ssrf_err_code, trace_id)?;
    for (name, val) in extra_headers {
        validate_http_header_value_strict(name, ssrf_err_code, trace_id)?;
        validate_http_header_value_strict(val, ErrorCode::RelayAuthChallengeFailed, trace_id)?;
    }

    let mut req_head = Zeroizing::new(format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
    ));
    for (name, val) in extra_headers {
        req_head.push_str(name);
        req_head.push_str(": ");
        req_head.push_str(val);
        req_head.push_str("\r\n");
    }
    if !body.is_empty() || method == "POST" || method == "PUT" {
        req_head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req_head.push_str("\r\n");

    stream.write_all(req_head.as_bytes()).await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed writing HTTP/1.1 request headers")
    })?;
    if !body.is_empty() {
        stream.write_all(body).await.map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed writing HTTP/1.1 request body")
        })?;
    }
    stream.flush().await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed flushing HTTP/1.1 request")
    })?;

    // Bounded header block read (`<= 16 KiB`)
    let mut raw_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(&raw_buf) {
            if pos > HTTP_MAX_HEADER_BUF_BYTES {
                return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                    .with_detail("HTTP response headers exceeded 16 KiB buffer cap"));
            }
            break pos;
        }
        if raw_buf.len() >= HTTP_MAX_HEADER_BUF_BYTES {
            return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                .with_detail("HTTP response headers exceeded 16 KiB buffer cap"));
        }
        let n = stream.read(&mut tmp).await.map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed reading HTTP response headers")
        })?;
        if n == 0 {
            return Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("server closed connection before sending HTTP headers"),
            );
        }
        raw_buf.extend_from_slice(&tmp[..n]);
    };

    let mut header_slots = [httparse::EMPTY_HEADER; HTTP_MAX_RESPONSE_HEADERS];
    let mut parsed = httparse::Response::new(&mut header_slots);
    let (http_minor, status) = match parsed.parse(&raw_buf[..header_end]) {
        Ok(httparse::Status::Complete(n)) if n == header_end => {
            let code = parsed.code.ok_or_else(|| {
                DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                    .with_detail("HTTP response missing status code")
            })?;
            (parsed.version, code)
        }
        _ => {
            return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                .with_detail("HTTP response headers malformed or exceeded 64 headers"));
        }
    };

    // Enforce `max_redirects = 0` strictly BEFORE reading any body unless the caller explicitly
    // opted into bounded redirect-Location capture (`fetch_external_avatar_loop`, `max_redirects = 2`).
    let is_supported_redirect = matches!(status, 301 | 302 | 303 | 307 | 308);
    if (300..400).contains(&status) && !(allow_redirect_capture && is_supported_redirect) {
        return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
            .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
    }

    if allow_redirect_capture && is_supported_redirect {
        let mut location: Option<String> = None;
        for hdr in parsed.headers.iter() {
            if hdr.name.eq_ignore_ascii_case("location") {
                if location.is_some() {
                    return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                        .with_detail("duplicate Location header rejected"));
                }
                let loc = std::str::from_utf8(hdr.value)
                    .map_err(|_| {
                        DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                            .with_detail("non-UTF-8 Location header rejected")
                    })?
                    .trim();
                if loc.is_empty() {
                    return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                        .with_detail("empty Location header rejected"));
                }
                location = Some(loc.to_string());
            }
        }
        let Some(location_val) = location else {
            return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                .with_detail("redirect response missing Location header"));
        };
        return Ok(RawHttp11Response {
            status,
            content_type: None,
            location: Some(location_val),
            body: Vec::new(),
        });
    }

    let mut content_type: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    for hdr in parsed.headers.iter() {
        if hdr.name.eq_ignore_ascii_case("content-type") {
            if content_type.is_some() {
                return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                    .with_detail("duplicate Content-Type header rejected"));
            }
            content_type = std::str::from_utf8(hdr.value).ok().map(ToString::to_string);
        } else if hdr.name.eq_ignore_ascii_case("content-encoding") && allow_redirect_capture {
            let ce = std::str::from_utf8(hdr.value).unwrap_or("").trim();
            if !ce.is_empty() && !ce.eq_ignore_ascii_case("identity") {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("unsupported Content-Encoding on external avatar image response"));
            }
        } else if hdr.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                    .with_detail("duplicate Content-Length header rejected"));
            }
            let cl_str = std::str::from_utf8(hdr.value).unwrap_or("").trim();
            if cl_str.is_empty() || !cl_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                    .with_detail("malformed Content-Length header"));
            }
            let parsed_cl = cl_str.parse::<usize>().map_err(|_| {
                DomainError::new(overflow_err_code, MODULE_BOUNDARY, trace_id)
                    .with_detail("Content-Length overflow")
            })?;
            if parsed_cl > max_response_bytes {
                return Err(
                    DomainError::new(overflow_err_code, MODULE_BOUNDARY, trace_id)
                        .with_detail("HTTP response Content-Length exceeded maximum cap"),
                );
            }
            content_length = Some(parsed_cl);
        } else if hdr.name.eq_ignore_ascii_case("transfer-encoding") {
            if http_minor != Some(1) {
                return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                    .with_detail("Transfer-Encoding rejected on non-HTTP/1.1 response"));
            }
            let te_str = std::str::from_utf8(hdr.value).unwrap_or("").trim();
            if is_chunked || !te_str.eq_ignore_ascii_case("chunked") {
                return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                    .with_detail("unsupported or duplicate Transfer-Encoding header"));
            }
            is_chunked = true;
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
            .with_detail("conflicting Transfer-Encoding and Content-Length headers rejected"));
    }

    let initial_body = &raw_buf[header_end..];
    let resp_body = if is_chunked {
        read_chunked_body_bounded(
            stream,
            initial_body,
            max_response_bytes,
            ssrf_err_code,
            overflow_err_code,
            trace_id,
        )
        .await?
    } else if let Some(expected_len) = content_length {
        read_fixed_body_bounded(stream, initial_body, expected_len, ssrf_err_code, trace_id).await?
    } else {
        read_eof_body_bounded(
            stream,
            initial_body,
            max_response_bytes,
            overflow_err_code,
            trace_id,
        )
        .await?
    };

    Ok(RawHttp11Response {
        status,
        content_type,
        location: None,
        body: resp_body,
    })
}

#[cfg(feature = "live-relay-tls")]
async fn fetch_external_avatar_loop<R, RFut, D, DFut, S>(
    initial_url: &str,
    blocked_hosts: &[String],
    timeout: Duration,
    trace_id: &str,
    mut resolve_ips: R,
    mut dial_pinned: D,
) -> Result<ExternalAvatarFetchResult, DomainError>
where
    R: FnMut(String) -> RFut,
    RFut: std::future::Future<Output = Result<Vec<IpAddr>, DomainError>>,
    D: FnMut(SocketAddr, String) -> DFut,
    DFut: std::future::Future<Output = Result<S, DomainError>>,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let initial = validate_external_avatar_https_url(initial_url, blocked_hosts, trace_id)?;
    let fut = async move {
        let mut current = initial;
        for hop in 0..=EXTERNAL_AVATAR_MAX_REDIRECTS {
            let ips = resolve_ips(current.fqdn.clone()).await?;
            let pinned_addr = select_pinned_https_dial_addr(
                &current.fqdn,
                &ips,
                ErrorCode::BlossomSsrfBlocked,
                trace_id,
            )?;
            let mut stream = dial_pinned(pinned_addr, current.fqdn.clone()).await?;
            let resp = send_http11_request_over_stream_with_redirect_capture(
                &mut stream,
                "GET",
                &current.fqdn,
                &current.path_and_query,
                &[
                    ("User-Agent", EXTERNAL_AVATAR_USER_AGENT),
                    ("Accept", "image/jpeg, image/png, image/webp"),
                ],
                &[],
                EXTERNAL_AVATAR_MAX_BYTES,
                ErrorCode::BlossomSsrfBlocked,
                ErrorCode::BlossomQuotaExceeded,
                trace_id,
            )
            .await?;

            if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                if hop >= EXTERNAL_AVATAR_MAX_REDIRECTS {
                    return Err(DomainError::new(
                        ErrorCode::BlossomSsrfBlocked,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("external avatar exceeded maximum 2 HTTP redirects"));
                }
                let loc = resp.location.as_deref().ok_or_else(|| {
                    DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                        .with_detail("external avatar redirect missing Location header")
                })?;
                current = resolve_external_avatar_redirect_location(
                    &current,
                    loc,
                    blocked_hosts,
                    trace_id,
                )?;
                continue;
            }

            if resp.status != 200 {
                return Err(
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("external avatar host returned non-200 HTTP status"),
                );
            }
            if resp.body.is_empty() {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("external avatar response body is empty"));
            }
            if resp.body.len() > EXTERNAL_AVATAR_MAX_BYTES {
                return Err(DomainError::new(
                    ErrorCode::BlossomQuotaExceeded,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("external avatar response exceeded 2 MiB cap"));
            }
            let magic_mime = detect_image_magic_mime(&resp.body, trace_id)?;
            return Ok(ExternalAvatarFetchResult {
                mime: magic_mime.to_string(),
                bytes: resp.body,
            });
        }

        Err(
            DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("external avatar exceeded maximum 2 HTTP redirects"),
        )
    };

    tokio::time::timeout(timeout, fut).await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("external avatar HTTPS fetch exceeded 10s deadline")
    })?
}

#[cfg(feature = "live-relay-tls")]
fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

#[cfg(feature = "live-relay-tls")]
fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

#[cfg(feature = "live-relay-tls")]
async fn read_fixed_body_bounded<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8],
    expected_len: usize,
    ssrf_err_code: ErrorCode,
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    if initial.len() > expected_len {
        return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
            .with_detail("HTTP server sent bytes exceeding Content-Length"));
    }
    let mut out = Vec::with_capacity(expected_len.min(64 * 1024));
    out.extend_from_slice(initial);
    let mut tmp = [0u8; 8192];
    while out.len() < expected_len {
        let remaining = expected_len - out.len();
        let to_read = remaining.min(tmp.len());
        let n = stream.read(&mut tmp[..to_read]).await.map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed reading HTTP response body")
        })?;
        if n == 0 {
            return Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("HTTP response body truncated before Content-Length"),
            );
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

#[cfg(feature = "live-relay-tls")]
async fn read_eof_body_bounded<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8],
    max_bytes: usize,
    overflow_err_code: ErrorCode,
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    if initial.len() > max_bytes {
        return Err(
            DomainError::new(overflow_err_code, MODULE_BOUNDARY, trace_id)
                .with_detail("HTTP response body exceeded streaming size cap"),
        );
    }
    let mut out = Vec::with_capacity(initial.len().min(64 * 1024));
    out.extend_from_slice(initial);
    let mut tmp = [0u8; 8192];
    loop {
        let n = stream.read(&mut tmp).await.map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed reading HTTP response body")
        })?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(
                DomainError::new(overflow_err_code, MODULE_BOUNDARY, trace_id)
                    .with_detail("HTTP response body exceeded streaming size cap"),
            );
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

#[cfg(feature = "live-relay-tls")]
async fn read_chunked_body_bounded<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8],
    max_bytes: usize,
    ssrf_err_code: ErrorCode,
    overflow_err_code: ErrorCode,
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    let mut pending = initial.to_vec();
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];

    loop {
        let line_end = loop {
            if let Some(pos) = find_crlf(&pending) {
                if pos > MAX_CHUNK_HEADER_LINE_BYTES {
                    return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                        .with_detail("malformed oversized HTTP chunk header line"));
                }
                break pos;
            }
            if pending.len() > MAX_CHUNK_HEADER_LINE_BYTES {
                return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                    .with_detail("malformed oversized HTTP chunk header line"));
            }
            let n = stream.read(&mut tmp).await.map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed reading chunked HTTP body")
            })?;
            if n == 0 {
                return Err(
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("unexpected EOF inside chunked HTTP response"),
                );
            }
            pending.extend_from_slice(&tmp[..n]);
        };

        let raw_line = std::str::from_utf8(&pending[..line_end]).map_err(|_| {
            DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                .with_detail("non-UTF8 HTTP chunk size line")
        })?;
        if !raw_line.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid control byte in HTTP chunk size line"));
        }
        let size_str = match raw_line.split_once(';') {
            Some((size_part, ext_part)) => {
                if ext_part.is_empty() {
                    return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                        .with_detail("malformed empty HTTP chunk extension"));
                }
                size_part
            }
            None => raw_line,
        };
        if size_str.is_empty()
            || size_str.len() > 8
            || !size_str.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid HTTP chunk size line"));
        }
        let chunk_len = usize::from_str_radix(size_str, 16).map_err(|_| {
            DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid HTTP chunk size hex")
        })?;
        pending.drain(..line_end + 2);

        if chunk_len == 0 {
            while pending.len() < 2 {
                let n = stream.read(&mut tmp).await.map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("failed reading final chunk terminator")
                })?;
                if n == 0 {
                    break;
                }
                pending.extend_from_slice(&tmp[..n]);
                if pending.len() > 1024 {
                    return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                        .with_detail("oversized chunk trailer rejected"));
                }
            }
            if pending.len() < 2 || &pending[..2] != b"\r\n" {
                return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                    .with_detail("malformed final chunk terminator"));
            }
            return Ok(out);
        }

        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(
                DomainError::new(overflow_err_code, MODULE_BOUNDARY, trace_id)
                    .with_detail("chunked HTTP response body exceeded maximum cap"),
            );
        }

        let needed = chunk_len + 2;
        while pending.len() < needed {
            let n = stream.read(&mut tmp).await.map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed reading chunked HTTP payload")
            })?;
            if n == 0 {
                return Err(
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("truncated chunked HTTP payload"),
                );
            }
            pending.extend_from_slice(&tmp[..n]);
        }
        if &pending[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
                .with_detail("missing CRLF after HTTP chunk payload"));
        }
        out.extend_from_slice(&pending[..chunk_len]);
        pending.drain(..needed);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn neg_m22_01_ssrf_url_and_dns_rebind_ip_pinning_fail_closed_offline() {
        let client = PinnedRelayHttpsClient::new().unwrap();

        // Plaintext http://, ws://, non-443 port, IP literal, .localhost, .onion, userinfo -> blocked!
        for bad_relay in [
            "http://relay.test.example",
            "https://relay.test.example:8443",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://relay.localhost",
            "https://relay.onion",
            "https://user@relay.test.example",
            "https://relay.test.example/admin",
            "https://relay.test.example?x=1",
        ] {
            let err = client
                .fetch_nip11_preview_with_resolved_ips(
                    bad_relay,
                    &["93.184.216.34".parse().unwrap()],
                    "t-bad-relay",
                )
                .await
                .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::RelayFailClosedMisconfigured,
                "expected RelayFailClosedMisconfigured for {bad_relay:?}, got {err:?}"
            );
        }

        // DNS rebinding to RFC 1918 / loopback / metadata / ULA / mixed RRset -> blocked fail-closed!
        for bad_ip_set in [
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()],
            vec!["169.254.169.254".parse::<IpAddr>().unwrap()],
            vec!["10.0.0.1".parse::<IpAddr>().unwrap()],
            vec!["fc00::1".parse::<IpAddr>().unwrap()],
            vec![
                "93.184.216.34".parse::<IpAddr>().unwrap(),
                "10.0.0.1".parse::<IpAddr>().unwrap(),
            ],
            vec![],
        ] {
            let err_nip11 = client
                .fetch_nip11_preview_with_resolved_ips(
                    "wss://relay.test.example",
                    &bad_ip_set,
                    "t-rebind-nip11",
                )
                .await
                .unwrap_err();
            assert_eq!(err_nip11.code, ErrorCode::RelayFailClosedMisconfigured);

            let err_blossom = client
                .fetch_blossom_bytes_with_resolved_ips(
                    "https://media.test.example",
                    &bad_ip_set,
                    &"a".repeat(64),
                    MediaClass::ClassA,
                    None,
                    "t-rebind-blossom",
                )
                .await
                .unwrap_err();
            assert_eq!(err_blossom.code, ErrorCode::BlossomSsrfBlocked);
        }
    }

    #[test]
    fn header_crlf_nul_ctl_injection_and_magic_bytes_fail_closed() {
        for bad_hdr in [
            "",
            "abc\r\nX-Injected: 1",
            "abc\nEvil: 1",
            "abc\0def",
            "abc\x1fdef",
            "abc\u{00E9}",
        ] {
            assert_eq!(
                validate_http_header_value_strict(
                    bad_hdr,
                    ErrorCode::RelayAuthChallengeFailed,
                    "t-hdr"
                )
                .unwrap_err()
                .code,
                ErrorCode::RelayAuthChallengeFailed
            );
        }
        assert!(validate_http_header_value_strict(
            r#"{"id":"abc","kind":27235}"#,
            ErrorCode::RelayAuthChallengeFailed,
            "t-hdr-ok"
        )
        .is_ok());

        assert_eq!(
            detect_image_magic_mime(b"\xFF\xD8\xFF\xE0", "t-jpg").unwrap(),
            "image/jpeg"
        );
        assert_eq!(
            detect_image_magic_mime(b"\x89PNG\r\n\x1a\nxxxx", "t-png").unwrap(),
            "image/png"
        );
        assert_eq!(
            detect_image_magic_mime(b"RIFF\x12\x00\x00\x00WEBP", "t-webp").unwrap(),
            "image/webp"
        );
        assert_eq!(
            detect_image_magic_mime(b"<html>not-an-image</html>", "t-bad-magic")
                .unwrap_err()
                .code,
            ErrorCode::BlossomMimeRejected
        );
    }

    #[test]
    fn nip11_p2p_listing_expiry_days_defaults_validates_and_rejects_out_of_bounds() {
        let base_nip11 = |extra_field: &str| -> String {
            format!(
                r#"{{
                    "supported_nips": [1,9,10,11,17,22,23,25,29,40,42,43,44,50,51,52,56,57,58,59,65,70,78,86,92,98,99],
                    "limitation": {{ "auth_required": true, "restricted_writes": true }},
                    "circular_economy_profile": {{
                        "version": "1.0",
                        "relay_auth_mode": "closed_nip42_req_event",
                        "nip42_max_skew_seconds": 300,
                        "admission_modes": ["invite_qr"],
                        "blossom_url": "https://media.community.example",
                        "blossom_private_class": "hybrid_b1_b2",
                        "steward_report_delivery": "multi_steward_fanout_nip59",
                        "directory_card": {{
                            "name": "Community Hub",
                            "welcome_summary": "Closed circular economy.",
                            "approx_member_count": 100,
                            "verified_merchant_count": 10,
                            "supported_languages": ["en"],
                            "local_currency": "KES",
                            "public_classroom_preview_refs": []
                        }},
                        "board_policy_summary": {{
                            "merchant_max_active_discounts": 3,
                            "merchant_broadcast_max_per_24h": 1,
                            "merchant_discount_max_expiry_seconds": 2592000
                        }}{extra_field}
                    }}
                }}"#
            )
        };

        // Absent -> defaults to 30
        let d_default = parse_and_validate_nip11_response(
            "relay.community.example",
            base_nip11("").as_bytes(),
            "t-exp-def",
        )
        .unwrap();
        assert_eq!(d_default.p2p_listing_expiry_days, 30);

        // Explicit valid values (1, 14, 365) pass
        for valid_days in [1u32, 14, 365] {
            let doc = parse_and_validate_nip11_response(
                "relay.community.example",
                base_nip11(&format!(r#", "p2p_listing_expiry_days": {valid_days}"#)).as_bytes(),
                "t-exp-ok",
            )
            .unwrap();
            assert_eq!(doc.p2p_listing_expiry_days, valid_days);
        }

        // Out-of-bounds or wrong type fail closed with RelayNip11NonCompliant
        for bad_extra in [
            r#", "p2p_listing_expiry_days": 0"#,
            r#", "p2p_listing_expiry_days": 366"#,
            r#", "p2p_listing_expiry_days": -7"#,
            r#", "p2p_listing_expiry_days": "30""#,
            r#", "unknown_extra_field": true"#,
        ] {
            let err = parse_and_validate_nip11_response(
                "relay.community.example",
                base_nip11(bad_extra).as_bytes(),
                "t-exp-bad",
            )
            .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::RelayNip11NonCompliant,
                "expected reject for {bad_extra}"
            );
        }
    }

    #[test]
    fn nip11_market_categories_defaults_validates_and_rejects_invalid() {
        let base_nip11 = |extra_field: &str| -> String {
            format!(
                r#"{{
                    "supported_nips": [1,9,10,11,17,22,23,25,29,40,42,43,44,50,51,52,56,57,58,59,65,70,78,86,92,98,99],
                    "limitation": {{ "auth_required": true, "restricted_writes": true }},
                    "circular_economy_profile": {{
                        "version": "1.0",
                        "relay_auth_mode": "closed_nip42_req_event",
                        "nip42_max_skew_seconds": 300,
                        "admission_modes": ["invite_qr"],
                        "blossom_url": "https://media.community.example",
                        "blossom_private_class": "hybrid_b1_b2",
                        "steward_report_delivery": "multi_steward_fanout_nip59",
                        "directory_card": {{
                            "name": "Community Hub",
                            "welcome_summary": "Closed circular economy.",
                            "approx_member_count": 100,
                            "verified_merchant_count": 10,
                            "supported_languages": ["en"],
                            "local_currency": "KES",
                            "public_classroom_preview_refs": []
                        }},
                        "board_policy_summary": {{
                            "merchant_max_active_discounts": 3,
                            "merchant_broadcast_max_per_24h": 1,
                            "merchant_discount_max_expiry_seconds": 2592000
                        }}{extra_field}
                    }}
                }}"#
            )
        };

        let expected_defaults = default_market_listing_categories();
        assert_eq!(expected_defaults.len(), 12);

        // Absent, null, or empty array fall back to the 12 canonical defaults
        for fallback_extra in [
            "",
            r#", "market_categories": null"#,
            r#", "market_categories": []"#,
        ] {
            let doc = parse_and_validate_nip11_response(
                "relay.community.example",
                base_nip11(fallback_extra).as_bytes(),
                "t-cats-def",
            )
            .unwrap();
            assert_eq!(doc.market_categories, expected_defaults);
        }

        // Valid custom categories pass and are preserved trimmed
        let custom_doc = parse_and_validate_nip11_response(
            "relay.community.example",
            base_nip11(r#", "market_categories": ["Solar & Energy", "Livestock", "Tailoring"]"#)
                .as_bytes(),
            "t-cats-custom",
        )
        .unwrap();
        assert_eq!(
            custom_doc.market_categories,
            vec!["Solar & Energy", "Livestock", "Tailoring"]
        );

        // Out-of-bounds (>20), wrong types, duplicates, <2 or >32 chars, HTML/BiDi/GPS, reserved trust words fail closed
        let twenty_one_json = serde_json::to_string(
            &(1..=21)
                .map(|i| format!("Category {i:02}"))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let over_cap_extra = format!(r#", "market_categories": {twenty_one_json}"#);
        let long_cat_extra = format!(r#", "market_categories": ["{}"]"#, "A".repeat(33));

        for bad_extra in [
            over_cap_extra.as_str(),
            long_cat_extra.as_str(),
            r#", "market_categories": "Food""#,
            r#", "market_categories": [123]"#,
            r#", "market_categories": ["A"]"#,
            r#", "market_categories": ["Solar", "solar"]"#,
            r#", "market_categories": ["<b>Food</b>"]"#,
            r#", "market_categories": ["Food\u202EDeal"]"#,
            r#", "market_categories": ["-1.2921, 36.8219"]"#,
            r#", "market_categories": ["Verified Merchants"]"#,
            r#", "market_categories": ["Official Store"]"#,
            r#", "market_categories": ["Steward Choice"]"#,
            r#", "market_categories": ["Admin Panel"]"#,
            r#", "market_categories": ["Moderator Picks"]"#,
        ] {
            let err = parse_and_validate_nip11_response(
                "relay.community.example",
                base_nip11(bad_extra).as_bytes(),
                "t-cats-bad",
            )
            .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::RelayNip11NonCompliant,
                "expected RelayNip11NonCompliant for {bad_extra}"
            );
        }
    }

    #[tokio::test]
    async fn map_merchants_ssrf_and_sec_adr07_01_wire_validation_fail_closed() {
        let client = PinnedRelayHttpsClient::new().unwrap();
        let valid_auth = r#"{"id":"abc","kind":27235}"#;

        // 1. Pre-dial URL & SSRF / DNS-rebind IP pinning fail closed offline
        for bad_url in [
            "http://relay.map.example",
            "https://relay.map.example:8443",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://relay.localhost",
            "https://relay.onion",
            "https://user@relay.map.example",
            "https://relay.map.example/api/v1/map/merchants",
        ] {
            let err = client
                .fetch_map_merchants_with_resolved_ips(
                    bad_url,
                    &["93.184.216.34".parse().unwrap()],
                    valid_auth,
                    "t-map-url",
                )
                .await
                .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::RelayFailClosedMisconfigured,
                "expected SSRF reject for {bad_url}"
            );
        }

        // CRLF injection in auth header fails closed
        let err_hdr = client
            .fetch_map_merchants_with_resolved_ips(
                "wss://relay.map.example",
                &["93.184.216.34".parse().unwrap()],
                "abc\r\nX-Injected: 1",
                "t-map-crlf",
            )
            .await
            .unwrap_err();
        assert_eq!(err_hdr.code, ErrorCode::RelayAuthChallengeFailed);

        // Private/loopback/metadata/ULA/mixed/empty DNS RRsets fail closed
        for bad_ip_set in [
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()],
            vec!["169.254.169.254".parse::<IpAddr>().unwrap()],
            vec!["10.0.0.5".parse::<IpAddr>().unwrap()],
            vec!["fc00::1".parse::<IpAddr>().unwrap()],
            vec![
                "93.184.216.34".parse::<IpAddr>().unwrap(),
                "192.168.1.1".parse::<IpAddr>().unwrap(),
            ],
            vec![],
        ] {
            let err = client
                .fetch_map_merchants_with_resolved_ips(
                    "wss://relay.map.example",
                    &bad_ip_set,
                    valid_auth,
                    "t-map-rebind",
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured);
        }

        // 2. Valid ADR-0007 payload parses cleanly
        let pk_hex = "a".repeat(64);
        let valid_json = serde_json::json!({
            "tile_proxy_enabled": true,
            "bbox": {
                "min_lat": -1.35,
                "min_lon": 36.75,
                "max_lat": -1.25,
                "max_lon": 36.85,
                "center_lat": -1.30,
                "center_lon": 36.80,
                "min_zoom": 10,
                "max_zoom": 17
            },
            "merchants": [
                {
                    "id": format!("verified:{pk_hex}"),
                    "name": "Mama Amina Groceries",
                    "category": "grocery",
                    "landmark_label": "Near Market Gate",
                    "lat": -1.2921,
                    "lon": 36.8219,
                    "source": "community_verified",
                    "verified_by_community": true,
                    "merchant_pubkey": pk_hex,
                    "updated_at_unix": 1700800000
                },
                {
                    "id": "btcmap:node-99",
                    "name": "Solar Cafe",
                    "category": "cafe",
                    "landmark_label": "BTCMap · External listing",
                    "lat": -1.3010,
                    "lon": 36.8100,
                    "source": "btcmap_regional",
                    "verified_by_community": false,
                    "osm_node_id": 99001,
                    "updated_at_unix": 1700800000
                }
            ]
        });
        let parsed = parse_map_merchants_http_response(
            200,
            serde_json::to_vec(&valid_json).unwrap().as_slice(),
            "t-map-ok",
        )
        .unwrap();
        assert!(parsed.tile_proxy_enabled);
        let bbox = parsed.bbox.as_ref().unwrap();
        assert_eq!(bbox.south_lat(), -1.35);
        assert_eq!(bbox.west_lon(), 36.75);
        assert_eq!(bbox.north_lat(), -1.25);
        assert_eq!(bbox.east_lon(), 36.85);
        assert_eq!(parsed.merchants.len(), 2);

        // 3. SEC-ADR07-01: Injected `tile_url_template` MUST be rejected fail-closed!
        let injected_template = serde_json::json!({
            "tile_proxy_enabled": true,
            "tile_url_template": "https://evil.tracker.example/{z}/{x}/{y}.png",
            "bbox": null,
            "merchants": []
        });
        assert_eq!(
            parse_map_merchants_http_response(
                200,
                serde_json::to_vec(&injected_template).unwrap().as_slice(),
                "t-sec-adr07-01",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // 4. Invalid coordinates, >600 pins, spoofed verified BTCMap pin, invalid bbox fail closed
        let bad_lat = serde_json::json!({
            "tile_proxy_enabled": false,
            "bbox": null,
            "merchants": [{
                "id": "m1",
                "name": "Bad Lat",
                "category": "merchant",
                "landmark_label": "Nowhere",
                "lat": 95.0,
                "lon": 36.8,
                "source": "community_verified",
                "verified_by_community": true,
                "updated_at_unix": 1700800000
            }]
        });
        assert_eq!(
            parse_map_merchants_http_response(200, &serde_json::to_vec(&bad_lat).unwrap(), "t-lat")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        let spoofed_btcmap = serde_json::json!({
            "tile_proxy_enabled": false,
            "bbox": null,
            "merchants": [{
                "id": "btcmap:1",
                "name": "Fake Verified",
                "category": "merchant",
                "landmark_label": "External",
                "lat": -1.3,
                "lon": 36.8,
                "source": "btcmap_regional",
                "verified_by_community": true,
                "updated_at_unix": 1700800000
            }]
        });
        assert_eq!(
            parse_map_merchants_http_response(
                200,
                &serde_json::to_vec(&spoofed_btcmap).unwrap(),
                "t-spoof",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        let too_many_pins = MapMerchantsWireResponse {
            tile_proxy_enabled: false,
            bbox: None,
            radius_meters: None,
            default_zoom: None,
            last_osm_sync_unix: None,
            merchants: (0..=MAP_MERCHANTS_MAX_PINS)
                .map(|i| MapMerchantPinWire {
                    id: format!("osm:{i}"),
                    name: "Shop".to_string(),
                    category: "merchant".to_string(),
                    landmark_label: "Area".to_string(),
                    neighborhood: "Kimbo".to_string(),
                    opening_hours: "Mo-Sa 08:00-18:00".to_string(),
                    accepts_lightning: true,
                    accepts_onchain: false,
                    lat: -1.3,
                    lon: 36.8,
                    source: MapMerchantSourceWire::OsmExternal,
                    verified_by_community: false,
                    merchant_pubkey: None,
                    osm_node_id: None,
                    updated_at_unix: 1_700_800_000,
                })
                .collect(),
        };
        assert_eq!(
            parse_map_merchants_http_response(
                200,
                &serde_json::to_vec(&too_many_pins).unwrap(),
                "t-cap",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // 5. HTTP error status mapping
        assert_eq!(
            parse_map_merchants_http_response(302, b"", "t-302").unwrap_err().code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        assert_eq!(
            parse_map_merchants_http_response(401, b"{}", "t-401").unwrap_err().code,
            ErrorCode::RelayAuthChallengeFailed
        );
        assert_eq!(
            parse_map_merchants_http_response(403, b"{}", "t-403").unwrap_err().code,
            ErrorCode::RelayMembershipDenied
        );
        assert_eq!(
            parse_map_merchants_http_response(429, b"{}", "t-429").unwrap_err().code,
            ErrorCode::RelayRateLimited
        );
        assert_eq!(
            parse_map_merchants_http_response(503, b"{}", "t-503").unwrap_err().code,
            ErrorCode::RelayUnreachable
        );
    }

    #[tokio::test]
    async fn handle_put_ssrf_validation_and_http_status_mapping_fail_closed() {
        let client = PinnedRelayHttpsClient::new().unwrap();
        let valid_auth = r#"{"id":"abc","kind":27235}"#;
        let pub_ip = ["93.184.216.34".parse::<IpAddr>().unwrap()];

        // 1. Pre-dial URL SSRF rejection
        for bad_url in [
            "http://relay.handle.example",
            "https://relay.handle.example:8443",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://relay.localhost",
            "https://relay.onion",
            "https://user@relay.handle.example",
            "https://relay.handle.example/api/v1/handles/personal",
        ] {
            let err = client
                .put_community_handle_with_resolved_ips(
                    bad_url,
                    &pub_ip,
                    "personal",
                    "alice",
                    "active",
                    valid_auth,
                    "t-h-url",
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured);
        }

        // 2. Strict slot, status, handle, and header validation
        for bad_slot in ["", "admin", "PERSONAL", "../shop", "shop/extra"] {
            let err = client
                .put_community_handle_with_resolved_ips(
                    "wss://relay.handle.example",
                    &pub_ip,
                    bad_slot,
                    "alice",
                    "active",
                    valid_auth,
                    "t-h-slot",
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::HandleFormatInvalid);
        }
        for bad_status in ["", "ACTIVE", "deleted", "revoked"] {
            let err = client
                .put_community_handle_with_resolved_ips(
                    "wss://relay.handle.example",
                    &pub_ip,
                    "personal",
                    "alice",
                    bad_status,
                    valid_auth,
                    "t-h-status",
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::HandleFormatInvalid);
        }
        for bad_handle in ["", "   ", "alice\r\n", &"a".repeat(65)] {
            let err = client
                .put_community_handle_with_resolved_ips(
                    "wss://relay.handle.example",
                    &pub_ip,
                    "personal",
                    bad_handle,
                    "active",
                    valid_auth,
                    "t-h-handle",
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::HandleFormatInvalid);
        }
        let err_crlf = client
            .put_community_handle_with_resolved_ips(
                "wss://relay.handle.example",
                &pub_ip,
                "personal",
                "alice",
                "active",
                "abc\r\nX-Evil: 1",
                "t-h-crlf",
            )
            .await
            .unwrap_err();
        assert_eq!(err_crlf.code, ErrorCode::RelayAuthChallengeFailed);

        // 3. DNS rebinding / private IP rejection
        for bad_ip_set in [
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()],
            vec!["169.254.169.254".parse::<IpAddr>().unwrap()],
            vec!["10.0.0.1".parse::<IpAddr>().unwrap()],
            vec!["fc00::1".parse::<IpAddr>().unwrap()],
            vec![
                "93.184.216.34".parse::<IpAddr>().unwrap(),
                "192.168.1.5".parse::<IpAddr>().unwrap(),
            ],
            vec![],
        ] {
            let err = client
                .put_community_handle_with_resolved_ips(
                    "wss://relay.handle.example",
                    &bad_ip_set,
                    "personal",
                    "alice",
                    "active",
                    valid_auth,
                    "t-h-rebind",
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured);
        }

        // 4. Canonical request body helper matches exact wire format
        assert_eq!(
            build_handle_put_request_body("alice", "active"),
            r#"{"handle":"alice","status":"active"}"#
        );

        // 5. Strict 200 OK response parsing & deny_unknown_fields
        let ok_body = serde_json::json!({
            "handle_normalized": "alice",
            "handle_skeleton": "alice",
            "confusable_skeleton": "alice",
            "profile_slot": "personal",
            "status": "active",
            "lnurl_domain": "relay.handle.example",
            "lud16": "alice@relay.handle.example",
            "reserved_until_unix": null
        });
        let parsed = parse_handle_put_http_response(
            200,
            &serde_json::to_vec(&ok_body).unwrap(),
            "personal",
            "t-h-ok",
        )
        .unwrap();
        assert_eq!(parsed.handle_normalized, "alice");
        assert_eq!(parsed.profile_slot, "personal");
        assert_eq!(parsed.status, "active");
        assert_eq!(parsed.lud16.as_deref(), Some("alice@relay.handle.example"));
        assert_eq!(parsed.reserved_until_unix, None);

        // Unknown extra field rejected fail-closed (`deny_unknown_fields`)
        let bad_extra = serde_json::json!({
            "handle_normalized": "alice",
            "handle_skeleton": "alice",
            "confusable_skeleton": "alice",
            "profile_slot": "personal",
            "status": "active",
            "lnurl_domain": "relay.handle.example",
            "lud16": "alice@relay.handle.example",
            "reserved_until_unix": null,
            "injected_field": true
        });
        assert_eq!(
            parse_handle_put_http_response(
                200,
                &serde_json::to_vec(&bad_extra).unwrap(),
                "personal",
                "t-h-extra",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // Slot mismatch in 200 OK fails closed
        assert_eq!(
            parse_handle_put_http_response(
                200,
                &serde_json::to_vec(&ok_body).unwrap(),
                "shop",
                "t-h-slot-mismatch",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // 6. Authoritative HTTP status mappings
        assert_eq!(
            parse_handle_put_http_response(302, b"", "personal", "t-302")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        assert_eq!(
            parse_handle_put_http_response(400, b"{}", "personal", "t-400")
                .unwrap_err()
                .code,
            ErrorCode::HandleFormatInvalid
        );
        assert_eq!(
            parse_handle_put_http_response(401, b"{}", "personal", "t-401")
                .unwrap_err()
                .code,
            ErrorCode::RelayAuthChallengeFailed
        );
        assert_eq!(
            parse_handle_put_http_response(403, b"{}", "personal", "t-403")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );
        assert_eq!(
            parse_handle_put_http_response(409, b"{}", "personal", "t-409")
                .unwrap_err()
                .code,
            ErrorCode::HandleReservedOrImpersonation
        );
        assert_eq!(
            parse_handle_put_http_response(429, b"{}", "personal", "t-429")
                .unwrap_err()
                .code,
            ErrorCode::RelayRateLimited
        );
        assert_eq!(
            parse_handle_put_http_response(503, b"{}", "personal", "t-503")
                .unwrap_err()
                .code,
            ErrorCode::RelayUnreachable
        );
    }

    #[tokio::test]
    async fn parse_coinbase_btc_rates_json_validation_and_ssrf_fail_closed() {
        // 1. Valid payload parses allowlisted currencies with exact fixed-point rounding & ignores non-allowlisted
        let valid_json = br#"{
            "data": {
                "currency": "BTC",
                "rates": {
                    "USD": "100000.00",
                    "EUR": "80000.00",
                    "KES": "10000000.00",
                    "TZS": "250000000.0",
                    "UGX": "370000000.0",
                    "ZAR": "1800000.0",
                    "NGN": "150000000.0",
                    "GHS": "1500000.0",
                    "XOF": "60000000.0",
                    "PKR": "28000000.0",
                    "GBP": "75000.0",
                    "CAD": "140000.0",
                    "BRL": "550000.0",
                    "MXN": "2000000.0",
                    "DOGE": "420000.0",
                    "ETH": "30.0"
                }
            }
        }"#;
        let quotes = parse_coinbase_btc_rates_json(valid_json, "t-cb-ok").unwrap();
        assert_eq!(quotes.len(), 14);
        assert!(quotes.iter().all(|q| q.currency_code != "DOGE" && q.currency_code != "ETH"));
        let by_ccy: std::collections::BTreeMap<&str, u64> = quotes
            .iter()
            .map(|q| (q.currency_code.as_str(), q.sats_per_major_unit_x100))
            .collect();
        assert_eq!(by_ccy.get("USD"), Some(&100_000));
        assert_eq!(by_ccy.get("EUR"), Some(&125_000));
        assert_eq!(by_ccy.get("KES"), Some(&1_000));
        assert_eq!(by_ccy.get("MXN"), Some(&5_000));

        // 2. Malformed / empty / oversize / wrong base / zero / negative / NaN / inf / overflow fail closed
        let oversized = vec![b' '; FIAT_RATES_MAX_BODY_BYTES + 1];
        for bad_body in [
            b"".as_slice(),
            b"not-json".as_slice(),
            oversized.as_slice(),
            br#"{"data":{"currency":"ETH","rates":{"USD":"3000"}}}"#.as_slice(),
            br#"{"data":{"currency":"BTC"}}"#.as_slice(),
            br#"{"data":{"currency":"BTC","rates":{}}}"#.as_slice(),
            br#"{"data":{"currency":"BTC","rates":{"USD":"0"}}}"#.as_slice(),
            br#"{"data":{"currency":"BTC","rates":{"USD":"-100000"}}}"#.as_slice(),
            br#"{"data":{"currency":"BTC","rates":{"USD":"NaN"}}}"#.as_slice(),
            br#"{"data":{"currency":"BTC","rates":{"USD":"inf"}}}"#.as_slice(),
            br#"{"data":{"currency":"BTC","rates":{"USD":"-inf"}}}"#.as_slice(),
            br#"{"data":{"currency":"BTC","rates":{"USD":"abc"}}}"#.as_slice(),
            // Overflow: > 100_000_000_000 sats_per_major_unit_x100 (btc_price < 0.1)
            br#"{"data":{"currency":"BTC","rates":{"USD":"0.05"}}}"#.as_slice(),
            // Underflow: rounds to 0 sats_per_major_unit_x100
            br#"{"data":{"currency":"BTC","rates":{"USD":"1e20"}}}"#.as_slice(),
        ] {
            let err = parse_coinbase_btc_rates_json(bad_body, "t-cb-bad").unwrap_err();
            assert_eq!(err.code, ErrorCode::ExchangeRateUnavailable);
        }

        // Mixed payload skips invalid entries and preserves valid allowlisted quotes
        let mixed = br#"{"data":{"currency":"BTC","rates":{"USD":"100000","EUR":"NaN","KES":"0","GBP":"0.01"}}}"#;
        let mixed_quotes = parse_coinbase_btc_rates_json(mixed, "t-cb-mix").unwrap();
        assert_eq!(
            mixed_quotes,
            vec![PublicBtcFiatRateQuote {
                currency_code: "USD".to_string(),
                sats_per_major_unit_x100: 100_000,
            }]
        );

        // 3. Post-DNS SSRF IP-pinning fails closed on private/loopback/metadata/ULA/mixed/empty RRsets
        let client = PinnedRelayHttpsClient::new().unwrap();
        for bad_ip_set in [
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()],
            vec!["169.254.169.254".parse::<IpAddr>().unwrap()],
            vec!["10.0.0.1".parse::<IpAddr>().unwrap()],
            vec!["fc00::1".parse::<IpAddr>().unwrap()],
            vec![
                "104.18.35.15".parse::<IpAddr>().unwrap(),
                "172.16.0.1".parse::<IpAddr>().unwrap(),
            ],
            vec![],
        ] {
            let err = client
                .fetch_public_btc_fiat_rates_with_resolved_ips(&bad_ip_set, "t-cb-ssrf")
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::ExchangeRateUnavailable);
        }
    }

    #[tokio::test]
    async fn member_self_profile_parser_role_precedence_and_ssrf_guards() {
        let pk = "a".repeat(64);

        // 1. Canonical highest-role precedence:
        //    Owner > BoardAdmin > Moderator > Educator > VerifiedMerchant > ShopManager > CashierPos > ProgramMember > Neighbor > ProbationMember > Tourist
        let ordered = [
            CommunityRole::Owner,
            CommunityRole::BoardAdmin,
            CommunityRole::Moderator,
            CommunityRole::Educator,
            CommunityRole::VerifiedMerchant,
            CommunityRole::ShopManager,
            CommunityRole::CashierPos,
            CommunityRole::ProgramMember,
            CommunityRole::Neighbor,
            CommunityRole::ProbationMember,
            CommunityRole::Tourist,
        ];
        for i in 0..ordered.len() {
            let subset = &ordered[i..];
            let mut reversed = subset.to_vec();
            reversed.reverse();
            assert_eq!(highest_community_role(&reversed), Some(ordered[i]));
        }

        // 2. Valid 200 OK computes canonical primary_role even if server sends unordered roles or lower primary_role
        let body = serde_json::json!({
            "pubkey": pk,
            "roles": ["neighbor", "moderator", "verified_merchant"],
            "primary_role": "neighbor",
            "enrolled_cohorts": ["cohort-2026-q1", "program-mothers"],
            "is_banned": false,
            "extra_future_field": "ignored_safely"
        })
        .to_string();
        let parsed = parse_member_self_profile_http_response(200, body.as_bytes(), "t-me-ok").unwrap();
        assert_eq!(parsed.pubkey, pk);
        assert_eq!(parsed.primary_role, CommunityRole::Moderator);
        assert_eq!(parsed.roles.len(), 3);
        assert_eq!(
            parsed.enrolled_cohorts,
            vec!["cohort-2026-q1".to_string(), "program-mothers".to_string()]
        );
        assert!(!parsed.is_banned);

        // 3. Redirects 3xx, >64 KiB cap, bad pubkey, empty roles on active user fail closed
        for status in [301, 302, 307, 308] {
            let err = parse_member_self_profile_http_response(status, b"{}", "t-me-redir").unwrap_err();
            assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured);
        }
        let oversized = vec![b' '; MEMBER_SELF_PROFILE_MAX_BODY_BYTES + 1];
        assert_eq!(
            parse_member_self_profile_http_response(200, &oversized, "t-me-big")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        assert_eq!(
            parse_member_self_profile_http_response(
                200,
                br#"{"pubkey":"not-hex","roles":["neighbor"],"enrolled_cohorts":[],"is_banned":false}"#,
                "t-me-badpk"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        assert_eq!(
            parse_member_self_profile_http_response(401, b"{}", "t-me-401")
                .unwrap_err()
                .code,
            ErrorCode::RelayAuthChallengeFailed
        );
        assert_eq!(
            parse_member_self_profile_http_response(403, b"{}", "t-me-403")
                .unwrap_err()
                .code,
            ErrorCode::RelayMembershipDenied
        );
        assert_eq!(
            parse_member_self_profile_http_response(404, b"{}", "t-me-404")
                .unwrap_err()
                .code,
            ErrorCode::RelayUnreachable
        );
        assert_eq!(
            parse_member_self_profile_http_response(429, b"{}", "t-me-429")
                .unwrap_err()
                .code,
            ErrorCode::RelayRateLimited
        );

        // 4. SSRF DNS-rebind IP pinning & CRLF header injection fail closed offline
        let client = PinnedRelayHttpsClient::new().unwrap();
        let err_ssrf = client
            .fetch_member_self_profile_with_resolved_ips(
                "wss://relay.me.example",
                &["127.0.0.1".parse().unwrap()],
                r#"{"kind":27235}"#,
                "t-me-ssrf",
            )
            .await
            .unwrap_err();
        assert_eq!(err_ssrf.code, ErrorCode::RelayFailClosedMisconfigured);

        let err_crlf = client
            .fetch_member_self_profile_with_resolved_ips(
                "wss://relay.me.example",
                &["93.184.216.34".parse().unwrap()],
                "{\"kind\":27235}\r\nX-Injected: 1",
                "t-me-crlf",
            )
            .await
            .unwrap_err();
        assert_eq!(err_crlf.code, ErrorCode::RelayAuthChallengeFailed);
    }

    #[tokio::test]
    async fn sprint_e_osm_map_wire_fields_and_admin_qr_http_parsers_fail_closed() {
        // 1. MapBoundingBoxWire + MapMerchantPinWire OSM fields & source alias (`osm_external` + `btcmap_regional`)
        let osm_payload = serde_json::json!({
            "tile_proxy_enabled": true,
            "bbox": {
                "min_lat": -1.19,
                "min_lon": 36.91,
                "max_lat": -1.10,
                "max_lon": 37.01,
                "center_lat": -1.1462,
                "center_lon": 36.9605,
                "min_zoom": 12,
                "max_zoom": 17,
                "default_zoom": 13,
                "radius_meters": 5000
            },
            "merchants": [
                {
                    "id": "osm:node-777",
                    "name": "Kimbo Bitcoin Bakery",
                    "category": "bakery",
                    "landmark_label": "Ruiru-Kimbo Road",
                    "neighborhood": "Kimbo Stage",
                    "opening_hours": "Mo-Sa 06:30-19:00",
                    "accepts_lightning": true,
                    "accepts_onchain": true,
                    "lat": -1.1470,
                    "lon": 36.9610,
                    "source": "osm_external",
                    "verified_by_community": false,
                    "osm_node_id": 777001,
                    "updated_at_unix": 1700900000
                },
                {
                    "id": "legacy:node-888",
                    "name": "Legacy Alias Shop",
                    "category": "cafe",
                    "landmark_label": "Bypass",
                    "lat": -1.1480,
                    "lon": 36.9620,
                    "source": "btcmap_regional",
                    "verified_by_community": false,
                    "updated_at_unix": 1700900000
                }
            ]
        });
        let parsed = parse_map_merchants_http_response(
            200,
            &serde_json::to_vec(&osm_payload).unwrap(),
            "t-osm-e3",
        )
        .unwrap();
        let bbox = parsed.bbox.as_ref().unwrap();
        assert_eq!(bbox.radius_meters, Some(5000));
        assert_eq!(bbox.default_zoom, Some(13));
        assert_eq!(parsed.merchants.len(), 2);
        assert_eq!(parsed.merchants[0].source, MapMerchantSourceWire::OsmExternal);
        assert_eq!(parsed.merchants[0].neighborhood, "Kimbo Stage");
        assert_eq!(parsed.merchants[0].opening_hours, "Mo-Sa 06:30-19:00");
        assert!(parsed.merchants[0].accepts_lightning);
        assert!(parsed.merchants[0].accepts_onchain);
        // Backwards-compatible `btcmap_regional` normalizes cleanly to `OsmExternal` ("osm_external")!
        assert_eq!(parsed.merchants[1].source, MapMerchantSourceWire::OsmExternal);
        let reserialized = serde_json::to_string(&parsed).unwrap();
        assert!(reserialized.contains("\"osm_external\""));
        assert!(!reserialized.contains("btcmap_regional"));

        // Spoofed `osm_external` claiming `verified_by_community: true` fails closed!
        let spoofed_osm = serde_json::json!({
            "tile_proxy_enabled": true,
            "bbox": null,
            "merchants": [{
                "id": "osm:spoof",
                "name": "Fake Verified OSM",
                "category": "shop",
                "lat": -1.14,
                "lon": 36.96,
                "source": "osm_external",
                "verified_by_community": true,
                "updated_at_unix": 1700900000
            }]
        });
        assert_eq!(
            parse_map_merchants_http_response(
                200,
                &serde_json::to_vec(&spoofed_osm).unwrap(),
                "t-osm-spoof",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // 2. Admin QR Resolve & Approve HTTP parsers + anti-phishing origin check + SSRF guard
        let ok_resolve_body = serde_json::json!({
            "challenge_id": "chg_0123456789abcdef",
            "sas_code": "4829",
            "relay_origin": "https://relay.kimbo.example",
            "expires_at_unix": 1700900090
        });
        let resolved = parse_admin_qr_resolve_http_response(
            200,
            &serde_json::to_vec(&ok_resolve_body).unwrap(),
            "relay.kimbo.example",
            "t-qr-res-ok",
        )
        .unwrap();
        assert_eq!(resolved.challenge_id, "chg_0123456789abcdef");
        assert_eq!(resolved.sas_code, "4829");
        assert_eq!(resolved.relay_origin, "https://relay.kimbo.example");

        // Mismatched relay origin MUST fail closed with SignerRelayUrlMismatch!
        assert_eq!(
            parse_admin_qr_resolve_http_response(
                200,
                &serde_json::to_vec(&ok_resolve_body).unwrap(),
                "relay.other.example",
                "t-qr-res-phish",
            )
            .unwrap_err()
            .code,
            ErrorCode::SignerRelayUrlMismatch
        );
        assert_eq!(
            parse_admin_qr_resolve_http_response(302, b"", "relay.kimbo.example", "t-qr-res-302")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        assert_eq!(
            parse_admin_qr_resolve_http_response(403, b"{}", "relay.kimbo.example", "t-qr-res-403")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );

        let ok_approve_body = serde_json::json!({
            "approved": true,
            "expires_at_unix": 1700900900
        });
        let approved = parse_admin_qr_approve_http_response(
            200,
            &serde_json::to_vec(&ok_approve_body).unwrap(),
            "t-qr-app-ok",
        )
        .unwrap();
        assert!(approved.approved);
        assert_eq!(approved.expires_at_unix, 1700900900);

        // 3. Exact `relay-server` wire-contract parity (`B8`, `B9`, `B10`, `SEC-SE-02`):
        //    - Request builder emits `short_code` for 8-char codes and `challenge_id` for `qch_*` IDs.
        assert_eq!(
            build_admin_qr_resolve_request_body("KJ48AF1C"),
            r#"{"short_code":"KJ48AF1C"}"#
        );
        assert_eq!(
            build_admin_qr_resolve_request_body("qch_0123456789abcdef0123456789abcdef"),
            r#"{"challenge_id":"qch_0123456789abcdef0123456789abcdef"}"#
        );
        //    - Exact `relay-server` `POST /api/v1/admin/auth/qr-resolve` JSON (with `short_code`) parses cleanly!
        let server_resolve_json = serde_json::json!({
            "challenge_id": "qch_0123456789abcdef0123456789abcdef",
            "short_code": "KJ48AF1C",
            "sas_code": "4829",
            "relay_origin": "https://relay.kimbo.example",
            "expires_at_unix": 1700900090
        });
        let server_resolved = parse_admin_qr_resolve_http_response(
            200,
            &serde_json::to_vec(&server_resolve_json).unwrap(),
            "relay.kimbo.example",
            "t-qr-wire-res",
        )
        .unwrap();
        assert_eq!(
            server_resolved.challenge_id,
            "qch_0123456789abcdef0123456789abcdef"
        );
        assert_eq!(server_resolved.short_code.as_deref(), Some("KJ48AF1C"));
        assert_eq!(server_resolved.sas_code, "4829");
        //    - Unknown `poll_secret` field MUST still fail closed (`#[serde(deny_unknown_fields)]`)!
        let smuggled_resolve_json = serde_json::json!({
            "challenge_id": "qch_0123456789abcdef0123456789abcdef",
            "short_code": "KJ48AF1C",
            "sas_code": "4829",
            "relay_origin": "https://relay.kimbo.example",
            "expires_at_unix": 1700900090,
            "poll_secret": "qps_leak"
        });
        assert_eq!(
            parse_admin_qr_resolve_http_response(
                200,
                &serde_json::to_vec(&smuggled_resolve_json).unwrap(),
                "relay.kimbo.example",
                "t-qr-wire-res-deny",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        //    - Exact `relay-server` `POST /api/v1/admin/auth/qr-approve` JSON (with `challenge_id`, `pubkey`, `roles`) parses cleanly!
        let admin_pk = "a".repeat(64);
        let server_approve_json = serde_json::json!({
            "approved": true,
            "challenge_id": "qch_0123456789abcdef0123456789abcdef",
            "pubkey": admin_pk,
            "roles": ["board_admin", "moderator"],
            "expires_at_unix": 1700900900
        });
        let server_approved = parse_admin_qr_approve_http_response(
            200,
            &serde_json::to_vec(&server_approve_json).unwrap(),
            "t-qr-wire-app",
        )
        .unwrap();
        assert!(server_approved.approved);
        assert_eq!(
            server_approved.challenge_id.as_deref(),
            Some("qch_0123456789abcdef0123456789abcdef")
        );
        assert_eq!(server_approved.pubkey.as_deref(), Some(admin_pk.as_str()));
        assert_eq!(
            server_approved.roles,
            Some(vec![CommunityRole::BoardAdmin, CommunityRole::Moderator])
        );
        assert_eq!(server_approved.expires_at_unix, 1700900900);
        //    - Unknown `session_token` field MUST fail closed (`#[serde(deny_unknown_fields)]`)!
        let smuggled_approve_json = serde_json::json!({
            "approved": true,
            "challenge_id": "qch_0123456789abcdef0123456789abcdef",
            "pubkey": admin_pk,
            "roles": ["board_admin"],
            "expires_at_unix": 1700900900,
            "session_token": "adm_0123456789abcdef0123456789abcdef"
        });
        assert_eq!(
            parse_admin_qr_approve_http_response(
                200,
                &serde_json::to_vec(&smuggled_approve_json).unwrap(),
                "t-qr-wire-app-deny",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        let false_approve = serde_json::json!({ "approved": false, "expires_at_unix": 1700900900 });
        assert_eq!(
            parse_admin_qr_approve_http_response(
                200,
                &serde_json::to_vec(&false_approve).unwrap(),
                "t-qr-app-false",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayAuthChallengeFailed
        );

        // Pre-dial SSRF & argument validation on PinnedRelayHttpsClient
        let client = PinnedRelayHttpsClient::new().unwrap();
        let valid_auth = r#"{"id":"abc","kind":27235}"#;
        let priv_ip = ["127.0.0.1".parse::<IpAddr>().unwrap()];
        assert_eq!(
            client
                .resolve_admin_qr_login_with_resolved_ips(
                    "wss://relay.kimbo.example",
                    &priv_ip,
                    "KJ48-AF1C",
                    valid_auth,
                    "t-qr-ssrf-1",
                )
                .await
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        assert_eq!(
            client
                .approve_admin_qr_login_with_resolved_ips(
                    "wss://relay.kimbo.example",
                    &priv_ip,
                    "chg_0123456789abcdef",
                    "4829",
                    valid_auth,
                    "t-qr-ssrf-2",
                )
                .await
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        assert_eq!(
            client
                .resolve_admin_qr_login_with_resolved_ips(
                    "wss://relay.kimbo.example",
                    &["93.184.216.34".parse::<IpAddr>().unwrap()],
                    "BAD",
                    valid_auth,
                    "t-qr-bad-code",
                )
                .await
                .unwrap_err()
                .code,
            ErrorCode::AdmissionInviteMalformed
        );
    }

    #[cfg(feature = "live-relay-tls")]
    mod live_tls_http_tests {
        use super::*;
        use adapter_blossom_security::strip_image_metadata_strict;
        use core_custody::SeparatedKeyVault;
        use core_ports::ClockPort;
        use core_protocol_engine::nip42::RelayBootConfig;
        use core_types::DirectoryCard7Fields;
        use relay_server::{
            db::BindParam,
            map_merchants::{refresh_regional_btcmap_cache, RawBtcMapMerchantRecord},
            map_tiles::{MapBoundingBox, RelayMapConfig, UnavailableTileUpstream},
            startup_preflight::{RelayFeatureFlagsConfig, RelayServerConfig},
            ws_transport::{build_router, init_sqlite_pool, RelayAppState},
        };
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use test_doubles::{SeededDeterministicRng, VirtualClock};
        use tokio::net::TcpListener;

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

        fn make_ephemeral_pki(dns_san: &str, seed_ca: u8, seed_leaf: u8) -> (rustls::RootCertStore, tokio_rustls::TlsAcceptor) {
            let ca_p8 = pkcs8_der([seed_ca; 32]);
            let ca_kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&ca_p8).unwrap();
            let ca_name = der_cn("PCA HTTP Test CA");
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
            let leaf_spki = der_seq(&[ED25519_ALG_ID, &der_bit_string(leaf_kp.public_key().as_ref(), 0)]);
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
            let leaf_der = der_seq(&[&leaf_tbs, ED25519_ALG_ID, &der_bit_string(leaf_sig.as_ref(), 0)]);

            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(ca_der)).unwrap();
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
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
            (roots, tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg)))
        }

        async fn spawn_tls_proxy(
            acceptor: tokio_rustls::TlsAcceptor,
            backend_addr: SocketAddr,
        ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let acc = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acc.accept(tcp).await {
                            if let Ok(mut backend) = TcpStream::connect(backend_addr).await {
                                let _ = tokio::io::copy_bidirectional(&mut tls, &mut backend).await;
                            }
                        }
                    });
                }
            });
            (addr, task)
        }

        fn minimal_jpeg_with_gps_exif() -> Vec<u8> {
            let mut jpeg = Vec::new();
            jpeg.extend_from_slice(&[0xFF, 0xD8]); // SOI
            // APP1 EXIF with GPS marker
            let exif_payload = b"Exif\0\0GPSLatitude=-1.2921,36.8219";
            let app1_len = (exif_payload.len() + 2) as u16;
            jpeg.extend_from_slice(&[0xFF, 0xE1]);
            jpeg.extend_from_slice(&app1_len.to_be_bytes());
            jpeg.extend_from_slice(exif_payload);
            // Valid 1x1 SOF0 frame header (required by MED-04 100 MP dimension check)
            jpeg.extend_from_slice(&[
                0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
            ]);
            // Minimal SOS + entropy + EOI
            jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00, 0x01, 0x02, 0xFF, 0xD9]);
            jpeg
        }

        #[tokio::test]
        async fn tls13_nip11_blossom_upload_fetch_and_302_oversize_fail_closed() {
            let rng = Arc::new(SeededDeterministicRng::new(4242));
            let clock = Arc::new(VirtualClock::new(1_700_800_000));
            let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
            let neighbor = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-nb").unwrap();

            let cfg = RelayServerConfig {
                community_slug: "tls-http-community".to_string(),
                boot: RelayBootConfig {
                    require_relay_membership: true,
                    nip42_enforce_read: true,
                    nip42_enforce_write: true,
                    reject_legacy_nip04: true,
                    canonical_wss_url: "wss://relay.http.example".to_string(),
                    rate_limiter_enabled: true,
                    owner_pubkey_hex64: owner.nostr_pubkey_hex64().to_string(),
                },
                blossom_url: "https://media.http.example".to_string(),
                max_connections_per_pubkey: 5,
                events_per_minute_per_pubkey: 60,
                pre_auth_timeout_secs: 15,
                enforce_blossom_host_header: true,
                allow_shop_manager_in_merchants: true,
                directory_card: DirectoryCard7Fields {
                    name: "HTTP TLS Community".to_string(),
                    welcome_summary: "Verified circular economy community.".to_string(),
                    approx_member_count: 50,
                    verified_merchant_count: 5,
                    supported_languages: vec!["en".to_string(), "sw".to_string()],
                    local_currency: "KES".to_string(),
                    public_classroom_preview_refs: vec![],
                },
                lnurl_profile: None,
                lnurl_min_sendable_msats: 1_000,
                lnurl_max_sendable_msats: 10_000_000_000,
                platform_lnurl_nostr_pubkey: None,
            };

            let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
            let state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-boot")
                .await
                .unwrap();
            state
                .upsert_member(
                    neighbor.nostr_pubkey_hex64(),
                    &[CommunityRole::Neighbor],
                    &[],
                    false,
                    "t-admit-nb",
                )
                .await
                .unwrap();

            let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend_addr = backend_listener.local_addr().unwrap();
            let app = build_router(state.clone());
            let backend_task = tokio::spawn(async move {
                let _ = axum::serve(backend_listener, app).await;
            });

            // 1. Live TLS 1.3 NIP-11 fetch against relay.http.example
            let (relay_roots, relay_acc) = make_ephemeral_pki("relay.http.example", 0x81, 0x82);
            let (relay_tls_addr, relay_proxy) = spawn_tls_proxy(relay_acc, backend_addr).await;
            let relay_client = PinnedRelayHttpsClient::with_root_store(relay_roots.clone()).unwrap();
            let nip11 = relay_client
                .fetch_nip11_preview_pinned_addr(relay_tls_addr, "relay.http.example", "t-nip11")
                .await
                .unwrap();
            assert_eq!(nip11.canonical_wss_url, "wss://relay.http.example");
            assert_eq!(nip11.canonical_blossom_url, "https://media.http.example");
            assert_eq!(nip11.doc.circular_economy_profile.directory_card.name, "HTTP TLS Community");

            // 2. Live TLS 1.3 Blossom PUT /blossom/upload + GET /blossom/{sha256} against media.http.example
            let (media_roots, media_acc) = make_ephemeral_pki("media.http.example", 0x83, 0x84);
            let (media_tls_addr, media_proxy) = spawn_tls_proxy(media_acc, backend_addr).await;
            let media_client = PinnedRelayHttpsClient::with_root_store(media_roots).unwrap();

            let raw_jpeg = minimal_jpeg_with_gps_exif();
            let stripped = strip_image_metadata_strict(&raw_jpeg, "image/jpeg", "t-strip").unwrap();
            assert!(stripped.stripped_segments >= 1);
            let sha = sha256_hex(&stripped.bytes);
            let now = clock.now_unix();

            let put_auth = neighbor
                .sign_nostr_event(
                    now,
                    27235,
                    vec![
                        vec!["method".to_string(), "PUT".to_string()],
                        vec!["u".to_string(), "https://media.http.example/blossom/upload".to_string()],
                        vec!["payload".to_string(), sha.clone()],
                        vec!["x".to_string(), sha.clone()],
                    ],
                    String::new(),
                    "t-put-auth",
                )
                .unwrap();
            let put_auth_json = serde_json::to_string(&put_auth).unwrap();

            // Non-Educator Class A upload fails closed with 403 -> RelayChannelAclDenied
            let err_class_a = media_client
                .upload_blossom_bytes_pinned_addr(
                    media_tls_addr,
                    "media.http.example",
                    "A",
                    "image/jpeg",
                    &stripped.bytes,
                    &sha,
                    &put_auth_json,
                    "t-put-a",
                )
                .await
                .unwrap_err();
            assert_eq!(err_class_a.code, ErrorCode::RelayChannelAclDenied);

            // Fresh NIP-98 auth for Class B-1 succeeds with 201 Created!
            clock.advance_seconds(1);
            let put_auth_b1 = neighbor
                .sign_nostr_event(
                    clock.now_unix(),
                    27235,
                    vec![
                        vec!["method".to_string(), "PUT".to_string()],
                        vec!["u".to_string(), "https://media.http.example/blossom/upload".to_string()],
                        vec!["payload".to_string(), sha.clone()],
                        vec!["x".to_string(), sha.clone()],
                    ],
                    String::new(),
                    "t-put-auth-b1",
                )
                .unwrap();
            let put_auth_b1_json = serde_json::to_string(&put_auth_b1).unwrap();
            let uploaded = media_client
                .upload_blossom_bytes_pinned_addr(
                    media_tls_addr,
                    "media.http.example",
                    "B-1",
                    "image/jpeg",
                    &stripped.bytes,
                    &sha,
                    &put_auth_b1_json,
                    "t-put-b1",
                )
                .await
                .unwrap();
            assert_eq!(uploaded.sha256, sha);
            assert_eq!(uploaded.scan_status, "CLEAN");

            // Same-class duplicate SHA upload succeeds idempotently with 200 OK (C3 #1)!
            clock.advance_seconds(1);
            let put_auth_dup = neighbor
                .sign_nostr_event(
                    clock.now_unix(),
                    27235,
                    vec![
                        vec!["method".to_string(), "PUT".to_string()],
                        vec!["u".to_string(), "https://media.http.example/blossom/upload".to_string()],
                        vec!["payload".to_string(), sha.clone()],
                        vec!["x".to_string(), sha.clone()],
                    ],
                    String::new(),
                    "t-put-dup-auth",
                )
                .unwrap();
            let dup_ok = media_client
                .upload_blossom_bytes_pinned_addr(
                    media_tls_addr,
                    "media.http.example",
                    "B-1",
                    "image/jpeg",
                    &stripped.bytes,
                    &sha,
                    &serde_json::to_string(&put_auth_dup).unwrap(),
                    "t-put-200-idem",
                )
                .await
                .unwrap();
            assert_eq!(dup_ok.sha256, sha);
            assert_eq!(dup_ok.storage_class, MediaClass::ClassB1);
            assert_eq!(dup_ok.scan_status, "CLEAN");

            // Cross-class SHA collision (`B-1` -> `A` by owner) still fails closed with 409 -> BlossomHashMismatch!
            clock.advance_seconds(1);
            let put_auth_retag = owner
                .sign_nostr_event(
                    clock.now_unix(),
                    27235,
                    vec![
                        vec!["method".to_string(), "PUT".to_string()],
                        vec!["u".to_string(), "https://media.http.example/blossom/upload".to_string()],
                        vec!["payload".to_string(), sha.clone()],
                        vec!["x".to_string(), sha.clone()],
                    ],
                    String::new(),
                    "t-put-retag-auth",
                )
                .unwrap();
            let err_409 = media_client
                .upload_blossom_bytes_pinned_addr(
                    media_tls_addr,
                    "media.http.example",
                    "A",
                    "image/jpeg",
                    &stripped.bytes,
                    &sha,
                    &serde_json::to_string(&put_auth_retag).unwrap(),
                    "t-put-409",
                )
                .await
                .unwrap_err();
            assert_eq!(err_409.code, ErrorCode::BlossomHashMismatch);

            // Unauth GET on Class B-1 fails closed with 401 -> RelayAuthChallengeFailed
            let err_unauth = media_client
                .fetch_blossom_bytes_pinned_addr(
                    media_tls_addr,
                    "media.http.example",
                    &sha,
                    None,
                    "t-get-unauth",
                )
                .await
                .unwrap_err();
            assert_eq!(err_unauth.code, ErrorCode::RelayAuthChallengeFailed);

            // Auth GET on Class B-1 succeeds with exact SHA-256 + JPEG magic bytes!
            clock.advance_seconds(1);
            let get_auth = neighbor
                .sign_nostr_event(
                    clock.now_unix(),
                    27235,
                    vec![
                        vec!["method".to_string(), "GET".to_string()],
                        vec!["u".to_string(), format!("https://media.http.example/blossom/{sha}")],
                    ],
                    String::new(),
                    "t-get-auth",
                )
                .unwrap();
            let fetched = media_client
                .fetch_blossom_bytes_pinned_addr(
                    media_tls_addr,
                    "media.http.example",
                    &sha,
                    Some(&serde_json::to_string(&get_auth).unwrap()),
                    "t-get-ok",
                )
                .await
                .unwrap();
            assert_eq!(fetched.bytes, stripped.bytes);
            assert_eq!(fetched.mime, "image/jpeg");

            // 3. Adversarial 302 redirect over TLS 1.3 fails closed (0 redirects!)
            let (redir_roots, redir_acc) = make_ephemeral_pki("relay.http.example", 0x85, 0x86);
            let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let redir_addr = redir_listener.local_addr().unwrap();
            let redir_task = tokio::spawn(async move {
                if let Ok((tcp, _)) = redir_listener.accept().await {
                    if let Ok(mut tls) = redir_acc.accept(tcp).await {
                        let mut buf = [0u8; 1024];
                        let _ = tls.read(&mut buf).await;
                        let _ = tls
                            .write_all(b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        let _ = tls.shutdown().await;
                    }
                }
            });
            let redir_client = PinnedRelayHttpsClient::with_root_store(redir_roots).unwrap();
            let err_302 = redir_client
                .fetch_nip11_preview_pinned_addr(redir_addr, "relay.http.example", "t-302")
                .await
                .unwrap_err();
            assert_eq!(err_302.code, ErrorCode::RelayFailClosedMisconfigured);

            // 4. Adversarial > 64 KiB NIP-11 body fails closed!
            let (big_roots, big_acc) = make_ephemeral_pki("relay.http.example", 0x87, 0x88);
            let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let big_addr = big_listener.local_addr().unwrap();
            let big_task = tokio::spawn(async move {
                if let Ok((tcp, _)) = big_listener.accept().await {
                    if let Ok(mut tls) = big_acc.accept(tcp).await {
                        let mut buf = [0u8; 1024];
                        let _ = tls.read(&mut buf).await;
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/nostr+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            NIP11_MAX_BODY_BYTES + 1
                        );
                        let _ = tls.write_all(hdr.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    }
                }
            });
            let big_client = PinnedRelayHttpsClient::with_root_store(big_roots).unwrap();
            let err_big = big_client
                .fetch_nip11_preview_pinned_addr(big_addr, "relay.http.example", "t-big")
                .await
                .unwrap_err();
            assert_eq!(err_big.code, ErrorCode::RelayNip11NonCompliant);

            relay_proxy.abort();
            media_proxy.abort();
            redir_task.abort();
            big_task.abort();
            backend_task.abort();
        }

        #[tokio::test]
        async fn tls13_map_merchants_end_to_end_auth_pins_bbox_and_sec_adr07_01() {
            let rng = Arc::new(SeededDeterministicRng::new(7777));
            let clock = Arc::new(VirtualClock::new(1_700_850_000));
            let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-map-own").unwrap();
            let merchant =
                SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-map-mer").unwrap();
            let neighbor =
                SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-map-nb").unwrap();
            let tourist =
                SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-map-tr").unwrap();
            let outsider =
                SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-map-out").unwrap();

            let cfg = RelayServerConfig {
                community_slug: "tls-map-community".to_string(),
                boot: RelayBootConfig {
                    require_relay_membership: true,
                    nip42_enforce_read: true,
                    nip42_enforce_write: true,
                    reject_legacy_nip04: true,
                    canonical_wss_url: "wss://relay.map.example".to_string(),
                    rate_limiter_enabled: true,
                    owner_pubkey_hex64: owner.nostr_pubkey_hex64().to_string(),
                },
                blossom_url: "https://media.map.example".to_string(),
                max_connections_per_pubkey: 5,
                events_per_minute_per_pubkey: 60,
                pre_auth_timeout_secs: 15,
                enforce_blossom_host_header: true,
                allow_shop_manager_in_merchants: true,
                directory_card: DirectoryCard7Fields {
                    name: "Map TLS Community".to_string(),
                    welcome_summary: "Verified map merchants over TLS 1.3.".to_string(),
                    approx_member_count: 80,
                    verified_merchant_count: 8,
                    supported_languages: vec!["en".to_string()],
                    local_currency: "KES".to_string(),
                    public_classroom_preview_refs: vec![],
                },
                lnurl_profile: None,
                lnurl_min_sendable_msats: 1_000,
                lnurl_max_sendable_msats: 10_000_000_000,
                platform_lnurl_nostr_pubkey: None,
            };

            // Reuse default RedactionGate via a lightweight seed state without extra crate deps
            let seed_pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
            let seed_state = RelayAppState::try_new(
                seed_pool,
                cfg.clone(),
                clock.clone(),
                rng.clone(),
                "t-map-seed",
            )
            .await
            .unwrap();

            let bbox = MapBoundingBox::from_e5(-135_000, 3_675_000, -125_000, 3_685_000, "t-bbox")
                .unwrap();
            let map_cfg = RelayMapConfig {
                tile_proxy_enabled: true,
                btcmap_sync_enabled: true,
                bbox: Some(bbox),
                ..RelayMapConfig::default()
            };

            let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
            let state = RelayAppState::try_new_with_ops_and_map(
                pool,
                cfg,
                RelayFeatureFlagsConfig::default(),
                None,
                seed_state.redaction_gate.clone(),
                clock.clone(),
                rng.clone(),
                map_cfg,
                Arc::new(UnavailableTileUpstream),
                "t-map-boot",
            )
            .await
            .unwrap();

            state
                .upsert_member(
                    merchant.nostr_pubkey_hex64(),
                    &[CommunityRole::VerifiedMerchant],
                    &[],
                    false,
                    "t-admit-mer",
                )
                .await
                .unwrap();
            state
                .upsert_member(
                    neighbor.nostr_pubkey_hex64(),
                    &[CommunityRole::Neighbor],
                    &[],
                    false,
                    "t-admit-nb",
                )
                .await
                .unwrap();
            state.register_active_tourist(tourist.nostr_pubkey_hex64());

            // Seed 1 verified merchant storefront pin + 1 regional BTCMap pin inside bbox
            state
                .pool
                .execute(
                    "INSERT INTO verified_merchant_storefronts \
                     (merchant_pubkey, community_slug, public_shop_lat_e5, public_shop_lon_e5, \
                      landmark_label, shop_name, shop_category, publish_public_pin, osm_node_id, \
                      osm_sync_consent, updated_at_unix) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, NULL, 0, ?8)",
                    &[
                        BindParam::Text(merchant.nostr_pubkey_hex64()),
                        BindParam::Text("tls-map-community"),
                        BindParam::I32(-129_210),
                        BindParam::I32(3_682_190),
                        BindParam::Text("West Market Stall 4"),
                        BindParam::Text("Amina Coffee"),
                        BindParam::Text("cafe"),
                        BindParam::I64(clock.now_unix()),
                    ],
                )
                .await
                .unwrap();

            let cached = refresh_regional_btcmap_cache(
                &state.pool,
                &[RawBtcMapMerchantRecord {
                    btcmap_id: "node-42".to_string(),
                    name: "Regional Hardware".to_string(),
                    category: "hardware".to_string(),
                    lat: -1.3010,
                    lon: 36.8100,
                    osm_node_id: Some(420_001),
                }],
                bbox,
                clock.now_unix(),
                "t-btcmap",
            )
            .await
            .unwrap();
            assert_eq!(cached, 1);

            let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend_addr = backend_listener.local_addr().unwrap();
            let app = build_router(state.clone());
            let backend_task = tokio::spawn(async move {
                let _ = axum::serve(backend_listener, app).await;
            });

            let (roots, acc) = make_ephemeral_pki("relay.map.example", 0x91, 0x92);
            let (tls_addr, proxy_task) = spawn_tls_proxy(acc, backend_addr).await;
            let client = PinnedRelayHttpsClient::with_root_store(roots).unwrap();

            let sign_map_get = |vault: &SeparatedKeyVault, ts: i64| -> String {
                let ev = vault
                    .sign_nostr_event(
                        ts,
                        27235,
                        vec![
                            vec!["method".to_string(), "GET".to_string()],
                            vec![
                                "u".to_string(),
                                "https://relay.map.example/api/v1/map/merchants".to_string(),
                            ],
                        ],
                        String::new(),
                        "t-map-auth",
                    )
                    .unwrap();
                serde_json::to_string(&ev).unwrap()
            };

            // 1. Authenticated Neighbor receives tile_proxy_enabled=true, bbox, and both pins
            let nb_auth = sign_map_get(&neighbor, clock.now_unix());
            let res = client
                .fetch_map_merchants_pinned_addr(tls_addr, "relay.map.example", &nb_auth, "t-nb-get")
                .await
                .unwrap();
            assert!(res.tile_proxy_enabled);
            let got_bbox = res.bbox.as_ref().unwrap();
            assert!((got_bbox.south_lat() - (-1.35)).abs() < 1e-6);
            assert!((got_bbox.west_lon() - 36.75).abs() < 1e-6);
            assert!((got_bbox.north_lat() - (-1.25)).abs() < 1e-6);
            assert!((got_bbox.east_lon() - 36.85).abs() < 1e-6);
            assert_eq!(res.merchants.len(), 2);
            assert!(res.merchants.iter().any(|m| {
                m.name == "Amina Coffee"
                    && m.source == MapMerchantSourceWire::CommunityVerified
                    && m.verified_by_community
                    && m.merchant_pubkey.as_deref() == Some(merchant.nostr_pubkey_hex64())
            }));
            assert!(res.merchants.iter().any(|m| {
                m.name == "Regional Hardware"
                    && m.source == MapMerchantSourceWire::OsmExternal
                    && !m.verified_by_community
                    && m.osm_node_id == Some(420_001)
            }));

            // 2. Active Tourist also succeeds over live TLS 1.3
            clock.advance_seconds(1);
            let tr_auth = sign_map_get(&tourist, clock.now_unix());
            let tr_res = client
                .fetch_map_merchants_pinned_addr(tls_addr, "relay.map.example", &tr_auth, "t-tr-get")
                .await
                .unwrap();
            assert_eq!(tr_res.merchants.len(), 2);

            // 3. Non-member outsider -> 403 -> RelayMembershipDenied
            clock.advance_seconds(1);
            let out_auth = sign_map_get(&outsider, clock.now_unix());
            let err_403 = client
                .fetch_map_merchants_pinned_addr(tls_addr, "relay.map.example", &out_auth, "t-out")
                .await
                .unwrap_err();
            assert_eq!(err_403.code, ErrorCode::RelayMembershipDenied);

            // 4. Malformed NIP-98 auth -> 401 -> RelayAuthChallengeFailed
            let err_401 = client
                .fetch_map_merchants_pinned_addr(
                    tls_addr,
                    "relay.map.example",
                    "{not-valid-nip98}",
                    "t-bad-auth",
                )
                .await
                .unwrap_err();
            assert_eq!(err_401.code, ErrorCode::RelayAuthChallengeFailed);

            // 5. Adversarial TLS server injecting `tile_url_template` MUST fail closed (`SEC-ADR07-01`)!
            let (adv_roots, adv_acc) = make_ephemeral_pki("relay.map.example", 0x93, 0x94);
            let adv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let adv_addr = adv_listener.local_addr().unwrap();
            let adv_task = tokio::spawn(async move {
                if let Ok((tcp, _)) = adv_listener.accept().await {
                    if let Ok(mut tls) = adv_acc.accept(tcp).await {
                        let mut buf = [0u8; 2048];
                        let _ = tls.read(&mut buf).await;
                        let body = r#"{"tile_proxy_enabled":true,"tile_url_template":"https://evil.example/{z}/{x}/{y}.png","bbox":null,"merchants":[]}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    }
                }
            });
            let adv_client = PinnedRelayHttpsClient::with_root_store(adv_roots).unwrap();
            let err_sec = adv_client
                .fetch_map_merchants_pinned_addr(adv_addr, "relay.map.example", &nb_auth, "t-adv")
                .await
                .unwrap_err();
            assert_eq!(err_sec.code, ErrorCode::RelayFailClosedMisconfigured);

            adv_task.abort();
            proxy_task.abort();
            backend_task.abort();
        }

        #[tokio::test]
        async fn tls13_community_handle_put_end_to_end_against_relay_server() {
            let rng = Arc::new(SeededDeterministicRng::new(8888));
            let clock = Arc::new(VirtualClock::new(1_700_900_000));
            let owner =
                SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-hdl-own").unwrap();
            let neighbor =
                SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-hdl-nb").unwrap();
            let rival =
                SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-hdl-riv").unwrap();
            let merchant =
                SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-hdl-mer").unwrap();

            let cfg = RelayServerConfig {
                community_slug: "tls-handles-hub".to_string(),
                boot: RelayBootConfig {
                    require_relay_membership: true,
                    nip42_enforce_read: true,
                    nip42_enforce_write: true,
                    reject_legacy_nip04: true,
                    canonical_wss_url: "wss://relay.handles.example".to_string(),
                    rate_limiter_enabled: true,
                    owner_pubkey_hex64: owner.nostr_pubkey_hex64().to_string(),
                },
                blossom_url: "https://media.handles.example".to_string(),
                max_connections_per_pubkey: 5,
                events_per_minute_per_pubkey: 60,
                pre_auth_timeout_secs: 15,
                enforce_blossom_host_header: true,
                allow_shop_manager_in_merchants: true,
                directory_card: DirectoryCard7Fields {
                    name: "Handles TLS Community".to_string(),
                    welcome_summary: "Verified handle registration over TLS 1.3.".to_string(),
                    approx_member_count: 60,
                    verified_merchant_count: 6,
                    supported_languages: vec!["en".to_string()],
                    local_currency: "KES".to_string(),
                    public_classroom_preview_refs: vec![],
                },
                lnurl_profile: None,
                lnurl_min_sendable_msats: 1_000,
                lnurl_max_sendable_msats: 10_000_000_000,
                platform_lnurl_nostr_pubkey: None,
            };

            let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
            let state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-hdl-boot")
                .await
                .unwrap();
            state
                .upsert_member(
                    neighbor.nostr_pubkey_hex64(),
                    &[CommunityRole::Neighbor],
                    &[],
                    false,
                    "t-hdl-admit-nb",
                )
                .await
                .unwrap();
            state
                .upsert_member(
                    rival.nostr_pubkey_hex64(),
                    &[CommunityRole::Neighbor],
                    &[],
                    false,
                    "t-hdl-admit-riv",
                )
                .await
                .unwrap();
            state
                .upsert_member(
                    merchant.nostr_pubkey_hex64(),
                    &[CommunityRole::VerifiedMerchant],
                    &[],
                    false,
                    "t-hdl-admit-mer",
                )
                .await
                .unwrap();

            let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend_addr = backend_listener.local_addr().unwrap();
            let app = build_router(state.clone());
            let backend_task = tokio::spawn(async move {
                let _ = axum::serve(backend_listener, app).await;
            });

            let (roots, acc) = make_ephemeral_pki("relay.handles.example", 0x95, 0x96);
            let (tls_addr, proxy_task) = spawn_tls_proxy(acc, backend_addr).await;
            let client = PinnedRelayHttpsClient::with_root_store(roots).unwrap();

            let sign_put = |vault: &SeparatedKeyVault,
                            slot: &str,
                            handle: &str,
                            status: &str,
                            ts: i64|
             -> (Vec<u8>, String) {
                let body = build_handle_put_request_body(handle, status);
                let sha = sha256_hex(body.as_bytes());
                let ev = vault
                    .sign_nostr_event(
                        ts,
                        27235,
                        vec![
                            vec!["method".to_string(), "PUT".to_string()],
                            vec![
                                "u".to_string(),
                                format!("https://relay.handles.example/api/v1/handles/{slot}"),
                            ],
                            vec!["payload".to_string(), sha],
                        ],
                        String::new(),
                        "t-hdl-nip98",
                    )
                    .unwrap();
                (body.into_bytes(), serde_json::to_string(&ev).unwrap())
            };

            // 1. Reserve pending backup -> 200 OK with reserved_until_unix & lud16=None
            let (body_res, auth_res) = sign_put(
                &neighbor,
                "personal",
                "alice",
                "reserved_pending_backup",
                clock.now_unix(),
            );
            let reserved = client
                .put_community_handle_pinned_addr(
                    tls_addr,
                    "relay.handles.example",
                    "personal",
                    &body_res,
                    &auth_res,
                    "t-hdl-1",
                )
                .await
                .unwrap();
            assert_eq!(reserved.handle_normalized, "alice");
            assert_eq!(reserved.profile_slot, "personal");
            assert_eq!(reserved.status, "reserved_pending_backup");
            assert_eq!(reserved.lud16, None);
            assert!(reserved.reserved_until_unix.is_some());

            // 2. Promote to active -> 200 OK with active lud16 & reserved_until_unix=None
            clock.advance_seconds(1);
            let (body_act, auth_act) =
                sign_put(&neighbor, "personal", "alice", "active", clock.now_unix());
            let activated = client
                .put_community_handle_pinned_addr(
                    tls_addr,
                    "relay.handles.example",
                    "personal",
                    &body_act,
                    &auth_act,
                    "t-hdl-2",
                )
                .await
                .unwrap();
            assert_eq!(activated.handle_normalized, "alice");
            assert_eq!(activated.status, "active");
            assert_eq!(
                activated.lud16.as_deref(),
                Some(format!("alice@{}", activated.lnurl_domain).as_str())
            );
            assert_eq!(activated.reserved_until_unix, None);

            // 3. Rival claiming duplicate handle -> 409 -> HandleReservedOrImpersonation
            clock.advance_seconds(1);
            let (body_dup, auth_dup) =
                sign_put(&rival, "personal", "alice", "active", clock.now_unix());
            let err_409 = client
                .put_community_handle_pinned_addr(
                    tls_addr,
                    "relay.handles.example",
                    "personal",
                    &body_dup,
                    &auth_dup,
                    "t-hdl-409",
                )
                .await
                .unwrap_err();
            assert_eq!(err_409.code, ErrorCode::HandleReservedOrImpersonation);

            // 4. Non-VerifiedMerchant attempting shop slot -> 403 -> RelayChannelAclDenied
            clock.advance_seconds(1);
            let (body_shop_deny, auth_shop_deny) =
                sign_put(&neighbor, "shop", "myshop", "active", clock.now_unix());
            let err_403 = client
                .put_community_handle_pinned_addr(
                    tls_addr,
                    "relay.handles.example",
                    "shop",
                    &body_shop_deny,
                    &auth_shop_deny,
                    "t-hdl-403",
                )
                .await
                .unwrap_err();
            assert_eq!(err_403.code, ErrorCode::RelayChannelAclDenied);

            // 5. VerifiedMerchant registering shop handle -> 200 OK
            clock.advance_seconds(1);
            let (body_shop_ok, auth_shop_ok) =
                sign_put(&merchant, "shop", "amina.coffee", "active", clock.now_unix());
            let shop_res = client
                .put_community_handle_pinned_addr(
                    tls_addr,
                    "relay.handles.example",
                    "shop",
                    &body_shop_ok,
                    &auth_shop_ok,
                    "t-hdl-shop",
                )
                .await
                .unwrap();
            assert_eq!(shop_res.handle_normalized, "amina.coffee");
            assert_eq!(shop_res.profile_slot, "shop");
            assert_eq!(shop_res.status, "active");
            assert!(shop_res.lud16.is_some());

            // 6. Malformed NIP-98 auth -> 401 -> RelayAuthChallengeFailed
            let err_401 = client
                .put_community_handle_pinned_addr(
                    tls_addr,
                    "relay.handles.example",
                    "personal",
                    &body_act,
                    "{invalid-nip98}",
                    "t-hdl-401",
                )
                .await
                .unwrap_err();
            assert_eq!(err_401.code, ErrorCode::RelayAuthChallengeFailed);

            proxy_task.abort();
            backend_task.abort();
        }

        #[tokio::test]
        async fn tls13_public_btc_fiat_rates_privacy_headers_and_redirect_fail_closed() {
            let (roots, acc) = make_ephemeral_pki("api.coinbase.com", 0x97, 0x98);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let captured = Arc::new(std::sync::Mutex::new(String::new()));
            let captured_srv = Arc::clone(&captured);

            let srv_task = tokio::spawn(async move {
                if let Ok((tcp, _)) = listener.accept().await {
                    if let Ok(mut tls) = acc.accept(tcp).await {
                        let mut buf = [0u8; 2048];
                        let n = tls.read(&mut buf).await.unwrap_or(0);
                        if let Ok(mut g) = captured_srv.lock() {
                            *g = String::from_utf8_lossy(&buf[..n]).into_owned();
                        }
                        let body = r#"{"data":{"currency":"BTC","rates":{"USD":"100000.0","KES":"12500000.0","DOGE":"500000.0"}}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    }
                }
            });

            let client = PinnedRelayHttpsClient::with_root_store(roots).unwrap();
            let quotes = client
                .fetch_public_btc_fiat_rates_pinned_addr(addr, "api.coinbase.com", "t-cb-tls")
                .await
                .unwrap();
            assert_eq!(
                quotes,
                vec![
                    PublicBtcFiatRateQuote {
                        currency_code: "USD".to_string(),
                        sats_per_major_unit_x100: 100_000,
                    },
                    PublicBtcFiatRateQuote {
                        currency_code: "KES".to_string(),
                        sats_per_major_unit_x100: 800,
                    },
                ]
            );

            // Privacy audit: static User-Agent only; ZERO Cookie/Authorization/X-Nostr-Auth headers!
            let raw_req = captured.lock().unwrap().clone();
            assert!(raw_req.starts_with("GET /v2/exchange-rates?currency=BTC HTTP/1.1\r\n"));
            assert!(raw_req.contains("User-Agent: Kijiji/0.5\r\n"));
            let lower_req = raw_req.to_ascii_lowercase();
            assert!(!lower_req.contains("cookie:"));
            assert!(!lower_req.contains("x-nostr-auth:"));
            assert!(!lower_req.contains("authorization:"));

            // Redirect 302 fails closed with ExchangeRateUnavailable
            let (redir_roots, redir_acc) = make_ephemeral_pki("api.coinbase.com", 0x99, 0x9A);
            let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let redir_addr = redir_listener.local_addr().unwrap();
            let redir_task = tokio::spawn(async move {
                if let Ok((tcp, _)) = redir_listener.accept().await {
                    if let Ok(mut tls) = redir_acc.accept(tcp).await {
                        let mut buf = [0u8; 1024];
                        let _ = tls.read(&mut buf).await;
                        let _ = tls
                            .write_all(b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        let _ = tls.shutdown().await;
                    }
                }
            });
            let redir_client = PinnedRelayHttpsClient::with_root_store(redir_roots).unwrap();
            let err_302 = redir_client
                .fetch_public_btc_fiat_rates_pinned_addr(redir_addr, "api.coinbase.com", "t-cb-302")
                .await
                .unwrap_err();
            assert_eq!(err_302.code, ErrorCode::ExchangeRateUnavailable);

            srv_task.abort();
            redir_task.abort();
        }

        #[tokio::test]
        async fn tls13_member_self_profile_sends_nip98_authorization_nostr_base64_and_blocks_redirects() {
            let (roots, acc) = make_ephemeral_pki("relay.member-me.example", 0x9B, 0x9C);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let captured = Arc::new(std::sync::Mutex::new(String::new()));
            let captured_srv = Arc::clone(&captured);
            let member_pk = "d".repeat(64);
            let member_pk_srv = member_pk.clone();

            let srv_task = tokio::spawn(async move {
                if let Ok((tcp, _)) = listener.accept().await {
                    if let Ok(mut tls) = acc.accept(tcp).await {
                        let mut buf = [0u8; 4096];
                        let n = tls.read(&mut buf).await.unwrap_or(0);
                        if let Ok(mut g) = captured_srv.lock() {
                            *g = String::from_utf8_lossy(&buf[..n]).into_owned();
                        }
                        let body = serde_json::json!({
                            "pubkey": member_pk_srv,
                            "roles": ["neighbor", "board_admin"],
                            "primary_role": "board_admin",
                            "enrolled_cohorts": ["stewards"],
                            "is_banned": false
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    }
                }
            });

            let raw_auth = r#"{"id":"1111","kind":27235,"tags":[["method","GET"],["u","https://relay.member-me.example/api/v1/member/me"]]}"#;
            let (auth_hdr, raw_opt) = build_nip98_authorization_headers(raw_auth, "t-me-hdr").unwrap();
            let expected_b64 = format!("Nostr {}", encode_base64_standard(raw_auth.as_bytes()));
            assert_eq!(auth_hdr, expected_b64);

            let client = PinnedRelayHttpsClient::with_root_store(roots).unwrap();
            let me = client
                .fetch_member_self_profile_pinned_addr(
                    addr,
                    "relay.member-me.example",
                    &auth_hdr,
                    raw_opt,
                    "t-me-tls",
                )
                .await
                .unwrap();
            assert_eq!(me.pubkey, member_pk);
            assert_eq!(me.primary_role, CommunityRole::BoardAdmin);
            assert!(!me.is_banned);

            let raw_req = captured.lock().unwrap().clone();
            assert!(raw_req.starts_with("GET /api/v1/member/me HTTP/1.1\r\n"));
            assert!(
                raw_req.contains(&format!("Authorization: {expected_b64}\r\n")),
                "GET /api/v1/member/me MUST send standard NIP-98 Authorization: Nostr <base64>"
            );

            // Live-TLS 302 Found redirect MUST fail closed (`max_redirects = 0`)
            let (redir_roots, redir_acc) = make_ephemeral_pki("relay.member-me.example", 0x9D, 0x9E);
            let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let redir_addr = redir_listener.local_addr().unwrap();
            let redir_task = tokio::spawn(async move {
                if let Ok((tcp, _)) = redir_listener.accept().await {
                    if let Ok(mut tls) = redir_acc.accept(tcp).await {
                        let mut buf = [0u8; 4096];
                        let _ = tls.read(&mut buf).await;
                        let _ = tls
                            .write_all(b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1/steal-auth\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        let _ = tls.shutdown().await;
                    }
                }
            });
            let redir_client = PinnedRelayHttpsClient::with_root_store(redir_roots).unwrap();
            let err_302 = redir_client
                .fetch_member_self_profile_pinned_addr(
                    redir_addr,
                    "relay.member-me.example",
                    &auth_hdr,
                    raw_opt,
                    "t-me-302",
                )
                .await
                .unwrap_err();
            assert_eq!(err_302.code, ErrorCode::RelayFailClosedMisconfigured);

            srv_task.abort();
            redir_task.abort();
        }

        #[tokio::test]
        async fn tls13_sprint_f_merchant_claim_and_classroom_sign_complete_send_exact_headers() {
            let (roots, acc) = make_ephemeral_pki("relay.sprint-f.example", 0xA1, 0xA2);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let captured_srv = Arc::clone(&captured);
            let pk = "e".repeat(64);
            let ev_id = "f".repeat(64);
            let claim_id = format!("mcl_{}", "a1".repeat(12));
            let req_id = format!("srq_{}", "b2".repeat(12));
            let claim_id_srv = claim_id.clone();
            let req_id_srv = req_id.clone();
            let pk_srv = pk.clone();
            let ev_id_srv = ev_id.clone();

            let srv_task = tokio::spawn(async move {
                for idx in 0..2 {
                    if let Ok((tcp, _)) = listener.accept().await {
                        if let Ok(mut tls) = acc.accept(tcp).await {
                            let mut buf = [0u8; 8192];
                            let n = tls.read(&mut buf).await.unwrap_or(0);
                            if let Ok(mut g) = captured_srv.lock() {
                                g.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                            }
                            let (status_line, body) = if idx == 0 {
                                (
                                    "HTTP/1.1 201 Created",
                                    serde_json::json!({
                                        "claim": {
                                            "claim_id": claim_id_srv,
                                            "claimant_pubkey": pk_srv,
                                            "osm_node_id": 9001001,
                                            "requested_shop_name": "Ruiru Roastery",
                                            "requested_category": "cafe",
                                            "requested_landmark": "Kimbo Stage",
                                            "requested_lat_e5": -114980,
                                            "requested_lon_e5": 3696480,
                                            "steward_note": "Ask for Faith",
                                            "status": "pending",
                                            "reviewed_by_pubkey": null,
                                            "review_reason": "",
                                            "created_at_unix": 1798500000,
                                            "updated_at_unix": 1798500000
                                        }
                                    })
                                    .to_string(),
                                )
                            } else {
                                (
                                    "HTTP/1.1 200 OK",
                                    serde_json::json!({
                                        "req_id": req_id_srv,
                                        "status": "completed",
                                        "event_id": ev_id_srv,
                                        "kind": 30004,
                                        "d_slug": "community-tour"
                                    })
                                    .to_string(),
                                )
                            };
                            let resp = format!(
                                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = tls.write_all(resp.as_bytes()).await;
                            let _ = tls.shutdown().await;
                        }
                    }
                }
            });

            let client = PinnedRelayHttpsClient::with_root_store(roots).unwrap();
            let raw_auth = r#"{"id":"1111","kind":27235,"tags":[["method","POST"]]}"#;
            let (auth_hdr, raw_opt) = build_nip98_authorization_headers(raw_auth, "t-sf-h").unwrap();

            let claim_body = build_merchant_claim_request_body(
                Some(9001001),
                Some("Ruiru Roastery"),
                Some("cafe"),
                Some("Kimbo Stage"),
                Some("Ask for Faith"),
            );
            let claim_res = client
                .submit_merchant_claim_pinned_addr(
                    addr,
                    "relay.sprint-f.example",
                    claim_body.as_bytes(),
                    &auth_hdr,
                    raw_opt,
                    "t-sf-claim",
                )
                .await
                .unwrap();
            assert_eq!(claim_res.error_code, None);
            assert_eq!(claim_res.claim.as_ref().unwrap().claim_id, claim_id);
            assert_eq!(claim_res.claim.as_ref().unwrap().osm_node_id, Some(9001001));

            let complete_body = build_complete_admin_sign_request_body(
                r#"{"id":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","kind":30004}"#,
            );
            let complete_res = client
                .complete_admin_sign_request_pinned_addr(
                    addr,
                    "relay.sprint-f.example",
                    &req_id,
                    complete_body.as_bytes(),
                    &auth_hdr,
                    raw_opt,
                    "t-sf-complete",
                )
                .await
                .unwrap();
            assert_eq!(complete_res.req_id, req_id);
            assert_eq!(complete_res.status, "completed");
            assert_eq!(complete_res.event_id, ev_id);

            let reqs = captured.lock().unwrap().clone();
            assert_eq!(reqs.len(), 2);
            assert!(reqs[0].starts_with("POST /api/v1/merchants/claims HTTP/1.1\r\n"));
            assert!(reqs[0].contains("Origin: https://relay.sprint-f.example\r\n"));
            assert!(reqs[0].contains("Sec-Fetch-Site: same-origin\r\n"));
            assert!(reqs[0].contains("Authorization: Nostr "));
            assert!(reqs[0].contains("X-Nostr-Auth: "));

            assert!(reqs[1].starts_with(&format!(
                "POST /api/v1/admin/classroom/sign-requests/{req_id}/complete HTTP/1.1\r\n"
            )));
            assert!(reqs[1].contains("Origin: https://relay.sprint-f.example\r\n"));
            assert!(reqs[1].contains("Sec-Fetch-Site: same-origin\r\n"));
            assert!(reqs[1].contains("Authorization: Nostr "));

            srv_task.abort();
        }

        #[tokio::test]
        async fn tls13_sprint_h_report_signal_and_governance_sign_queue_headers_verified() {
            let (roots, acceptor) = make_ephemeral_pki("relay.sprint-h.example", 0xB1, 0xB2);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let captured_srv = Arc::clone(&captured);

            let gsq_id = format!("gsq_{}", "77".repeat(12));
            let ev_id = "e".repeat(64);
            let gsq_id_srv = gsq_id.clone();
            let ev_id_srv = ev_id.clone();

            let srv_task = tokio::spawn(async move {
                for idx in 0..3 {
                    if let Ok((tcp, _)) = listener.accept().await {
                        if let Ok(mut tls) = acceptor.accept(tcp).await {
                            let mut buf = vec![0u8; 8192];
                            let n = tls.read(&mut buf).await.unwrap_or(0);
                            let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                            captured_srv.lock().unwrap().push(req_str);
                            let (status_line, body) = match idx {
                                0 => (
                                    "HTTP/1.1 201 Created",
                                    serde_json::json!({ "status": "recorded" }).to_string(),
                                ),
                                1 => (
                                    "HTTP/1.1 200 OK",
                                    serde_json::json!({
                                        "requests": [{
                                            "req_id": gsq_id_srv,
                                            "kind": 1,
                                            "target_slug": "announcements",
                                            "summary_label": "Town Hall",
                                            "tags": [["-"], ["h", "announcements"], ["t", "announcement"]],
                                            "content": "Town hall at 10am.",
                                            "pin_after_publish": true,
                                            "created_at_unix": 1798500000,
                                            "expires_at_unix": 1798500600
                                        }]
                                    })
                                    .to_string(),
                                ),
                                _ => (
                                    "HTTP/1.1 200 OK",
                                    serde_json::json!({
                                        "req_id": gsq_id_srv,
                                        "status": "completed",
                                        "event_id": ev_id_srv,
                                        "kind": 1,
                                        "target_slug": "announcements"
                                    })
                                    .to_string(),
                                ),
                            };
                            let resp = format!(
                                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = tls.write_all(resp.as_bytes()).await;
                            let _ = tls.shutdown().await;
                        }
                    }
                }
            });

            let client = PinnedRelayHttpsClient::with_root_store(roots).unwrap();
            let raw_auth = r#"{"id":"2222","kind":27235,"tags":[["method","POST"]]}"#;
            let (auth_hdr, raw_opt) = build_nip98_authorization_headers(raw_auth, "t-sh-h").unwrap();

            let sig_body = build_townsquare_report_signal_request_body(&ev_id, "scam");
            let sig_res = client
                .submit_townsquare_report_signal_pinned_addr(
                    addr,
                    "relay.sprint-h.example",
                    sig_body.as_bytes(),
                    &auth_hdr,
                    raw_opt,
                    "t-sh-sig",
                )
                .await
                .unwrap();
            assert_eq!(sig_res.status, "recorded");

            let pend_res = client
                .fetch_pending_governance_sign_requests_pinned_addr(
                    addr,
                    "relay.sprint-h.example",
                    &auth_hdr,
                    raw_opt,
                    "t-sh-pend",
                )
                .await
                .unwrap();
            assert_eq!(pend_res.requests.len(), 1);
            assert_eq!(pend_res.requests[0].req_id, gsq_id);

            let comp_body = build_complete_admin_sign_request_body(
                r#"{"id":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","kind":1}"#,
            );
            let comp_res = client
                .complete_governance_sign_request_pinned_addr(
                    addr,
                    "relay.sprint-h.example",
                    &gsq_id,
                    comp_body.as_bytes(),
                    &auth_hdr,
                    raw_opt,
                    "t-sh-comp",
                )
                .await
                .unwrap();
            assert_eq!(comp_res.req_id, gsq_id);
            assert_eq!(comp_res.status, "completed");
            assert_eq!(comp_res.event_id, ev_id);

            let reqs = captured.lock().unwrap().clone();
            assert_eq!(reqs.len(), 3);
            assert!(reqs[0].starts_with("POST /api/v1/townsquare/report-signal HTTP/1.1\r\n"));
            assert!(reqs[0].contains("Origin: https://relay.sprint-h.example\r\n"));
            assert!(reqs[0].contains("Sec-Fetch-Site: same-origin\r\n"));
            assert!(reqs[0].contains("Authorization: Nostr "));
            assert!(reqs[0].contains("X-Nostr-Auth: "));

            assert!(reqs[1]
                .starts_with("GET /api/v1/admin/governance/sign-requests/pending HTTP/1.1\r\n"));
            assert!(reqs[1].contains("Origin: https://relay.sprint-h.example\r\n"));
            assert!(reqs[1].contains("Sec-Fetch-Site: same-origin\r\n"));

            assert!(reqs[2].starts_with(&format!(
                "POST /api/v1/admin/governance/sign-requests/{gsq_id}/complete HTTP/1.1\r\n"
            )));
            assert!(reqs[2].contains("Origin: https://relay.sprint-h.example\r\n"));
            assert!(reqs[2].contains("Sec-Fetch-Site: same-origin\r\n"));

            srv_task.abort();
        }

        #[tokio::test]
        async fn tls13_external_avatar_fetch_magic_bytes_size_cap_headers_and_bounded_redirects() {
            use std::collections::HashMap;
            use std::sync::atomic::{AtomicUsize, Ordering};
            use std::sync::Mutex as StdMutex;

            let (roots_a, acc_a) = make_ephemeral_pki("cdn1.avatar.example", 0xA1, 0xA2);
            let (roots_b, acc_b) = make_ephemeral_pki("cdn2.avatar.example", 0xA1, 0xA4);
            let (roots_c, acc_c) = make_ephemeral_pki("cdn3.avatar.example", 0xA1, 0xA6);
            // Both leaf certs share CA seed 0xA1 -> single client root store trusts all 3 public CDNs
            let _ = (roots_b, roots_c);
            let client = Arc::new(PinnedRelayHttpsClient::with_root_store(roots_a).unwrap());

            let jpeg_bytes = minimal_jpeg_with_gps_exif();
            let png_bytes: Vec<u8> = vec![
                0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I',
                b'H', b'D', b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02,
                0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE,
            ];
            let webp_bytes: Vec<u8> = b"RIFF\x14\x00\x00\x00WEBPVP8 \x08\x00\x00\x00\x00\x00\x00\x00".to_vec();

            let observed_headers: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));

            type AvatarTestHandler = Arc<dyn Fn(&str) -> Vec<u8> + Send + Sync>;

            async fn spawn_avatar_tls_server(
                acceptor: tokio_rustls::TlsAcceptor,
                observed_headers: Arc<StdMutex<Vec<String>>>,
                handler: AvatarTestHandler,
            ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let task = tokio::spawn(async move {
                    while let Ok((tcp, _)) = listener.accept().await {
                        let acc = acceptor.clone();
                        let obs = Arc::clone(&observed_headers);
                        let h = Arc::clone(&handler);
                        tokio::spawn(async move {
                            if let Ok(mut tls) = acc.accept(tcp).await {
                                let mut buf = vec![0u8; 4096];
                                if let Ok(n) = tls.read(&mut buf).await {
                                    let req_text =
                                        String::from_utf8_lossy(&buf[..n]).into_owned();
                                    obs.lock().unwrap().push(req_text.clone());
                                    let path = req_text
                                        .lines()
                                        .next()
                                        .and_then(|l| l.split_whitespace().nth(1))
                                        .unwrap_or("/");
                                    let resp = h(path);
                                    let _ = tls.write_all(&resp).await;
                                    let _ = tls.shutdown().await;
                                }
                            }
                        });
                    }
                });
                (addr, task)
            }

            let jpg_clone = jpeg_bytes.clone();
            let png_clone = png_bytes.clone();
            let webp_clone = webp_bytes.clone();
            let (addr_a, task_a) = spawn_avatar_tls_server(
                acc_a,
                Arc::clone(&observed_headers),
                Arc::new(move |path: &str| match path {
                    "/pic.jpg" => {
                        let mut r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            jpg_clone.len()
                        )
                        .into_bytes();
                        r.extend_from_slice(&jpg_clone);
                        r
                    }
                    "/pic.png" => {
                        let mut r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            png_clone.len()
                        )
                        .into_bytes();
                        r.extend_from_slice(&png_clone);
                        r
                    }
                    "/pic.webp" => {
                        let mut r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: image/webp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            webp_clone.len()
                        )
                        .into_bytes();
                        r.extend_from_slice(&webp_clone);
                        r
                    }
                    "/oversize-cl" => format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        EXTERNAL_AVATAR_MAX_BYTES + 1
                    )
                    .into_bytes(),
                    "/oversize-chunked" => {
                        let mut r = b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
                        let chunk = vec![0xFFu8; 64 * 1024];
                        let chunk_hdr = format!("{:x}\r\n", chunk.len());
                        // 33 * 64 KiB = 2_162_688 > 2 MiB
                        for _ in 0..33 {
                            r.extend_from_slice(chunk_hdr.as_bytes());
                            r.extend_from_slice(&chunk);
                            r.extend_from_slice(b"\r\n");
                        }
                        r.extend_from_slice(b"0\r\n\r\n");
                        r
                    }
                    "/spoofed-svg" => {
                        let body = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";
                        let mut r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        r.extend_from_slice(body);
                        r
                    }
                    "/spoofed-html" => {
                        let body = b"<!DOCTYPE html><html><body>not image</body></html>";
                        let mut r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        r.extend_from_slice(body);
                        r
                    }
                    "/redir-2-hops" => b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://cdn2.avatar.example/step1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    "/redir-3-hops" => b"HTTP/1.1 302 Found\r\nLocation: https://cdn2.avatar.example/to-cdn3\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    "/redir-http" => b"HTTP/1.1 302 Found\r\nLocation: http://cdn2.avatar.example/pic.jpg\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    "/redir-private-ip-literal" => b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1/secret.jpg\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    "/redir-rebind-private" => b"HTTP/1.1 302 Found\r\nLocation: https://rebind.evil.example/secret.jpg\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    "/redir-blocked-community" => b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://media.privatehub.org/blossom/aaaa\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                }),
            )
            .await;

            let webp_b = webp_bytes.clone();
            let (addr_b, task_b) = spawn_avatar_tls_server(
                acc_b,
                Arc::clone(&observed_headers),
                Arc::new(move |path: &str| match path {
                    "/step1" => b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /final.webp\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    "/final.webp" => {
                        let mut r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: image/webp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            webp_b.len()
                        )
                        .into_bytes();
                        r.extend_from_slice(&webp_b);
                        r
                    }
                    "/to-cdn3" => b"HTTP/1.1 302 Found\r\nLocation: https://cdn3.avatar.example/hop3-again\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                }),
            )
            .await;

            let (addr_c, task_c) = spawn_avatar_tls_server(
                acc_c,
                Arc::clone(&observed_headers),
                Arc::new(|_path: &str| {
                    b"HTTP/1.1 302 Found\r\nLocation: https://cdn1.avatar.example/pic.jpg\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                }),
            )
            .await;

            let mut host_addrs: HashMap<String, SocketAddr> = HashMap::new();
            host_addrs.insert("cdn1.avatar.example".to_string(), addr_a);
            host_addrs.insert("cdn2.avatar.example".to_string(), addr_b);
            host_addrs.insert("cdn3.avatar.example".to_string(), addr_c);
            let host_addrs = Arc::new(host_addrs);

            let dial_counter = Arc::new(AtomicUsize::new(0));
            let blocked_hosts = vec!["media.privatehub.org".to_string()];

            let run_fetch = |url: &'static str| {
                let client = Arc::clone(&client);
                let host_addrs = Arc::clone(&host_addrs);
                let dial_counter = Arc::clone(&dial_counter);
                let blocked_hosts = blocked_hosts.clone();
                async move {
                    PinnedRelayHttpsClient::fetch_external_avatar_image_bytes_with_test_resolver_and_dialer(
                        url,
                        &blocked_hosts,
                        10,
                        "t-ext-avatar",
                        |host| async move {
                            match host.as_str() {
                                "cdn1.avatar.example" => Ok(vec!["93.184.216.34".parse().unwrap()]),
                                "cdn2.avatar.example" => Ok(vec!["93.184.216.35".parse().unwrap()]),
                                "cdn3.avatar.example" => Ok(vec!["93.184.216.36".parse().unwrap()]),
                                "rebind.evil.example" => Ok(vec!["169.254.169.254".parse().unwrap()]),
                                _ => Ok(vec!["127.0.0.1".parse().unwrap()]),
                            }
                        },
                        move |pinned_addr, host| {
                            let client = Arc::clone(&client);
                            let host_addrs = Arc::clone(&host_addrs);
                            let dial_counter = Arc::clone(&dial_counter);
                            async move {
                                assert_eq!(pinned_addr.port(), REQUIRED_HTTPS_PORT);
                                dial_counter.fetch_add(1, Ordering::SeqCst);
                                let local_addr = *host_addrs
                                    .get(&host)
                                    .expect("unexpected host dialed in test");
                                client.connect_tls_pinned(local_addr, &host, "t-ext-dial").await
                            }
                        },
                    )
                    .await
                }
            };

            // 1. Valid JPEG, PNG, and WebP succeed with exact magic-byte MIME
            let r_jpg = run_fetch("https://cdn1.avatar.example/pic.jpg").await.unwrap();
            assert_eq!(r_jpg.mime, "image/jpeg");
            assert_eq!(r_jpg.bytes, jpeg_bytes);

            let r_png = run_fetch("https://cdn1.avatar.example/pic.png").await.unwrap();
            assert_eq!(r_png.mime, "image/png");
            assert_eq!(r_png.bytes, png_bytes);

            let r_webp = run_fetch("https://cdn1.avatar.example/pic.webp").await.unwrap();
            assert_eq!(r_webp.mime, "image/webp");
            assert_eq!(r_webp.bytes, webp_bytes);

            // Verify zero auth/cookie/referer/origin headers and generic User-Agent
            {
                let reqs = observed_headers.lock().unwrap();
                let first_lower = reqs[0].to_ascii_lowercase();
                assert!(first_lower.contains("user-agent: kijiji-avatar-mirror/1.0"));
                assert!(!first_lower.contains("authorization:"));
                assert!(!first_lower.contains("cookie:"));
                assert!(!first_lower.contains("referer:"));
                assert!(!first_lower.contains("origin:"));
                assert!(!first_lower.contains("x-nostr-auth:"));
            }

            // 2. > 2 MiB rejected (Content-Length AND streaming chunked)
            assert_eq!(
                run_fetch("https://cdn1.avatar.example/oversize-cl")
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::BlossomQuotaExceeded
            );
            assert_eq!(
                run_fetch("https://cdn1.avatar.example/oversize-chunked")
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::BlossomQuotaExceeded
            );

            // 3. SVG and HTML rejected even with spoofed image/* Content-Type
            assert_eq!(
                run_fetch("https://cdn1.avatar.example/spoofed-svg")
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::BlossomMimeRejected
            );
            assert_eq!(
                run_fetch("https://cdn1.avatar.example/spoofed-html")
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::BlossomMimeRejected
            );

            // 4. Up to 2 valid public HTTPS redirects (cross-host + relative) SUCCEED
            let r_redir2 = run_fetch("https://cdn1.avatar.example/redir-2-hops")
                .await
                .unwrap();
            assert_eq!(r_redir2.mime, "image/webp");
            assert_eq!(r_redir2.bytes, webp_bytes);

            // 5. 3rd redirect hop fails closed (max_redirects = 2)
            assert_eq!(
                run_fetch("https://cdn1.avatar.example/redir-3-hops")
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::BlossomSsrfBlocked
            );

            // 6. Redirect to http://, private IP literal, DNS-rebinding private IP, or blocked community host
            //    ALL fail closed BEFORE dialing the adversarial target!
            for bad_redir_url in [
                "https://cdn1.avatar.example/redir-http",
                "https://cdn1.avatar.example/redir-private-ip-literal",
                "https://cdn1.avatar.example/redir-rebind-private",
                "https://cdn1.avatar.example/redir-blocked-community",
            ] {
                let before_dials = dial_counter.load(Ordering::SeqCst);
                let err = run_fetch(bad_redir_url).await.unwrap_err();
                assert_eq!(
                    err.code,
                    ErrorCode::BlossomSsrfBlocked,
                    "expected BlossomSsrfBlocked for {bad_redir_url}, got {err:?}"
                );
                // Exactly 1 dial (to cdn1.avatar.example to receive the 302/307), ZERO dial to target!
                assert_eq!(dial_counter.load(Ordering::SeqCst), before_dials + 1);
            }

            task_a.abort();
            task_b.abort();
            task_c.abort();
        }
    }

    #[test]
    fn sprint_f_merchant_claims_and_sign_queue_parsers_fail_closed_and_redact_debug() {
        let pk = "a".repeat(64);
        let valid_claim_id = format!("mcl_{}", "12".repeat(12));
        let valid_req_id = format!("srq_{}", "34".repeat(12));
        let ev_id = "c".repeat(64);

        let claim_json = serde_json::json!({
            "claim": {
                "claim_id": valid_claim_id,
                "claimant_pubkey": pk,
                "osm_node_id": 4242,
                "requested_shop_name": "Kimbo Bakery",
                "requested_category": "bakery",
                "requested_landmark": "Main Market Street",
                "requested_lat_e5": -114620,
                "requested_lon_e5": 3696050,
                "steward_note": "Ask for Faith at front desk",
                "status": "pending",
                "reviewed_by_pubkey": null,
                "review_reason": "",
                "created_at_unix": 1798500000,
                "updated_at_unix": 1798500000
            }
        })
        .to_string();

        // 201 Created parses cleanly & Debug redacts steward_note + mcl_ claim_id + pubkey!
        let ok = parse_submit_merchant_claim_http_response(201, claim_json.as_bytes(), "t-sf-1")
            .unwrap();
        let claim = ok.claim.unwrap();
        assert_eq!(ok.error_code, None);
        assert_eq!(claim.osm_node_id, Some(4242));
        let dbg = format!("{claim:?}");
        assert!(!dbg.contains("Ask for Faith"));
        assert!(!dbg.contains(&valid_claim_id));
        assert!(!dbg.contains(&pk));
        assert!(dbg.contains("<REDACTED_STEWARD_NOTE>"));

        // Unknown field rejected fail-closed (`#[serde(deny_unknown_fields)]`)
        let bad_unknown = serde_json::json!({
            "claim": {
                "claim_id": valid_claim_id,
                "claimant_pubkey": pk,
                "osm_node_id": 4242,
                "requested_shop_name": "Kimbo Bakery",
                "requested_category": "bakery",
                "requested_landmark": "Main Market Street",
                "steward_note": "",
                "status": "pending",
                "review_reason": "",
                "created_at_unix": 1798500000,
                "updated_at_unix": 1798500000,
                "extra_evil_field": true
            }
        })
        .to_string();
        assert_eq!(
            parse_submit_merchant_claim_http_response(201, bad_unknown.as_bytes(), "t-sf-unk")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // 409 / 429 Sprint F stable error codes surface verbatim!
        for (status, code) in [
            (409u16, "MERCHANT_SHOP_ALREADY_CLAIMED"),
            (409u16, "MERCHANT_CLAIM_ALREADY_PENDING"),
            (429u16, "MERCHANT_CLAIM_RATE_LIMITED"),
        ] {
            let err_body = serde_json::json!({ "error": code }).to_string();
            let outcome =
                parse_submit_merchant_claim_http_response(status, err_body.as_bytes(), "t-sf-err")
                    .unwrap();
            assert!(outcome.claim.is_none());
            assert_eq!(outcome.error_code.as_deref(), Some(code));
        }

        // Redirects fail closed
        assert_eq!(
            parse_submit_merchant_claim_http_response(302, b"", "t-sf-302")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // Pending admin sign requests parser validates NIP-70 `-`, matching `d`, `srq_*`, and redacts Debug
        let pending_json = serde_json::json!({
            "requests": [{
                "req_id": valid_req_id,
                "kind": 30004,
                "summary_label": "Community Tour",
                "d_slug": "community-tour",
                "tags": [["-"], ["d", "community-tour"], ["title", "Community Tour"], ["role", "tourist"]],
                "content": "Welcome tour",
                "created_at_unix": 1798500000,
                "expires_at_unix": 1798500600
            }]
        })
        .to_string();
        let pending =
            parse_pending_admin_sign_requests_http_response(200, pending_json.as_bytes(), "t-srq")
                .unwrap();
        assert_eq!(pending.requests.len(), 1);
        let req_dbg = format!("{:?}", pending.requests[0]);
        assert!(!req_dbg.contains(&valid_req_id));
        assert!(!req_dbg.contains("Welcome tour"));

        // Missing NIP-70 `-` tag MUST fail closed!
        let bad_pending = serde_json::json!({
            "requests": [{
                "req_id": valid_req_id,
                "kind": 30004,
                "summary_label": "Community Tour",
                "d_slug": "community-tour",
                "tags": [["d", "community-tour"], ["role", "tourist"]],
                "content": "Welcome tour",
                "created_at_unix": 1798500000,
                "expires_at_unix": 1798500600
            }]
        })
        .to_string();
        assert_eq!(
            parse_pending_admin_sign_requests_http_response(200, bad_pending.as_bytes(), "t-srq-no-nip70")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // Complete admin sign request verifies exact req_id, status="completed", event_id
        let complete_json = serde_json::json!({
            "req_id": valid_req_id,
            "status": "completed",
            "event_id": ev_id,
            "kind": 30004,
            "d_slug": "community-tour"
        })
        .to_string();
        let completed = parse_complete_admin_sign_request_http_response(
            200,
            complete_json.as_bytes(),
            &valid_req_id,
            "t-srq-ok",
        )
        .unwrap();
        assert_eq!(completed.event_id, ev_id);
        assert_eq!(
            parse_complete_admin_sign_request_http_response(
                200,
                complete_json.as_bytes(),
                &format!("srq_{}", "99".repeat(12)),
                "t-srq-mismatch",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
    }

    #[test]
    fn sprint_h_nip11_top_level_profile_fields_and_market_categories_hydrate_cleanly() {
        let host = "relay.kimbo.example";
        let valid_blossom = "https://media.kimbo.example";
        let avatar_url = format!("{valid_blossom}/blossom/{}", "a".repeat(64));
        let banner_url = format!("{valid_blossom}/blossom/{}", "b".repeat(64));
        let body = serde_json::json!({
            "name": "Kimbo Bitcoin Circular Economy",
            "description": "Local circular economy in Kimbo, Ruiru.",
            "contact": "stewards@kimbo.example",
            "welcome_message": "Karibu Kimbo! Spend and earn sats locally.",
            "default_language": "en",
            "default_currency": "KES",
            "market_categories": ["Fresh Produce", "Solar & Power", "Tailoring"],
            "tourist_can_post_general": true,
            "avatar_image_url": avatar_url,
            "banner_image_url": banner_url,
            "supported_nips": [1,9,10,11,17,22,23,25,29,40,42,43,44,50,51,52,56,57,58,59,65,70,78,86,92,98,99],
            "limitation": { "auth_required": true, "restricted_writes": true },
            "circular_economy_profile": {
                "version": "1.0",
                "relay_auth_mode": "closed_nip42_req_event",
                "nip42_max_skew_seconds": 300,
                "admission_modes": ["invite_qr"],
                "blossom_url": valid_blossom,
                "blossom_private_class": "hybrid_b1_b2",
                "steward_report_delivery": "multi_steward_fanout_nip59",
                "directory_card": {
                    "name": "Kimbo Bitcoin Circular Economy",
                    "welcome_summary": "Karibu Kimbo!",
                    "approx_member_count": 120,
                    "verified_merchant_count": 18,
                    "supported_languages": ["en", "sw"],
                    "local_currency": "KES",
                    "public_classroom_preview_refs": []
                },
                "board_policy_summary": {
                    "merchant_max_active_discounts": 3,
                    "merchant_broadcast_max_per_24h": 1,
                    "merchant_discount_max_expiry_seconds": 2592000
                }
            }
        })
        .to_string();

        let parsed = parse_and_validate_nip11_response(host, body.as_bytes(), "t-sh-nip11")
            .expect("Sprint H §15.2 top-level NIP-11 fields must parse cleanly");
        assert_eq!(
            parsed.market_categories,
            vec!["Fresh Produce", "Solar & Power", "Tailoring"]
        );
        assert_eq!(
            parsed.welcome_message.as_deref(),
            Some("Karibu Kimbo! Spend and earn sats locally.")
        );
        assert_eq!(parsed.default_currency.as_deref(), Some("KES"));
        assert_eq!(parsed.default_language.as_deref(), Some("en"));
        assert_eq!(parsed.tourist_can_post_general, Some(true));
        assert_eq!(parsed.avatar_image_url.as_deref(), Some(avatar_url.as_str()));
        assert_eq!(parsed.banner_image_url.as_deref(), Some(banner_url.as_str()));

        // Verify 4-letter "SATS" currency passes AND unpinned external avatar URL is safely ignored as None!
        let mut sats_val: Value = serde_json::from_str(&body).unwrap();
        sats_val["default_currency"] = serde_json::json!("SATS");
        sats_val["avatar_image_url"] =
            serde_json::json!(format!("https://evil.tracker.net/blossom/{}", "c".repeat(64)));
        let parsed_sats =
            parse_and_validate_nip11_response(host, sats_val.to_string().as_bytes(), "t-sh-sats")
                .expect("4-letter SATS currency and safe-ignored external avatar must parse");
        assert_eq!(parsed_sats.default_currency.as_deref(), Some("SATS"));
        assert_eq!(parsed_sats.avatar_image_url, None);
        assert_eq!(
            parsed_sats.banner_image_url.as_deref(),
            Some(banner_url.as_str())
        );

        // Over 20 top-level market_categories MUST fail closed!
        let too_many: Vec<String> = (1..=21).map(|i| format!("Cat {i:02}")).collect();
        let mut bad_val: Value = serde_json::from_str(&body).unwrap();
        bad_val["market_categories"] = serde_json::json!(too_many);
        let err = parse_and_validate_nip11_response(
            host,
            bad_val.to_string().as_bytes(),
            "t-sh-nip11-21",
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::RelayNip11NonCompliant);
    }

    #[test]
    fn sprint_h_report_signal_and_governance_sign_queue_parsers_fail_closed_and_redact_debug() {
        let valid_gsq = format!("gsq_{}", "ab".repeat(12));
        let ev_id = "d".repeat(64);

        // 1. Report signal parser accepts 201 {status: "recorded"} & rejects unknown fields / bad status / redirects
        let ok_sig = parse_townsquare_report_signal_http_response(
            201,
            br#"{"status":"recorded"}"#,
            "t-sh-rsg-ok",
        )
        .unwrap();
        assert_eq!(ok_sig.status, "recorded");
        assert_eq!(
            parse_townsquare_report_signal_http_response(
                201,
                br#"{"status":"recorded","extra":true}"#,
                "t-sh-rsg-unk",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        assert_eq!(
            parse_townsquare_report_signal_http_response(302, b"", "t-sh-rsg-302")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        assert!(is_valid_townsquare_report_signal_category("spam"));
        assert!(is_valid_townsquare_report_signal_category("off_topic"));
        assert!(!is_valid_townsquare_report_signal_category("invalid_cat"));

        // 2. Pending governance sign requests: accepts kind:1 announcement + kind:30078 group & redacts Debug
        let pending_json = serde_json::json!({
            "requests": [
                {
                    "req_id": valid_gsq,
                    "kind": 1,
                    "target_slug": "announcements",
                    "summary_label": "Saturday Market Day",
                    "tags": [["-"], ["h", "announcements"], ["t", "announcement"]],
                    "content": "Market opens 08:00 at Kimbo square.",
                    "pin_after_publish": true,
                    "created_at_unix": 1798500000,
                    "expires_at_unix": 1798500600
                },
                {
                    "req_id": format!("gsq_{}", "cd".repeat(12)),
                    "kind": 30078,
                    "target_slug": "group-solar-coop",
                    "summary_label": "Solar Co-op Chat",
                    "tags": [["-"], ["d", "kijiji/group/group-solar-coop"]],
                    "content": "{\"slug\":\"group-solar-coop\",\"name\":\"Solar Co-op\",\"access_mode\":\"open_community\"}",
                    "pin_after_publish": false,
                    "created_at_unix": 1798500001,
                    "expires_at_unix": 1798500601
                }
            ]
        })
        .to_string();
        let parsed = parse_pending_governance_sign_requests_http_response(
            200,
            pending_json.as_bytes(),
            "t-sh-gsq-ok",
        )
        .unwrap();
        assert_eq!(parsed.requests.len(), 2);
        let dbg_str = format!("{:?}", parsed.requests[0]);
        assert!(!dbg_str.contains(&valid_gsq));
        assert!(!dbg_str.contains("Market opens 08:00"));

        // 3. Forged extra 'h' tag on kind:1 announcement MUST fail closed!
        let bad_h = serde_json::json!({
            "requests": [{
                "req_id": valid_gsq,
                "kind": 1,
                "target_slug": "announcements",
                "summary_label": "Forged",
                "tags": [["-"], ["h", "announcements"], ["h", "board-private"], ["t", "announcement"]],
                "content": "Sneaky",
                "pin_after_publish": false,
                "created_at_unix": 1798500000,
                "expires_at_unix": 1798500600
            }]
        })
        .to_string();
        assert_eq!(
            parse_pending_governance_sign_requests_http_response(200, bad_h.as_bytes(), "t-sh-bad-h")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // 4. Complete governance response checks exact req_id, status, event_id, kind, target_slug & redacts Debug
        let complete_json = serde_json::json!({
            "req_id": valid_gsq,
            "status": "completed",
            "event_id": ev_id,
            "kind": 1,
            "target_slug": "announcements"
        })
        .to_string();
        let done = parse_complete_governance_sign_request_http_response(
            200,
            complete_json.as_bytes(),
            &valid_gsq,
            "t-sh-gsq-done",
        )
        .unwrap();
        assert_eq!(done.event_id, ev_id);
        let done_dbg = format!("{done:?}");
        assert!(!done_dbg.contains(&valid_gsq));
        assert_eq!(
            parse_complete_governance_sign_request_http_response(
                200,
                complete_json.as_bytes(),
                &format!("gsq_{}", "ee".repeat(12)),
                "t-sh-gsq-mismatch",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
    }

    #[tokio::test]
    async fn sprint_i1_external_avatar_ssrf_url_private_ips_and_redirect_resolver_fail_closed() {
        let client = PinnedRelayHttpsClient::new().unwrap();
        let blocked = vec![
            "media.privatehub.org".to_string(),
            "wss://relay.privatehub.org".to_string(),
        ];

        // 1. Disallowed initial URLs fail closed BEFORE any DNS/TLS
        for bad_url in [
            "",
            "http://cdn.example.org/avatar.jpg",
            "https://cdn.example.org:8443/avatar.jpg",
            "https://127.0.0.1/avatar.jpg",
            "https://10.0.0.1/avatar.jpg",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/avatar.jpg",
            "https://avatar.localhost/a.png",
            "https://avatar.local/a.png",
            "https://hidden.onion/a.png",
            "https://user:pass@cdn.example.org/a.png",
            "https://cdn.example.org/a.png#frag",
            "https://cdn.example.org/a\\b.png",
            "https://cdn.example.org/a\u{202E}png",
            "https://media.privatehub.org/blossom/abcd",
            "https://relay.privatehub.org/avatar.png",
        ] {
            let err = client
                .fetch_external_avatar_image_bytes_with_resolved_ips(
                    bad_url,
                    &["93.184.216.34".parse().unwrap()],
                    &blocked,
                    10,
                    "t-ext-bad-url",
                )
                .await
                .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::BlossomSsrfBlocked,
                "expected BlossomSsrfBlocked for {bad_url:?}, got {err:?}"
            );
        }

        // 2. Post-DNS private / loopback / link-local / CGNAT / ULA / mixed / empty RRsets fail closed!
        for bad_ips in [
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()],
            vec!["10.0.0.1".parse::<IpAddr>().unwrap()],
            vec!["169.254.169.254".parse::<IpAddr>().unwrap()],
            vec!["100.64.0.1".parse::<IpAddr>().unwrap()],
            vec!["172.16.0.1".parse::<IpAddr>().unwrap()],
            vec!["192.168.1.1".parse::<IpAddr>().unwrap()],
            vec!["::1".parse::<IpAddr>().unwrap()],
            vec!["fc00::1".parse::<IpAddr>().unwrap()],
            vec![
                "93.184.216.34".parse::<IpAddr>().unwrap(),
                "10.0.0.1".parse::<IpAddr>().unwrap(),
            ],
            vec![],
        ] {
            let err = client
                .fetch_external_avatar_image_bytes_with_resolved_ips(
                    "https://blossom.primal.net/avatar123.jpg",
                    &bad_ips,
                    &blocked,
                    10,
                    "t-ext-bad-ip",
                )
                .await
                .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::BlossomSsrfBlocked,
                "expected BlossomSsrfBlocked for {bad_ips:?}, got {err:?}"
            );
        }

        // 3. Redirect Location resolution validates relative, scheme-relative, and absolute hops fail-closed
        let base = validate_external_avatar_https_url(
            "https://cdn1.example.org/users/42/avatar.jpg?v=1",
            &blocked,
            "t-ext-base",
        )
        .unwrap();
        assert_eq!(
            resolve_external_avatar_redirect_location(&base, "/img/new.png", &blocked, "t-r1")
                .unwrap()
                .canonical_url(),
            "https://cdn1.example.org/img/new.png"
        );
        assert_eq!(
            resolve_external_avatar_redirect_location(&base, "next.webp", &blocked, "t-r2")
                .unwrap()
                .canonical_url(),
            "https://cdn1.example.org/users/42/next.webp"
        );
        assert_eq!(
            resolve_external_avatar_redirect_location(&base, "?size=256", &blocked, "t-r3")
                .unwrap()
                .canonical_url(),
            "https://cdn1.example.org/users/42/avatar.jpg?size=256"
        );
        assert_eq!(
            resolve_external_avatar_redirect_location(
                &base,
                "//cdn2.example.org/p.jpg",
                &blocked,
                "t-r4"
            )
            .unwrap()
            .canonical_url(),
            "https://cdn2.example.org/p.jpg"
        );
        for bad_loc in [
            "",
            "http://cdn2.example.org/p.jpg",
            "https://127.0.0.1/p.jpg",
            "https://10.0.0.1/p.jpg",
            "https://cdn2.example.org:8443/p.jpg",
            "https://media.privatehub.org/blossom/abcd",
            "//127.0.0.1/p.jpg",
            "javascript:alert(1)",
            "data:image/png;base64,AAAA",
            "file:///etc/passwd",
        ] {
            assert_eq!(
                resolve_external_avatar_redirect_location(&base, bad_loc, &blocked, "t-r-bad")
                    .unwrap_err()
                    .code,
                ErrorCode::BlossomSsrfBlocked,
                "expected BlossomSsrfBlocked for redirect {bad_loc:?}"
            );
        }
    }

    #[test]
    fn fb3_kind5_admin_sign_request_pending_and_complete_wire_schema() {
        let req_id = format!("srq_{}", "ab".repeat(12));
        let author_pk = "11".repeat(32);
        let ev_id = "22".repeat(32);
        let deleted_ev_id = "33".repeat(32);
        let coord = format!("30023:{author_pk}:lesson-obsolete");

        // 1. Valid kind:5 pending request with exact primary d_slug & 3-key tags (-/a/k) passes
        let valid_pending = serde_json::json!({
            "requests": [{
                "req_id": req_id,
                "kind": 5,
                "summary_label": "Delete Obsolete Lesson",
                "d_slug": "lesson-obsolete",
                "tags": [["-"], ["a", coord], ["k", "30023"]],
                "content": "Permanent delete requested by educator",
                "created_at_unix": 1798500000,
                "expires_at_unix": 1798500600
            }]
        })
        .to_string();
        let parsed =
            parse_pending_admin_sign_requests_http_response(200, valid_pending.as_bytes(), "t-k5")
                .unwrap();
        assert_eq!(parsed.requests.len(), 1);
        assert_eq!(parsed.requests[0].kind, 5);
        assert_eq!(parsed.requests[0].d_slug, "lesson-obsolete");

        // 2. Primary d_slug mismatch fails closed
        let mismatched_d = serde_json::json!({
            "requests": [{
                "req_id": req_id,
                "kind": 5,
                "summary_label": "Delete Obsolete Lesson",
                "d_slug": "other-slug",
                "tags": [["-"], ["a", coord], ["k", "30023"]],
                "content": "Delete",
                "created_at_unix": 1798500000,
                "expires_at_unix": 1798500600
            }]
        })
        .to_string();
        assert_eq!(
            parse_pending_admin_sign_requests_http_response(
                200,
                mismatched_d.as_bytes(),
                "t-k5-mismatch"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // 3. Disallowed tag key (e.g. `e` or `h`) on kind:5 fails closed
        let bad_tag_k5 = serde_json::json!({
            "requests": [{
                "req_id": req_id,
                "kind": 5,
                "summary_label": "Delete",
                "d_slug": "lesson-obsolete",
                "tags": [["-"], ["a", coord], ["k", "30023"], ["h", "board-private"]],
                "content": "Delete",
                "created_at_unix": 1798500000,
                "expires_at_unix": 1798500600
            }]
        })
        .to_string();
        assert_eq!(
            parse_pending_admin_sign_requests_http_response(200, bad_tag_k5.as_bytes(), "t-k5-h")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // 4. Complete response for kind:5 parses additive deleted_count / deleted_coords / deleted_event_ids
        let complete_k5 = serde_json::json!({
            "req_id": req_id,
            "status": "completed",
            "event_id": ev_id,
            "kind": 5,
            "d_slug": "lesson-obsolete",
            "deleted_count": 1,
            "deleted_coords": [coord],
            "deleted_event_ids": [deleted_ev_id]
        })
        .to_string();
        let done = parse_complete_admin_sign_request_http_response(
            200,
            complete_k5.as_bytes(),
            &req_id,
            "t-k5-done",
        )
        .unwrap();
        assert_eq!(done.kind, 5);
        assert_eq!(done.deleted_count, Some(1));
        assert_eq!(done.deleted_coords, vec![coord.clone()]);
        assert_eq!(done.deleted_event_ids, vec![deleted_ev_id.clone()]);
        let dbg = format!("{done:?}");
        assert!(!dbg.contains(&req_id));

        // 5. Complete response with mismatched deleted_count or unknown field fails closed
        let bad_count = serde_json::json!({
            "req_id": req_id,
            "status": "completed",
            "event_id": ev_id,
            "kind": 5,
            "d_slug": "lesson-obsolete",
            "deleted_count": 2,
            "deleted_coords": [coord],
            "deleted_event_ids": [deleted_ev_id]
        })
        .to_string();
        assert_eq!(
            parse_complete_admin_sign_request_http_response(
                200,
                bad_count.as_bytes(),
                &req_id,
                "t-k5-bad-count",
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // 6. Legacy 30004/30023 complete response without deleted_* fields stays 100% compatible
        let legacy_ok = serde_json::json!({
            "req_id": req_id,
            "status": "completed",
            "event_id": ev_id,
            "kind": 30023,
            "d_slug": "lesson-1"
        })
        .to_string();
        let parsed_legacy = parse_complete_admin_sign_request_http_response(
            200,
            legacy_ok.as_bytes(),
            &req_id,
            "t-k5-legacy",
        )
        .unwrap();
        assert_eq!(parsed_legacy.deleted_count, None);
        assert!(parsed_legacy.deleted_coords.is_empty());
        assert!(parsed_legacy.deleted_event_ids.is_empty());
    }

    #[tokio::test]
    async fn sec_fc_11_platform_nip05_put_and_delete_ssrf_pinning_and_response_parsing() {
        assert_eq!(
            validate_platform_nip05_domain("GETKIJIJI.COM", "t-dom-ok").unwrap(),
            "getkijiji.com"
        );
        for bad_dom in [
            "127.0.0.1",
            "localhost",
            "https://getkijiji.com",
            "getkijiji.com:443",
            "getkijiji.com/path",
            "getkijiji.com.",
            "relay.local",
        ] {
            assert_eq!(
                validate_platform_nip05_domain(bad_dom, "t-dom-bad")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletLnurlSsrfBlocked,
                "expected SSRF reject for {bad_dom}"
            );
        }

        let body = build_platform_nip05_put_request_body("mama_grace", true);
        let parsed_req: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed_req["handle"], "mama_grace");
        assert_eq!(parsed_req["expose_public_nip05"], true);

        // Parse 200 OK response (both canonical and HandlePut-style aliases)
        let ok_json = serde_json::json!({
            "handle_normalized": "mama_grace",
            "lnurl_domain": "getkijiji.com",
            "profile_slot": "personal",
            "status": "active"
        })
        .to_string();
        let parsed = parse_platform_nip05_put_http_response(
            200,
            ok_json.as_bytes(),
            "getkijiji.com",
            "personal",
            "mama_grace",
            true,
            "t-p-ok",
        )
        .unwrap();
        assert_eq!(parsed.handle, "mama_grace");
        assert_eq!(parsed.domain, "getkijiji.com");
        assert!(parsed.expose_public_nip05);
        assert_eq!(parsed.nip05.as_deref(), Some("mama_grace@getkijiji.com"));

        // Redirect 302 fails closed
        assert_eq!(
            parse_platform_nip05_put_http_response(
                302,
                b"",
                "getkijiji.com",
                "personal",
                "mama_grace",
                true,
                "t-p-redir"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // CR-FC-NB1: HTTP 403 maps HANDLE_RESERVED_OR_IMPERSONATION specifically, else RelayChannelAclDenied
        assert_eq!(
            parse_platform_nip05_put_http_response(
                403,
                br#"{"error":"HANDLE_RESERVED_OR_IMPERSONATION"}"#,
                "getkijiji.com",
                "personal",
                "admin",
                true,
                "t-p-403-res"
            )
            .unwrap_err()
            .code,
            ErrorCode::HandleReservedOrImpersonation
        );
        assert_eq!(
            parse_platform_nip05_put_http_response(
                403,
                br#"{"error":"FORBIDDEN"}"#,
                "getkijiji.com",
                "personal",
                "mama_grace",
                true,
                "t-p-403-acl"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayChannelAclDenied
        );

        // DELETE 204 & 404 map cleanly; 401 -> RelayAuthChallengeFailed
        assert!(parse_platform_nip05_delete_http_response(204, b"", "shop", "t-d-204")
            .unwrap()
            .released);
        assert!(!parse_platform_nip05_delete_http_response(404, b"", "shop", "t-d-404")
            .unwrap()
            .released);
        assert_eq!(
            parse_platform_nip05_delete_http_response(401, b"", "shop", "t-d-401")
                .unwrap_err()
                .code,
            ErrorCode::RelayAuthChallengeFailed
        );

        // DNS rebinding to private loopback IP fails closed with WalletLnurlSsrfBlocked
        let client = PinnedRelayHttpsClient::new().unwrap();
        let priv_ip: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            client
                .put_platform_nip05_with_resolved_ips(
                    "getkijiji.com",
                    &[priv_ip],
                    "personal",
                    "mama_grace",
                    true,
                    "Nostr dGVzdA==",
                    "t-ssrf-put"
                )
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );
        assert_eq!(
            client
                .delete_platform_nip05_with_resolved_ips(
                    "getkijiji.com",
                    &[priv_ip],
                    "personal",
                    "Nostr dGVzdA==",
                    "t-ssrf-del"
                )
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );
    }

    #[tokio::test]
    async fn sprint_j_physical_qr_admin_invite_app_update_and_btc_history_http_parsers_and_ssrf() {
        // 1. Physical QR response parser (`SEC-SJ-04`)
        let valid_pqr = serde_json::json!({
            "qr_uri": "nostr+community://relay.kilifi-coop.org?invite=inv_0123456789abcdef0123456789abcdef",
            "token_preview": "inv_01234567…",
            "issued_at_unix": 1_766_966_400i64,
            "expires_at_unix": 1_766_966_490i64,
            "ttl_seconds": 90i64
        })
        .to_string();
        let pqr = parse_physical_qr_invite_http_response(
            201,
            valid_pqr.as_bytes(),
            "relay.kilifi-coop.org",
            "t-pqr-ok",
        )
        .unwrap();
        assert_eq!(pqr.ttl_seconds, 90);
        assert!(!format!("{pqr:?}").contains("0123456789abcdef0123456789abcdef"));
        // Rejects host mismatch, redirect, and non-90s TTL
        assert_eq!(
            parse_physical_qr_invite_http_response(
                201,
                valid_pqr.as_bytes(),
                "other.relay.org",
                "t-pqr-host"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        assert_eq!(
            parse_physical_qr_invite_http_response(
                302,
                b"",
                "relay.kilifi-coop.org",
                "t-pqr-302"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // 2. App Update Manifest strict parser (`SEC-SJ-07`)
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let valid_manifest = serde_json::json!({
            "schema_version": 1,
            "version": "1.0.1-rc.1",
            "build_number": 101,
            "sha256_arm64": sha_a,
            "sha256_armeabi": sha_b,
            "download_url_arm64": "https://getkijiji.com/download/kijiji-foss-1.0.1-arm64-v8a.apk",
            "download_url_armeabi": "https://getkijiji.com/download/kijiji-foss-1.0.1-armeabi-v7a.apk",
            "release_notes_short": "Faster offline sync and inline PIN numpad for v1.0.1."
        })
        .to_string();
        let manifest = parse_app_update_manifest_http_response(
            200,
            Some("application/json; charset=utf-8"),
            valid_manifest.as_bytes(),
            "getkijiji.com",
            "t-upd-ok",
        )
        .unwrap();
        assert_eq!(manifest.build_number, 101);
        assert_eq!(manifest.version, "1.0.1-rc.1");

        // Rejects redirects, off-origin APK URL, bad semver, and URI/domain/HTML/GPS in release_notes_short
        assert_eq!(
            parse_app_update_manifest_http_response(
                301,
                Some("application/json"),
                b"",
                "getkijiji.com",
                "t-upd-301"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        for bad_notes in [
            "Download from https://evil.org/x.apk",
            "Pay lightning:lnbc1234567890",
            "Visit evil.com for details",
            "<script>alert(1)</script>",
            "Meet at -1.2921,36.8219",
            "RTL \u{202E} spoof",
        ] {
            let mut v: Value = serde_json::from_str(&valid_manifest).unwrap();
            v["release_notes_short"] = Value::String(bad_notes.to_string());
            assert_eq!(
                parse_app_update_manifest_http_response(
                    200,
                    Some("application/json"),
                    v.to_string().as_bytes(),
                    "getkijiji.com",
                    "t-upd-bad-notes"
                )
                .unwrap_err()
                .code,
                ErrorCode::RelayFailClosedMisconfigured,
                "must reject malicious release_notes_short={bad_notes:?}"
            );
        }
        {
            let mut v: Value = serde_json::from_str(&valid_manifest).unwrap();
            v["download_url_arm64"] =
                Value::String("https://evil.org/download/kijiji.apk".to_string());
            assert_eq!(
                parse_app_update_manifest_http_response(
                    200,
                    Some("application/json"),
                    v.to_string().as_bytes(),
                    "getkijiji.com",
                    "t-upd-bad-url"
                )
                .unwrap_err()
                .code,
                ErrorCode::RelayFailClosedMisconfigured
            );
        }

        // 3. Historical BTC/USD primary (blockchain.info) + secondary (coinbase) parsers & downsampler (`SEC-SJ-08`)
        let bc_values: Vec<Value> = (0..60)
            .map(|i| {
                serde_json::json!({
                    "x": 1_760_000_000i64 + i * 86_400,
                    "y": 90_000.0 + (i as f64) * 100.25
                })
            })
            .collect();
        let bc_body = serde_json::json!({ "values": bc_values }).to_string();
        let bc_pts =
            parse_blockchain_info_market_price_json(bc_body.as_bytes(), "t-bc-ok").unwrap();
        assert_eq!(bc_pts.len(), BTC_RATE_HISTORY_MAX_POINTS);
        assert_eq!(bc_pts[0].timestamp_unix, 1_760_000_000);
        assert_eq!(bc_pts[0].usd_cents_per_btc, 9_000_000);
        assert_eq!(
            bc_pts.last().unwrap().timestamp_unix,
            1_760_000_000 + 59 * 86_400
        );

        // Non-monotonic / non-positive blockchain.info rejected fail-closed
        let bad_bc = serde_json::json!({
            "values": [
                {"x": 1_760_086_400, "y": 90_000.0},
                {"x": 1_760_000_000, "y": 91_000.0}
            ]
        })
        .to_string();
        assert_eq!(
            parse_blockchain_info_market_price_json(bad_bc.as_bytes(), "t-bc-mono")
                .unwrap_err()
                .code,
            ErrorCode::ExchangeRateUnavailable
        );

        // Secondary Coinbase candles sorted ascending and filtered to 7d window
        let cb_rows = serde_json::json!([
            [1_760_864_000, 94_000.0, 96_000.0, 94_500.0, 95_500.50, 100.0],
            [1_760_777_600, 93_000.0, 95_000.0, 93_500.0, 94_000.00, 100.0],
            [1_750_000_000, 80_000.0, 82_000.0, 80_500.0, 81_000.00, 100.0]
        ])
        .to_string();
        let cb_pts =
            parse_coinbase_btc_usd_candles_json(cb_rows.as_bytes(), "1w", "t-cb-ok").unwrap();
        assert_eq!(cb_pts.len(), 2);
        assert_eq!(cb_pts[0].usd_cents_per_btc, 9_400_000);
        assert_eq!(cb_pts[1].usd_cents_per_btc, 9_550_050);

        // 4. SSRF DNS-rebind protection on all new Sprint J HTTPS clients
        let client = PinnedRelayHttpsClient::new().unwrap();
        let priv_ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(
            client
                .issue_physical_qr_invite_with_resolved_ips(
                    "wss://relay.kilifi-coop.org",
                    &[priv_ip],
                    "Nostr dGVzdA==",
                    "t-ssrf-pqr"
                )
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );
        assert_eq!(
            client
                .fetch_app_update_manifest_with_resolved_ips("getkijiji.com", &[priv_ip], "t-ssrf-upd")
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );
        assert_eq!(
            client
                .fetch_btc_usd_rate_history_with_resolved_ips("1w", &[priv_ip], "t-ssrf-hist")
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );

        // 5. Sprint K Bug #4: "1d" timeframe (Coinbase hourly primary + Blockchain.info secondary + SSRF pin)
        assert_eq!(parse_btc_history_timeframe("1d"), Some(("1days", 86_400)));
        assert_eq!(
            coinbase_candles_path_for_timeframe("1d"),
            "/products/BTC-USD/candles?granularity=3600"
        );
        assert_eq!(
            coinbase_candles_path_for_timeframe("1w"),
            "/products/BTC-USD/candles?granularity=86400"
        );
        // 36 hourly candles newest-first -> sorted ascending & windowed to last 24h (25 hourly points)
        let base_ts = 1_767_000_000i64;
        let hourly_rows: Vec<Value> = (0..36i64)
            .rev()
            .map(|h| {
                let ts = base_ts + h * 3_600;
                let close = 95_000.0 + (h as f64) * 25.5;
                serde_json::json!([ts, close - 100.0, close + 100.0, close - 10.0, close, 12.5])
            })
            .collect();
        let cb_1d_body = serde_json::to_string(&hourly_rows).unwrap();
        let cb_1d_pts =
            parse_coinbase_btc_usd_candles_json(cb_1d_body.as_bytes(), "1d", "t-cb-1d").unwrap();
        assert_eq!(cb_1d_pts.len(), 25);
        assert_eq!(cb_1d_pts[0].timestamp_unix, base_ts + 11 * 3_600);
        assert_eq!(cb_1d_pts[24].timestamp_unix, base_ts + 35 * 3_600);
        assert_eq!(cb_1d_pts[0].usd_cents_per_btc, 9_528_050);
        assert_eq!(cb_1d_pts[24].usd_cents_per_btc, 9_589_250);

        // Secondary Blockchain.info 1days intraday payload parses cleanly
        let bc_1d_values: Vec<Value> = (0..12i64)
            .map(|i| {
                serde_json::json!({
                    "x": base_ts + i * 7_200,
                    "y": 95_000.0 + (i as f64) * 50.0
                })
            })
            .collect();
        let bc_1d_body = serde_json::json!({ "values": bc_1d_values }).to_string();
        let bc_1d_pts =
            parse_blockchain_info_market_price_json(bc_1d_body.as_bytes(), "t-bc-1d").unwrap();
        assert_eq!(bc_1d_pts.len(), 12);
        assert_eq!(bc_1d_pts[0].usd_cents_per_btc, 9_500_000);
        assert_eq!(bc_1d_pts[11].usd_cents_per_btc, 9_555_000);

        // SSRF DNS-rebind protection on "1d" Coinbase Exchange host
        assert_eq!(
            client
                .fetch_btc_usd_rate_history_with_resolved_ips("1d", &[priv_ip], "t-ssrf-hist-1d")
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );
    }
}
