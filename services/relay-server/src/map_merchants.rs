//! Authenticated Merchant Map Directory, Verified-Merchant Storefront API & Pure OpenStreetMap
//! Overpass Sync (`services/relay-server/src/map_merchants.rs`, `ADR-0007` §§4.3, 4.4, 6.1, 7, §9 Amendment 1).
//!
//! Enforces:
//! - `NIP-98` authenticated `GET /api/v1/map/merchants` (active `NIP-43` members + active
//!   `Tourist`; unauthenticated -> `401`, banned/non-member -> `403`).
//! - Strictly typed `#[serde(deny_unknown_fields)]` response DTO (`tile_proxy_enabled`, `bbox`,
//!   `merchants`) with **ZERO `tile_url_template` field (`SEC-ADR07-01`)**.
//! - Verified storefronts strictly SQL-joined with active `CommunityRole::VerifiedMerchant` rows
//!   in `community_members` (revoking or banning a merchant immediately removes their map pin).
//! - Self-service `PUT`/`DELETE /api/v1/merchants/me/storefront` gated strictly to active
//!   `VerifiedMerchant` (`403 MAP_STOREFRONT_ROLE_FORBIDDEN` for all other roles), defaulting
//!   `publish_public_pin` & `osm_sync_consent` to `false`, and returning **strict HTTP `400`**
//!   for any coordinate outside the active community bounding box (`SEC-ADR07-03` — zero clamping!).
//! - Pure OpenStreetMap Overpass API client (`PinnedHttpsOsmOverpassSync` behind `OsmOverpassSyncPort`,
//!   pinned `https://overpass-api.de/api/interpreter`, Tier-1 `ssrf.rs` post-DNS IP pinning,
//!   port `443`, `max_redirects = 0`, `<= 15 s` timeout, `<= 2 MiB` response cap, `0` `reqwest`).
//! - Overpass JSON sanitization enforcing `<= 2 MiB` payload cap, `<= 500` row cap, HTML/BiDi
//!   sanitization, `verified_by_community = false`, `source = "osm_external"` (with backwards-compatible
//!   `#[serde(alias = "btcmap_regional")]`), and **strict drop** of out-of-bbox records.

use crate::{
    db::{BindParam, RelayDbPool, RelayRow},
    map_tiles::{
        MapBoundingBox, MapBoundingBoxDto, DEFAULT_OSM_OVERPASS_URL, MAP_LAT_E5_MAX,
        MAP_LAT_E5_MIN, MAP_LON_E5_MAX, MAP_LON_E5_MIN,
    },
    ws_transport::{
        authenticate_nip98_for_map_reader, authenticate_nip98_for_merchant_claim_member_pub,
        authenticate_nip98_for_origin_pub, record_nip98_auth_err_pub, RelayAppState,
    },
};
use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use core_protocol_engine::{
    classroom::reject_raw_html_or_script,
    handles_and_profiles::has_forbidden_control_or_bidi,
    moderation_and_blossom::sha256_hex,
    ssrf::{
        validate_lnurl_https_url, validate_resolved_dial_ips_with_code, REQUIRED_HTTPS_PORT,
    },
};
use core_redaction::scrub_text_value;
use core_types::{CommunityRole, DomainError, ErrorCode, DEFAULT_FALLBACK_LNURL_DOMAIN};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Maximum request body size for `PUT /api/v1/merchants/me/storefront` (`4 KiB`).
pub const MAP_STOREFRONT_MAX_BODY_BYTES: usize = 4 * 1024;
/// Maximum request body size for `POST /api/v1/merchants/claims` (`4 KiB`, `ADR-0007` §10.3).
pub const MERCHANT_CLAIM_MAX_BODY_BYTES: usize = 4 * 1024;
/// Rolling window for member merchant verification claim submissions (`30 d` via `ClockPort`).
pub const MERCHANT_CLAIM_RATE_WINDOW_SECONDS: i64 = 30 * 86_400;
/// Maximum merchant verification claims a member may submit per rolling `30 d` window (`ADR-0007` §10.3).
pub const MERCHANT_CLAIM_MAX_PER_30_DAYS: i64 = 3;
/// Maximum cached external OSM/regional merchant rows per community (`ADR-0007` §4.4 #3, §9.1).
pub const MAX_BTCMAP_CACHED_MERCHANTS: usize = 500;
/// Maximum raw upstream JSON payload size (`2 MiB`, `ADR-0007` §4.4 #3, §9.1).
pub const MAX_BTCMAP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Hard timeout for a single outbound HTTPS Overpass API query (`15 s`, `ADR-0007` §9.1).
pub const OSM_OVERPASS_TIMEOUT: Duration = Duration::from_secs(15);

const OSM_OVERPASS_MAX_HEADER_BUF_BYTES: usize = 16 * 1024;
const OSM_OVERPASS_MAX_RESPONSE_HEADERS: usize = 64;
const OSM_OVERPASS_MAX_CHUNK_LINE_BYTES: usize = 64;
const MODULE_BOUNDARY: &str = "relay-server::map_merchants";

/// Trust-separation discriminator between community-verified storefronts and external OSM pins
/// (`ADR-0007` §9.1: serializes `"osm_external"`, accepts legacy `"btcmap_regional"` on deserialize).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapMerchantSource {
    CommunityVerified,
    #[serde(alias = "btcmap_regional")]
    OsmExternal,
}

impl MapMerchantSource {
    /// Backwards-compatible alias for legacy unit/integration tests (`ADR-0007` §9.1).
    #[allow(non_upper_case_globals)]
    pub const BtcmapRegional: Self = Self::OsmExternal;
}

/// Canonical merchant pin DTO returned inside `GET /api/v1/map/merchants`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapMerchantPinDto {
    pub id: String,
    pub name: String,
    pub category: String,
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
    pub source: MapMerchantSource,
    pub verified_by_community: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merchant_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub osm_node_id: Option<i64>,
    pub updated_at_unix: i64,
}

/// Strictly typed response for `GET /api/v1/map/merchants` (`ADR-0007` `SEC-ADR07-01`).
/// Deliberately OMITS any `tile_url_template` field and enforces `#[serde(deny_unknown_fields)]`
/// so clients construct tile URLs strictly locally from `tile_proxy_enabled` + pinned host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapMerchantsResponseDto {
    pub tile_proxy_enabled: bool,
    pub bbox: Option<MapBoundingBoxDto>,
    pub merchants: Vec<MapMerchantPinDto>,
}

/// Request payload for `PUT /api/v1/merchants/me/storefront` (`ADR-0007` §4.3, `SEC-ADR07-S1-03`).
/// Both `publish_public_pin` and `osm_sync_consent` default strictly to `false`.
/// Deliberately OMITS `osm_node_id`: admin-managed OSM node bindings cannot be forged or overwritten
/// via merchant self-service (`#[serde(deny_unknown_fields)]` rejects client-supplied `osm_node_id` -> `400`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorefrontPutRequest {
    pub public_shop_lat_e5: i32,
    pub public_shop_lon_e5: i32,
    pub landmark_label: String,
    #[serde(default)]
    pub shop_name: Option<String>,
    #[serde(default)]
    pub shop_category: Option<String>,
    #[serde(default)]
    pub publish_public_pin: bool,
    #[serde(default)]
    pub osm_sync_consent: bool,
}

/// Response payload for `PUT /api/v1/merchants/me/storefront`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorefrontPutResponse {
    pub merchant_pubkey: String,
    pub community_slug: String,
    pub public_shop_lat_e5: i32,
    pub public_shop_lon_e5: i32,
    pub landmark_label: String,
    pub shop_name: String,
    pub shop_category: String,
    pub publish_public_pin: bool,
    pub osm_sync_consent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub osm_node_id: Option<i64>,
    pub updated_at_unix: i64,
}

/// Raw external regional record before bbox filtering and plain-text sanitization (legacy helper).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawBtcMapMerchantRecord {
    pub btcmap_id: String,
    pub name: String,
    pub category: String,
    pub lat: f64,
    pub lon: f64,
    #[serde(default)]
    pub osm_node_id: Option<i64>,
}

/// Validated, in-bbox, plain-text sanitized legacy regional cache entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedBtcMapMerchant {
    pub btcmap_id: String,
    pub name: String,
    pub category: String,
    pub lat_e5: i32,
    pub lon_e5: i32,
    pub osm_node_id: Option<i64>,
}

/// Validated, in-bbox, plain-text sanitized OpenStreetMap Overpass Bitcoin merchant entry (`ADR-0007` §9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedOsmMerchant {
    pub btcmap_id: String,
    pub osm_node_id: i64,
    pub name: String,
    pub category: String,
    pub neighborhood: String,
    pub opening_hours: String,
    pub accepts_lightning: bool,
    pub accepts_onchain: bool,
    pub lat_e5: i32,
    pub lon_e5: i32,
}

/// Summary returned by [`sync_osm_merchants_for_active_bbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsmSyncOutcome {
    pub synced_count: usize,
    pub dropped_count: usize,
    pub last_osm_sync_unix: i64,
}

/// Mockable async port for pure OpenStreetMap Overpass API merchant queries (`ADR-0007` §9.1).
pub trait OsmOverpassSyncPort: Send + Sync {
    fn fetch_osm_bitcoin_merchants<'a>(
        &'a self,
        bbox: MapBoundingBox,
        trace_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, DomainError>> + Send + 'a>>;
}

/// Builds the canonical Overpass QL query for Bitcoin/Lightning-accepting OSM nodes and ways
/// strictly bounded by `bbox` (`ADR-0007` §9.1).
#[must_use]
pub fn build_osm_overpass_query(bbox: MapBoundingBox) -> String {
    let s = f64::from(bbox.min_lat_e5) / 100_000.0;
    let w = f64::from(bbox.min_lon_e5) / 100_000.0;
    let n = f64::from(bbox.max_lat_e5) / 100_000.0;
    let e = f64::from(bbox.max_lon_e5) / 100_000.0;
    format!(
        "[out:json][timeout:12];(\
         node[\"currency:XBT\"=\"yes\"]({s:.5},{w:.5},{n:.5},{e:.5});\
         way[\"currency:XBT\"=\"yes\"]({s:.5},{w:.5},{n:.5},{e:.5});\
         node[\"payment:lightning\"=\"yes\"]({s:.5},{w:.5},{n:.5},{e:.5});\
         way[\"payment:lightning\"=\"yes\"]({s:.5},{w:.5},{n:.5},{e:.5});\
         node[\"payment:bitcoin\"=\"yes\"]({s:.5},{w:.5},{n:.5},{e:.5});\
         way[\"payment:bitcoin\"=\"yes\"]({s:.5},{w:.5},{n:.5},{e:.5});\
         node[\"payment:onchain\"=\"yes\"]({s:.5},{w:.5},{n:.5},{e:.5});\
         way[\"payment:onchain\"=\"yes\"]({s:.5},{w:.5},{n:.5},{e:.5});\
         );out center tags;"
    )
}

/// Pure RFC 3986 percent-encoder for `application/x-www-form-urlencoded` values (`0` extra crates).
#[must_use]
pub fn percent_encode_form_value(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
    }
    out
}

/// Builds a pure-Rust HTTP/1.1 `POST` request for the pinned Overpass API endpoint with identifying
/// `User-Agent` and zero client headers (`ADR-0007` §9.1).
#[must_use]
pub fn build_osm_overpass_http_request(
    fqdn: &str,
    path_and_query: &str,
    bbox: MapBoundingBox,
) -> String {
    let ql = build_osm_overpass_query(bbox);
    let form_body = format!("data={}", percent_encode_form_value(&ql));
    let version = env!("CARGO_PKG_VERSION");
    format!(
        "POST {path_and_query} HTTP/1.1\r\n\
         Host: {fqdn}\r\n\
         User-Agent: KijijiCommunityRelay/{version} (+https://{DEFAULT_FALLBACK_LNURL_DOMAIN}/ops/osm-overpass; bounded-community-sync)\r\n\
         Accept: application/json\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {form_body}",
        form_body.len()
    )
}

/// Pure-Rust SSRF-pinned HTTPS/1.1 Overpass API client (`ADR-0007` §9.1, `0` `reqwest`):
/// - Pinned origin `https://overpass-api.de/api/interpreter` (or SSRF-validated `PCA_OSM_OVERPASS_URL`)
/// - Port `443`, post-DNS global-unicast IP pinning (rejecting mixed RRsets), `max_redirects = 0`
/// - Hard `<= 15 s` timeout, `<= 2 MiB` streamed response cap, identifying `User-Agent`.
#[derive(Clone)]
pub struct PinnedHttpsOsmOverpassSync {
    upstream_fqdn: String,
    path_and_query: String,
    tls_connector: tokio_rustls::TlsConnector,
    request_timeout: Duration,
}

impl fmt::Debug for PinnedHttpsOsmOverpassSync {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedHttpsOsmOverpassSync")
            .field("upstream_fqdn", &self.upstream_fqdn)
            .field("path_and_query", &self.path_and_query)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl PinnedHttpsOsmOverpassSync {
    pub fn new(endpoint_url: &str, trace_id: &str) -> Result<Self, DomainError> {
        let validated = validate_lnurl_https_url(endpoint_url, trace_id).map_err(|_| {
            DomainError::new(
                ErrorCode::WalletLnurlSsrfBlocked,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("PCA_OSM_OVERPASS_URL failed Tier-1 SSRF HTTPS public-FQDN validation")
        })?;
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed configuring TLS 1.3/1.2 rustls provider for Overpass API")
            })?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            upstream_fqdn: validated.fqdn,
            path_and_query: validated.path_and_query,
            tls_connector: tokio_rustls::TlsConnector::from(Arc::new(cfg)),
            request_timeout: OSM_OVERPASS_TIMEOUT,
        })
    }

    pub fn new_default(trace_id: &str) -> Result<Self, DomainError> {
        Self::new(DEFAULT_OSM_OVERPASS_URL, trace_id)
    }

    async fn fetch_from_addr(
        &self,
        pinned_addr: SocketAddr,
        bbox: MapBoundingBox,
        trace_id: &str,
    ) -> Result<Vec<u8>, DomainError> {
        if self.upstream_fqdn.parse::<IpAddr>().is_ok() {
            return Err(DomainError::new(
                ErrorCode::WalletLnurlSsrfBlocked,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Overpass TLS SNI hostname must be a public DNS FQDN"));
        }
        let dns_name =
            rustls_pki_types::DnsName::try_from(self.upstream_fqdn.clone()).map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("invalid TLS DNS ServerName for Overpass upstream")
            })?;
        let server_name = rustls_pki_types::ServerName::DnsName(dns_name);

        let tcp = TcpStream::connect(pinned_addr).await.map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("pinned Overpass upstream TCP connect failed")
        })?;
        let _ = tcp.set_nodelay(true);

        let mut tls = self
            .tls_connector
            .connect(server_name, tcp)
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("Overpass upstream TLS handshake failed")
            })?;

        let raw_req =
            build_osm_overpass_http_request(&self.upstream_fqdn, &self.path_and_query, bbox);
        execute_overpass_http11_over_stream(&mut tls, &raw_req, trace_id).await
    }

    async fn fetch_async(
        &self,
        bbox: MapBoundingBox,
        trace_id: &str,
    ) -> Result<Vec<u8>, DomainError> {
        let fut = async {
            let addrs = tokio::net::lookup_host((
                self.upstream_fqdn.as_str(),
                REQUIRED_HTTPS_PORT,
            ))
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("Overpass upstream DNS resolution failed")
            })?;
            let ips: Vec<IpAddr> = addrs.map(|sa| sa.ip()).collect();
            let validated_ip = validate_resolved_dial_ips_with_code(
                &ips,
                ErrorCode::WalletLnurlSsrfBlocked,
                MODULE_BOUNDARY,
                trace_id,
            )?;
            let pinned_addr = SocketAddr::new(validated_ip, REQUIRED_HTTPS_PORT);
            self.fetch_from_addr(pinned_addr, bbox, trace_id).await
        };

        tokio::time::timeout(self.request_timeout, fut)
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("OSM Overpass upstream fetch exceeded 15s deadline")
            })?
    }
}

impl OsmOverpassSyncPort for PinnedHttpsOsmOverpassSync {
    fn fetch_osm_bitcoin_merchants<'a>(
        &'a self,
        bbox: MapBoundingBox,
        trace_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, DomainError>> + Send + 'a>> {
        Box::pin(async move { self.fetch_async(bbox, trace_id).await })
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

async fn execute_overpass_http11_over_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    raw_req: &str,
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    stream.write_all(raw_req.as_bytes()).await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed writing HTTP/1.1 Overpass request")
    })?;
    stream.flush().await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed flushing HTTP/1.1 Overpass request")
    })?;

    let mut raw_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(&raw_buf) {
            if pos > OSM_OVERPASS_MAX_HEADER_BUF_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayUnreachable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("Overpass HTTP response headers exceeded 16 KiB cap"));
            }
            break pos;
        }
        if raw_buf.len() >= OSM_OVERPASS_MAX_HEADER_BUF_BYTES {
            return Err(DomainError::new(
                ErrorCode::RelayUnreachable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Overpass HTTP response headers exceeded 16 KiB cap"));
        }
        let n = stream.read(&mut tmp).await.map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed reading Overpass HTTP headers")
        })?;
        if n == 0 {
            return Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("Overpass closed connection before sending HTTP headers"),
            );
        }
        raw_buf.extend_from_slice(&tmp[..n]);
    };

    let mut header_slots = [httparse::EMPTY_HEADER; OSM_OVERPASS_MAX_RESPONSE_HEADERS];
    let mut parsed = httparse::Response::new(&mut header_slots);
    let (http_minor, status) = match parsed.parse(&raw_buf[..header_end]) {
        Ok(httparse::Status::Complete(n)) if n == header_end => {
            let code = parsed.code.ok_or_else(|| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("Overpass HTTP response missing status code")
            })?;
            (parsed.version, code)
        }
        _ => {
            return Err(DomainError::new(
                ErrorCode::RelayUnreachable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Overpass HTTP response headers malformed or exceeded 64 headers"));
        }
    };

    // Enforce max_redirects = 0 BEFORE reading any response body!
    if (300..=399).contains(&status) {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("Overpass HTTP 3xx redirect forbidden (max_redirects=0)"),
        );
    }
    if status == 429 || status == 503 {
        return Err(
            DomainError::new(ErrorCode::RelayRateLimited, MODULE_BOUNDARY, trace_id)
                .with_detail("Overpass upstream rate limited or busy"),
        );
    }
    if status != 200 {
        return Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("Overpass upstream returned non-200 status"),
        );
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for hdr in parsed.headers.iter() {
        if hdr.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("duplicate Content-Length header from Overpass rejected"));
            }
            let cl_str = std::str::from_utf8(hdr.value).unwrap_or("").trim();
            if cl_str.is_empty() || !cl_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("malformed Content-Length header from Overpass"));
            }
            let parsed_cl = cl_str.parse::<usize>().map_err(|_| {
                DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                    .with_detail("Overpass Content-Length overflow")
            })?;
            content_length = Some(parsed_cl);
        } else if hdr.name.eq_ignore_ascii_case("transfer-encoding") {
            if http_minor != Some(1) {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("Transfer-Encoding rejected on non-HTTP/1.1 Overpass response"));
            }
            let te_str = std::str::from_utf8(hdr.value).unwrap_or("").trim();
            if is_chunked || !te_str.eq_ignore_ascii_case("chunked") {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("unsupported or duplicate Transfer-Encoding from Overpass"));
            }
            is_chunked = true;
        }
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
        if cl > MAX_BTCMAP_RESPONSE_BYTES {
            return Err(DomainError::new(
                ErrorCode::BlossomQuotaExceeded,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("Overpass response exceeded 2 MiB ceiling"));
        }
    }

    let initial_body = &raw_buf[header_end..];
    if is_chunked {
        read_overpass_chunked_body_bounded(
            stream,
            initial_body,
            MAX_BTCMAP_RESPONSE_BYTES,
            trace_id,
        )
        .await
    } else if let Some(expected_len) = content_length {
        read_overpass_fixed_body_bounded(stream, initial_body, expected_len, trace_id).await
    } else {
        read_overpass_eof_body_bounded(stream, initial_body, MAX_BTCMAP_RESPONSE_BYTES, trace_id)
            .await
    }
}

async fn read_overpass_fixed_body_bounded<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8],
    expected_len: usize,
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    if initial.len() > expected_len {
        return Err(
            DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                .with_detail("Overpass sent bytes exceeding Content-Length"),
        );
    }
    let mut out = Vec::with_capacity(expected_len.min(64 * 1024));
    out.extend_from_slice(initial);
    let mut tmp = [0u8; 8192];
    while out.len() < expected_len {
        let to_read = (expected_len - out.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..to_read]).await.map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed reading Overpass response body")
        })?;
        if n == 0 {
            return Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("Overpass response truncated before Content-Length"),
            );
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

async fn read_overpass_eof_body_bounded<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8],
    max_bytes: usize,
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    if initial.len() > max_bytes {
        return Err(
            DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                .with_detail("Overpass response exceeded 2 MiB ceiling"),
        );
    }
    let mut out = Vec::with_capacity(initial.len().min(64 * 1024));
    out.extend_from_slice(initial);
    let mut tmp = [0u8; 8192];
    loop {
        let n = stream.read(&mut tmp).await.map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed reading Overpass response body")
        })?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(
                DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                    .with_detail("Overpass response exceeded 2 MiB ceiling"),
            );
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

async fn read_overpass_chunked_body_bounded<S: AsyncRead + Unpin>(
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
            if let Some(pos) = find_crlf(&pending) {
                if pos > OSM_OVERPASS_MAX_CHUNK_LINE_BYTES {
                    return Err(DomainError::new(
                        ErrorCode::BlossomMimeRejected,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("oversized HTTP chunk header line from Overpass"));
                }
                break pos;
            }
            if pending.len() > OSM_OVERPASS_MAX_CHUNK_LINE_BYTES {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("oversized HTTP chunk header line from Overpass"));
            }
            let n = stream.read(&mut tmp).await.map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed reading chunked Overpass response")
            })?;
            if n == 0 {
                return Err(
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("unexpected EOF inside chunked Overpass response"),
                );
            }
            pending.extend_from_slice(&tmp[..n]);
        };

        let raw_line = std::str::from_utf8(&pending[..line_end]).map_err(|_| {
            DomainError::new(ErrorCode::BlossomMimeRejected, MODULE_BOUNDARY, trace_id)
                .with_detail("non-UTF8 HTTP chunk size line from Overpass")
        })?;
        let size_str = raw_line
            .split_once(';')
            .map_or(raw_line, |(sz, _)| sz)
            .trim();
        if size_str.is_empty()
            || size_str.len() > 8
            || !size_str.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(DomainError::new(
                ErrorCode::BlossomMimeRejected,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("invalid HTTP chunk size line from Overpass"));
        }
        let chunk_len = usize::from_str_radix(size_str, 16).map_err(|_| {
            DomainError::new(ErrorCode::BlossomMimeRejected, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid HTTP chunk size hex from Overpass")
        })?;
        pending.drain(..line_end + 2);

        if chunk_len == 0 {
            while pending.len() < 2 {
                let n = stream.read(&mut tmp).await.map_err(|_| {
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("failed reading final Overpass chunk terminator")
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
                    .with_detail("oversized Overpass HTTP chunk trailer rejected"));
                }
            }
            if pending.len() < 2 || &pending[..2] != b"\r\n" {
                return Err(DomainError::new(
                    ErrorCode::BlossomMimeRejected,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("malformed final Overpass chunk terminator"));
            }
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(
                DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                    .with_detail("chunked Overpass response exceeded 2 MiB cap"),
            );
        }
        let needed = chunk_len + 2;
        while pending.len() < needed {
            let n = stream.read(&mut tmp).await.map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed reading chunked Overpass payload")
            })?;
            if n == 0 {
                return Err(
                    DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("truncated chunked Overpass payload"),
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
            .with_detail("missing CRLF after chunked Overpass payload"));
        }
        out.extend_from_slice(&pending[..chunk_len]);
        pending.drain(..needed);
    }
}

fn json_err(status: StatusCode, code: &'static str) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(serde_json::json!({ "error": code })),
    )
        .into_response()
}

pub(crate) fn validate_plain_text_field(
    raw: &str,
    min_chars: usize,
    max_chars: usize,
    reject_pii: bool,
) -> Option<String> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count < min_chars || count > max_chars {
        return None;
    }
    if has_forbidden_control_or_bidi(trimmed, false) {
        return None;
    }
    if reject_raw_html_or_script(trimmed, "map-text").is_err() {
        return None;
    }
    if trimmed.contains('<') || trimmed.contains('>') {
        return None;
    }
    if reject_pii && scrub_text_value(trimmed).had_leak() {
        return None;
    }
    Some(trimmed.to_string())
}

pub(crate) fn validate_shop_category(raw: Option<&str>) -> Option<String> {
    let Some(val) = raw else {
        return Some("merchant".to_string());
    };
    let normalized = val.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 32
        || !normalized
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    Some(normalized)
}

fn normalize_osm_category(tags: &BTreeMap<String, String>) -> String {
    for key in ["shop", "amenity", "tourism", "craft", "office"] {
        if let Some(raw_val) = tags.get(key) {
            let mut norm = String::new();
            for ch in raw_val.trim().to_ascii_lowercase().chars() {
                if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
                    norm.push(ch);
                } else if matches!(ch, '_' | '-' | ' ') && !norm.ends_with('_') && !norm.is_empty()
                {
                    norm.push('_');
                }
                if norm.len() >= 32 {
                    break;
                }
            }
            let trimmed = norm.trim_matches('_');
            if !trimmed.is_empty() {
                if let Some(valid) = validate_shop_category(Some(trimmed)) {
                    return valid;
                }
            }
        }
    }
    "merchant".to_string()
}

fn extract_osm_neighborhood(tags: &BTreeMap<String, String>) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(street) = tags.get("addr:street").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if let Some(num) = tags
            .get("addr:housenumber")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && s.len() <= 16)
        {
            parts.push(format!("{street} {num}"));
        } else {
            parts.push(street.to_string());
        }
    }
    for key in ["addr:suburb", "addr:neighbourhood", "addr:city"] {
        if let Some(v) = tags.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            if !parts.iter().any(|p| p.eq_ignore_ascii_case(v)) {
                parts.push(v.to_string());
            }
        }
    }
    if parts.is_empty() {
        return String::new();
    }
    let joined = parts.join(", ");
    let truncated: String = joined.chars().take(96).collect();
    validate_plain_text_field(&truncated, 1, 96, false).unwrap_or_default()
}

fn extract_osm_opening_hours(tags: &BTreeMap<String, String>) -> String {
    let Some(raw) = tags.get("opening_hours") else {
        return String::new();
    };
    let truncated: String = raw.trim().chars().take(64).collect();
    validate_plain_text_field(&truncated, 1, 64, false).unwrap_or_default()
}

fn osm_tag_is_yes(tags: &BTreeMap<String, String>, key: &str) -> bool {
    tags.get(key)
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("yes"))
}

#[derive(Deserialize)]
struct OverpassCenter {
    lat: f64,
    lon: f64,
}

#[derive(Deserialize)]
struct OverpassElement {
    #[serde(rename = "type")]
    elem_type: String,
    id: i64,
    #[serde(default)]
    lat: Option<f64>,
    #[serde(default)]
    lon: Option<f64>,
    #[serde(default)]
    center: Option<OverpassCenter>,
    #[serde(default)]
    tags: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
struct OverpassResponse {
    #[serde(default)]
    elements: Vec<OverpassElement>,
}

/// Pure OpenStreetMap Overpass API JSON parser & sanitizer (`ADR-0007` §9.1):
/// - Enforces `<= 2 MiB` ceiling before parsing.
/// - Supports `node` (`lat`/`lon`) and `way` (`center.lat`/`center.lon`).
/// - Skips unnamed elements, strictly drops out-of-bbox records (NEVER clamps!),
///   sanitizes `name`, `category`, `neighborhood`, and `opening_hours`, extracts
///   `accepts_lightning` and `accepts_onchain`, deduplicates by `osm_node_id`,
///   and caps results at `MAX_BTCMAP_CACHED_MERCHANTS = 500`.
/// - Returns `(sanitized_merchants, dropped_count)`.
pub fn parse_and_sanitize_osm_overpass_json(
    raw_bytes: &[u8],
    bbox: MapBoundingBox,
    trace_id: &str,
) -> Result<(Vec<SanitizedOsmMerchant>, usize), DomainError> {
    if raw_bytes.len() > MAX_BTCMAP_RESPONSE_BYTES {
        return Err(
            DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                .with_detail("OSM Overpass upstream response exceeded 2 MiB ceiling"),
        );
    }
    let parsed: OverpassResponse = serde_json::from_slice(raw_bytes).map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("malformed OSM Overpass JSON payload")
    })?;

    let mut seen_osm_ids: HashSet<i64> = HashSet::new();
    let mut out = Vec::new();
    let mut dropped = 0usize;

    for elem in parsed.elements {
        if out.len() >= MAX_BTCMAP_CACHED_MERCHANTS {
            dropped = dropped.saturating_add(1);
            continue;
        }
        let elem_type = match elem.elem_type.as_str() {
            "node" => "node",
            "way" => "way",
            _ => {
                dropped = dropped.saturating_add(1);
                continue;
            }
        };
        if elem.id <= 0 {
            dropped = dropped.saturating_add(1);
            continue;
        }

        let coords = match elem_type {
            "node" => elem.lat.zip(elem.lon),
            "way" => elem
                .center
                .map(|c| (c.lat, c.lon))
                .or_else(|| elem.lat.zip(elem.lon)),
            _ => None,
        };
        let Some((lat, lon)) = coords else {
            dropped = dropped.saturating_add(1);
            continue;
        };
        if !lat.is_finite()
            || !lon.is_finite()
            || !(-85.0511..=85.0511).contains(&lat)
            || !(-180.0..=180.0).contains(&lon)
        {
            dropped = dropped.saturating_add(1);
            continue;
        }
        let lat_e5 = (lat * 100_000.0).round() as i32;
        let lon_e5 = (lon * 100_000.0).round() as i32;
        if !(MAP_LAT_E5_MIN..=MAP_LAT_E5_MAX).contains(&lat_e5)
            || !(MAP_LON_E5_MIN..=MAP_LON_E5_MAX).contains(&lon_e5)
            || !bbox.contains_e5(lat_e5, lon_e5)
        {
            dropped = dropped.saturating_add(1);
            continue;
        }

        let Some(tags) = elem.tags.as_ref() else {
            dropped = dropped.saturating_add(1);
            continue;
        };
        let Some(raw_name) = tags.get("name") else {
            dropped = dropped.saturating_add(1);
            continue;
        };
        let Some(name) = validate_plain_text_field(raw_name, 1, 96, false) else {
            dropped = dropped.saturating_add(1);
            continue;
        };

        let accepts_lightning = osm_tag_is_yes(tags, "payment:lightning");
        let accepts_onchain = osm_tag_is_yes(tags, "payment:onchain")
            || osm_tag_is_yes(tags, "payment:bitcoin")
            || osm_tag_is_yes(tags, "currency:XBT");
        if !accepts_lightning && !accepts_onchain {
            dropped = dropped.saturating_add(1);
            continue;
        }

        if !seen_osm_ids.insert(elem.id) {
            dropped = dropped.saturating_add(1);
            continue;
        }

        let category = normalize_osm_category(tags);
        let neighborhood = extract_osm_neighborhood(tags);
        let opening_hours = extract_osm_opening_hours(tags);
        let btcmap_id = format!("osm:{elem_type}:{}", elem.id);

        out.push(SanitizedOsmMerchant {
            btcmap_id,
            osm_node_id: elem.id,
            name,
            category,
            neighborhood,
            opening_hours,
            accepts_lightning,
            accepts_onchain,
            lat_e5,
            lon_e5,
        });
    }

    Ok((out, dropped))
}

/// Atomically refreshes `regional_btcmap_merchants` with sanitized OSM Overpass records
/// (`verified_by_community = 0` always; updates `community_map_config.last_osm_sync_unix` when present).
pub async fn refresh_regional_osm_cache(
    pool: &RelayDbPool,
    records: &[SanitizedOsmMerchant],
    now_unix: i64,
    trace_id: &str,
) -> Result<usize, DomainError> {
    let mut tx = pool.begin_write_tx().await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed opening transaction for OSM merchant cache refresh")
    })?;

    if tx
        .execute("DELETE FROM regional_btcmap_merchants", &[])
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed clearing stale external OSM merchant rows"),
        );
    }

    for rec in records.iter().take(MAX_BTCMAP_CACHED_MERCHANTS) {
        if tx
            .execute(
                "INSERT INTO regional_btcmap_merchants \
                 (btcmap_id, name, category, lat_e5, lon_e5, osm_node_id, verified_by_community, \
                  synced_at_unix, neighborhood, opening_hours, accepts_lightning, accepts_onchain) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?9, ?10, ?11)",
                &[
                    BindParam::Text(&rec.btcmap_id),
                    BindParam::Text(&rec.name),
                    BindParam::Text(&rec.category),
                    BindParam::I32(rec.lat_e5),
                    BindParam::I32(rec.lon_e5),
                    BindParam::OptI64(Some(rec.osm_node_id)),
                    BindParam::I64(now_unix),
                    BindParam::Text(&rec.neighborhood),
                    BindParam::Text(&rec.opening_hours),
                    BindParam::I32(i32::from(rec.accepts_lightning)),
                    BindParam::I32(i32::from(rec.accepts_onchain)),
                ],
            )
            .await
            .is_err()
        {
            let _ = tx.rollback().await;
            return Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed inserting external OSM merchant row"),
            );
        }
    }

    // Update last_osm_sync_unix on singleton community_map_config row if configured
    let _ = tx
        .execute(
            "UPDATE community_map_config SET last_osm_sync_unix = ?1 WHERE id = 1",
            &[BindParam::I64(now_unix)],
        )
        .await;

    tx.commit().await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed committing external OSM merchant cache refresh")
    })?;

    Ok(records.len().min(MAX_BTCMAP_CACHED_MERCHANTS))
}

/// Runs a live Overpass API sync strictly against the community's currently active bounding box
/// (callable from `POST /api/v1/admin/map/osm-sync` or scheduled tasks; preserves last-good cache on failure).
pub async fn sync_osm_merchants_for_active_bbox(
    state: &RelayAppState,
    trace_id: &str,
) -> Result<OsmSyncOutcome, DomainError> {
    let effective = state.effective_map_config_snapshot();
    let Some(bbox) = effective.bbox else {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("community map bounding box is not configured"));
    };

    let raw_bytes = state
        .osm_overpass_sync
        .fetch_osm_bitcoin_merchants(bbox, trace_id)
        .await?;
    let (sanitized, dropped_count) =
        parse_and_sanitize_osm_overpass_json(&raw_bytes, bbox, trace_id)?;
    let now = state.clock.now_unix();
    let synced_count = refresh_regional_osm_cache(&state.pool, &sanitized, now, trace_id).await?;
    state.set_effective_last_osm_sync_unix(now);

    Ok(OsmSyncOutcome {
        synced_count,
        dropped_count,
        last_osm_sync_unix: now,
    })
}

/// Fail-closed bounded JSON parser for legacy regional JSON arrays (`<= 2 MiB`).
pub fn parse_btcmap_json_payload(
    raw_bytes: &[u8],
    trace_id: &str,
) -> Result<Vec<RawBtcMapMerchantRecord>, DomainError> {
    if raw_bytes.len() > MAX_BTCMAP_RESPONSE_BYTES {
        return Err(
            DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                .with_detail("external merchant upstream response exceeded 2 MiB ceiling"),
        );
    }
    serde_json::from_slice::<Vec<RawBtcMapMerchantRecord>>(raw_bytes).map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("malformed external merchant JSON payload")
    })
}

/// Sanitizes legacy regional merchant records (`SEC-ADR07-03`):
/// - Rounds valid WGS-84 coordinates to 5-decimal fixed-point `lat_e5`/`lon_e5`.
/// - **Strictly drops** any record falling outside `bbox` (NEVER clamping!).
/// - Rejects HTML/script/control/BiDi names or malformed IDs.
/// - Deduplicates by `btcmap_id` and enforces `MAX_BTCMAP_CACHED_MERCHANTS = 500`.
#[must_use]
pub fn sanitize_and_filter_btcmap_records(
    records: &[RawBtcMapMerchantRecord],
    bbox: MapBoundingBox,
) -> Vec<SanitizedBtcMapMerchant> {
    let mut seen_ids = HashSet::new();
    let mut out = Vec::new();

    for rec in records {
        if out.len() >= MAX_BTCMAP_CACHED_MERCHANTS {
            break;
        }
        if !rec.lat.is_finite()
            || !rec.lon.is_finite()
            || !(-85.0511..=85.0511).contains(&rec.lat)
            || !(-180.0..=180.0).contains(&rec.lon)
        {
            continue;
        }
        let lat_e5 = (rec.lat * 100_000.0).round() as i32;
        let lon_e5 = (rec.lon * 100_000.0).round() as i32;
        if !(MAP_LAT_E5_MIN..=MAP_LAT_E5_MAX).contains(&lat_e5)
            || !(MAP_LON_E5_MIN..=MAP_LON_E5_MAX).contains(&lon_e5)
        {
            continue;
        }
        // SEC-ADR07-03: STRICTLY drop out-of-bbox records — NEVER clamp onto box border!
        if !bbox.contains_e5(lat_e5, lon_e5) {
            continue;
        }

        let btcmap_id = rec.btcmap_id.trim();
        if btcmap_id.is_empty()
            || btcmap_id.len() > 64
            || !btcmap_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
        {
            continue;
        }
        if !seen_ids.insert(btcmap_id.to_string()) {
            continue;
        }

        let Some(name) = validate_plain_text_field(&rec.name, 1, 96, false) else {
            continue;
        };
        let category = validate_shop_category(Some(&rec.category))
            .unwrap_or_else(|| "merchant".to_string());
        let osm_node_id = rec.osm_node_id.filter(|&id| id > 0);

        out.push(SanitizedBtcMapMerchant {
            btcmap_id: btcmap_id.to_string(),
            name,
            category,
            lat_e5,
            lon_e5,
            osm_node_id,
        });
    }

    out
}

/// Atomically refreshes `regional_btcmap_merchants` with bbox-filtered sanitized records
/// (`verified_by_community = 0` always; zero partial writes on failure).
pub async fn refresh_regional_btcmap_cache(
    pool: &RelayDbPool,
    records: &[RawBtcMapMerchantRecord],
    bbox: MapBoundingBox,
    now_unix: i64,
    trace_id: &str,
) -> Result<usize, DomainError> {
    let sanitized = sanitize_and_filter_btcmap_records(records, bbox);
    let mut tx = pool.begin_write_tx().await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed opening transaction for regional merchant cache refresh")
    })?;

    if tx
        .execute("DELETE FROM regional_btcmap_merchants", &[])
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return Err(
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed clearing stale regional_btcmap_merchants rows"),
        );
    }

    for rec in &sanitized {
        if tx
            .execute(
                "INSERT INTO regional_btcmap_merchants \
                 (btcmap_id, name, category, lat_e5, lon_e5, osm_node_id, verified_by_community, synced_at_unix) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
                &[
                    BindParam::Text(&rec.btcmap_id),
                    BindParam::Text(&rec.name),
                    BindParam::Text(&rec.category),
                    BindParam::I32(rec.lat_e5),
                    BindParam::I32(rec.lon_e5),
                    BindParam::OptI64(rec.osm_node_id),
                    BindParam::I64(now_unix),
                ],
            )
            .await
            .is_err()
        {
            let _ = tx.rollback().await;
            return Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed inserting regional_btcmap_merchants row"),
            );
        }
    }

    tx.commit().await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed committing regional_btcmap_merchants refresh")
    })?;

    Ok(sanitized.len())
}

/// Authenticated `GET /api/v1/map/merchants` handler (`ADR-0007` §§4.4, 7 `NEG-24D`, §9 Amendment 1).
/// Permits active `NIP-43` members AND active `Tourist` visitors; unauthenticated -> `401`.
/// Emits strictly `MapMerchantsResponseDto` with ZERO `tile_url_template` field (`SEC-ADR07-01`).
pub async fn get_map_merchants_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) =
        authenticate_nip98_for_map_reader(&headers, &state, "GET", "/api/v1/map/merchants").await
    {
        record_nip98_auth_err_pub(&state, MODULE_BOUNDARY, err.0);
        return err.into_response();
    }

    let effective = state.effective_map_config_snapshot();
    let mut merchants = Vec::new();
    let mut verified_osm_node_ids: HashSet<i64> = HashSet::new();

    // 1. Verified community storefronts strictly joined against active community_members (`is_banned = 0`)
    let verified_rows = match state
        .pool
        .fetch_all(
            "SELECT s.merchant_pubkey, s.public_shop_lat_e5, s.public_shop_lon_e5, \
                    s.landmark_label, s.shop_name, s.shop_category, s.osm_node_id, \
                    s.updated_at_unix, m.roles_json \
             FROM verified_merchant_storefronts s \
             INNER JOIN community_members m ON m.pubkey_hex64 = s.merchant_pubkey \
             WHERE s.community_slug = ?1 \
               AND s.publish_public_pin = 1 \
               AND m.is_banned = 0 \
             ORDER BY s.merchant_pubkey ASC",
            &[BindParam::Text(&state.config.community_slug)],
        )
        .await
    {
        Ok(rows) => rows,
        Err(_) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayUnreachable);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
        }
    };

    for row in verified_rows {
        let Ok(roles_json) = row.try_get_string("roles_json") else {
            continue;
        };
        let Ok(roles) = serde_json::from_str::<Vec<CommunityRole>>(&roles_json) else {
            continue;
        };
        // Strictly require active VerifiedMerchant standing (demoted/revoked roles excluded immediately!)
        if !roles.contains(&CommunityRole::VerifiedMerchant) {
            continue;
        }
        let Ok(merchant_pubkey) = row.try_get_string("merchant_pubkey") else {
            continue;
        };
        let Ok(lat_e5) = row.try_get_i32("public_shop_lat_e5") else {
            continue;
        };
        let Ok(lon_e5) = row.try_get_i32("public_shop_lon_e5") else {
            continue;
        };
        if let Some(bbox) = effective.bbox {
            if !bbox.contains_e5(lat_e5, lon_e5) {
                continue;
            }
        }
        let Ok(landmark_label) = row.try_get_string("landmark_label") else {
            continue;
        };
        let shop_name = row.try_get_string("shop_name").unwrap_or_default();
        let display_name = if shop_name.trim().is_empty() {
            landmark_label.clone()
        } else {
            shop_name
        };
        let category = row
            .try_get_string("shop_category")
            .ok()
            .filter(|c| !c.trim().is_empty())
            .unwrap_or_else(|| "merchant".to_string());
        let osm_node_id = row.try_get_opt_i64("osm_node_id").ok().flatten();
        if let Some(nid) = osm_node_id {
            verified_osm_node_ids.insert(nid);
        }
        let updated_at_unix = row.try_get_i64("updated_at_unix").unwrap_or(0);

        merchants.push(MapMerchantPinDto {
            id: format!("verified:{merchant_pubkey}"),
            name: display_name,
            category,
            landmark_label: landmark_label.clone(),
            neighborhood: landmark_label,
            opening_hours: String::new(),
            accepts_lightning: true,
            accepts_onchain: true,
            lat: f64::from(lat_e5) / 100_000.0,
            lon: f64::from(lon_e5) / 100_000.0,
            source: MapMerchantSource::CommunityVerified,
            verified_by_community: true,
            merchant_pubkey: Some(merchant_pubkey),
            osm_node_id,
            updated_at_unix,
        });
    }

    // 2. External OpenStreetMap cached entries (strictly in-bbox, deduplicated on osm_node_id, verified_by_community = false)
    let osm_rows = match state
        .pool
        .fetch_all(
            "SELECT btcmap_id, name, category, lat_e5, lon_e5, osm_node_id, synced_at_unix, \
                    neighborhood, opening_hours, accepts_lightning, accepts_onchain \
             FROM regional_btcmap_merchants \
             ORDER BY btcmap_id ASC \
             LIMIT 500",
            &[],
        )
        .await
    {
        Ok(rows) => rows,
        Err(_) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayUnreachable);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
        }
    };

    for row in osm_rows {
        let Ok(btcmap_id) = row.try_get_string("btcmap_id") else {
            continue;
        };
        let Ok(name) = row.try_get_string("name") else {
            continue;
        };
        let Ok(category) = row.try_get_string("category") else {
            continue;
        };
        let Ok(lat_e5) = row.try_get_i32("lat_e5") else {
            continue;
        };
        let Ok(lon_e5) = row.try_get_i32("lon_e5") else {
            continue;
        };
        // Defense-in-depth bbox gate: strictly drop out-of-bbox rows!
        if let Some(bbox) = effective.bbox {
            if !bbox.contains_e5(lat_e5, lon_e5) {
                continue;
            }
        }
        let osm_node_id = row.try_get_opt_i64("osm_node_id").ok().flatten();
        if osm_node_id.is_some_and(|nid| verified_osm_node_ids.contains(&nid)) {
            continue;
        }
        let synced_at_unix = row.try_get_i64("synced_at_unix").unwrap_or(0);
        let neighborhood = row.try_get_string("neighborhood").unwrap_or_default();
        let opening_hours = row.try_get_string("opening_hours").unwrap_or_default();
        let accepts_lightning = row.try_get_i32("accepts_lightning").unwrap_or(0) != 0;
        let accepts_onchain = row.try_get_i32("accepts_onchain").unwrap_or(0) != 0;

        let landmark_label = if neighborhood.trim().is_empty() {
            "OpenStreetMap · External Bitcoin merchant".to_string()
        } else {
            neighborhood.clone()
        };
        let pin_id = if btcmap_id.starts_with("osm:") {
            btcmap_id
        } else {
            format!("osm:{btcmap_id}")
        };

        merchants.push(MapMerchantPinDto {
            id: pin_id,
            name,
            category,
            landmark_label,
            neighborhood,
            opening_hours,
            accepts_lightning,
            accepts_onchain,
            lat: f64::from(lat_e5) / 100_000.0,
            lon: f64::from(lon_e5) / 100_000.0,
            source: MapMerchantSource::OsmExternal,
            verified_by_community: false,
            merchant_pubkey: None,
            osm_node_id,
            updated_at_unix: synced_at_unix,
        });
    }

    let resp = MapMerchantsResponseDto {
        tile_proxy_enabled: effective.tile_proxy_enabled,
        bbox: effective.to_bbox_dto(),
        merchants,
    };

    (
        StatusCode::OK,
        [
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(resp),
    )
        .into_response()
}

/// Authenticated `PUT /api/v1/merchants/me/storefront` (`ADR-0007` §4.3, `NEG-24B`, `SEC-ADR07-03`).
/// - Strictly gated to active `CommunityRole::VerifiedMerchant` (`403` for all other roles).
/// - Strictly rejects out-of-bbox coordinates with HTTP `400` (zero clamping!).
/// - Defaults `publish_public_pin` and `osm_sync_consent` to `false`.
pub async fn put_my_storefront_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body_sha = sha256_hex(&body);
    let (caller_pk, roles) = match authenticate_nip98_for_origin_pub(
        &headers,
        &state,
        &state.relay_https_origin,
        "PUT",
        "/api/v1/merchants/me/storefront",
        Some(&body_sha),
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            record_nip98_auth_err_pub(&state, MODULE_BOUNDARY, err.0);
            return err.into_response();
        }
    };

    // Strict RBAC: ONLY active VerifiedMerchant owner (NOT ShopManager, CashierPos, Neighbor, Educator, ProbationMember, Tourist!)
    if !roles.contains(&CommunityRole::VerifiedMerchant) {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::RelayChannelAclDenied);
        return json_err(StatusCode::FORBIDDEN, "MAP_STOREFRONT_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<StorefrontPutRequest>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_PAYLOAD");
    };

    // Strict bbox gate: NEVER clamp out-of-bbox coordinates!
    let effective = state.effective_map_config_snapshot();
    let Some(bbox) = effective.bbox else {
        return json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
    };
    if !bbox.contains_e5(req.public_shop_lat_e5, req.public_shop_lon_e5) {
        return json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
    }

    let Some(landmark_label) = validate_plain_text_field(&req.landmark_label, 1, 96, true) else {
        return json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_LABEL");
    };
    let shop_name = match req.shop_name.as_deref() {
        None => String::new(),
        Some(raw) => match validate_plain_text_field(raw, 1, 64, true) {
            Some(clean) => clean,
            None => return json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_NAME"),
        },
    };
    let Some(shop_category) = validate_shop_category(req.shop_category.as_deref()) else {
        return json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_CATEGORY");
    };

    let now = state.clock.now_unix();
    // SEC-ADR07-S1-03: Self-service creation sets `osm_node_id = NULL`, and updates strictly
    // preserve any server/admin-stored `verified_merchant_storefronts.osm_node_id`.
    let res = state
        .pool
        .execute(
            "INSERT INTO verified_merchant_storefronts \
             (merchant_pubkey, community_slug, public_shop_lat_e5, public_shop_lon_e5, \
              landmark_label, shop_name, shop_category, publish_public_pin, osm_node_id, \
              osm_sync_consent, updated_at_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?10) \
             ON CONFLICT(merchant_pubkey) DO UPDATE SET \
             community_slug = excluded.community_slug, \
             public_shop_lat_e5 = excluded.public_shop_lat_e5, \
             public_shop_lon_e5 = excluded.public_shop_lon_e5, \
             landmark_label = excluded.landmark_label, \
             shop_name = excluded.shop_name, \
             shop_category = excluded.shop_category, \
             publish_public_pin = excluded.publish_public_pin, \
             osm_sync_consent = excluded.osm_sync_consent, \
             updated_at_unix = excluded.updated_at_unix",
            &[
                BindParam::Text(&caller_pk),
                BindParam::Text(&state.config.community_slug),
                BindParam::I32(req.public_shop_lat_e5),
                BindParam::I32(req.public_shop_lon_e5),
                BindParam::Text(&landmark_label),
                BindParam::Text(&shop_name),
                BindParam::Text(&shop_category),
                BindParam::I32(i32::from(req.publish_public_pin)),
                BindParam::I32(i32::from(req.osm_sync_consent)),
                BindParam::I64(now),
            ],
        )
        .await;

    if res.is_err() {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::RelayUnreachable);
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
    }

    let stored_osm_node_id = match state
        .pool
        .fetch_optional(
            "SELECT osm_node_id FROM verified_merchant_storefronts WHERE merchant_pubkey = ?1 LIMIT 1",
            &[BindParam::Text(&caller_pk)],
        )
        .await
    {
        Ok(Some(row)) => row.try_get_opt_i64("osm_node_id").ok().flatten(),
        Ok(None) => None,
        Err(_) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayUnreachable);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
        }
    };

    let payload = StorefrontPutResponse {
        merchant_pubkey: caller_pk,
        community_slug: state.config.community_slug.clone(),
        public_shop_lat_e5: req.public_shop_lat_e5,
        public_shop_lon_e5: req.public_shop_lon_e5,
        landmark_label,
        shop_name,
        shop_category,
        publish_public_pin: req.publish_public_pin,
        osm_sync_consent: req.osm_sync_consent,
        osm_node_id: stored_osm_node_id,
        updated_at_unix: now,
    };

    (
        StatusCode::OK,
        [
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(payload),
    )
        .into_response()
}

/// Authenticated `DELETE /api/v1/merchants/me/storefront` (`ADR-0007` §4.3).
pub async fn delete_my_storefront_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let (caller_pk, roles) = match authenticate_nip98_for_origin_pub(
        &headers,
        &state,
        &state.relay_https_origin,
        "DELETE",
        "/api/v1/merchants/me/storefront",
        None,
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            record_nip98_auth_err_pub(&state, MODULE_BOUNDARY, err.0);
            return err.into_response();
        }
    };

    if !roles.contains(&CommunityRole::VerifiedMerchant) {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::RelayChannelAclDenied);
        return json_err(StatusCode::FORBIDDEN, "MAP_STOREFRONT_ROLE_FORBIDDEN");
    }

    match state
        .pool
        .execute(
            "DELETE FROM verified_merchant_storefronts WHERE merchant_pubkey = ?1",
            &[BindParam::Text(&caller_pk)],
        )
        .await
    {
        Ok(affected) => (
            StatusCode::OK,
            [
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, no-store"),
                ),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                ),
            ],
            Json(serde_json::json!({ "deleted": affected > 0 }) as Value),
        )
            .into_response(),
        Err(_) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayUnreachable);
            json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE")
        }
    }
}

/// Canonical Merchant Verification Claim DTO (`ADR-0007` §10.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MerchantVerificationClaimDto {
    pub claim_id: String,
    pub claimant_pubkey: String,
    pub osm_node_id: Option<i64>,
    pub requested_shop_name: String,
    pub requested_category: String,
    pub requested_landmark: String,
    pub requested_lat_e5: Option<i32>,
    pub requested_lon_e5: Option<i32>,
    pub steward_note: String,
    pub status: String,
    pub reviewed_by_pubkey: Option<String>,
    pub review_reason: String,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

/// Request payload for `POST /api/v1/merchants/claims` (`ADR-0007` §10.3).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MerchantClaimSubmitRequest {
    #[serde(default)]
    pub osm_node_id: Option<i64>,
    #[serde(default)]
    pub requested_shop_name: Option<String>,
    #[serde(default)]
    pub requested_category: Option<String>,
    #[serde(default)]
    pub requested_landmark: Option<String>,
    #[serde(default)]
    pub requested_lat_e5: Option<i32>,
    #[serde(default)]
    pub requested_lon_e5: Option<i32>,
    #[serde(default)]
    pub steward_note: Option<String>,
}

/// Returns `true` strictly for active non-banned member roles permitted to access
/// `/api/v1/merchants/claims*` (`ADR-0007` §10.3: excludes `Tourist`, `ShopManager`, `CashierPos`,
/// which fail closed with `403 RELAY_CHANNEL_ACL_DENIED`).
/// Note: `VerifiedMerchant` is allowed through auth so `GET /me` returns their approved claim
/// while `POST /api/v1/merchants/claims` fails closed with `409 MERCHANT_SHOP_ALREADY_CLAIMED`.
#[must_use]
pub fn is_allowed_merchant_claim_member(roles: &[CommunityRole]) -> bool {
    roles.iter().any(|r| {
        matches!(
            r,
            CommunityRole::Owner
                | CommunityRole::BoardAdmin
                | CommunityRole::Moderator
                | CommunityRole::Educator
                | CommunityRole::VerifiedMerchant
                | CommunityRole::ProgramMember
                | CommunityRole::Neighbor
                | CommunityRole::ProbationMember
        )
    })
}

/// Returns `true` strictly for active non-banned members eligible to SUBMIT a new merchant
/// verification claim (`SEC-SF-02`: excludes `Tourist`, `ShopManager`, `CashierPos` -> `403`,
/// AND excludes existing `VerifiedMerchant` -> `409 MERCHANT_SHOP_ALREADY_CLAIMED`).
#[must_use]
pub fn is_eligible_merchant_claimant(roles: &[CommunityRole]) -> bool {
    is_allowed_merchant_claim_member(roles) && !roles.contains(&CommunityRole::VerifiedMerchant)
}

pub(crate) fn decode_merchant_claim_row(row: &RelayRow) -> Option<MerchantVerificationClaimDto> {
    Some(MerchantVerificationClaimDto {
        claim_id: row.try_get_string("claim_id").ok()?,
        claimant_pubkey: row.try_get_string("claimant_pubkey").ok()?,
        osm_node_id: row.try_get_opt_i64("osm_node_id").ok()?,
        requested_shop_name: row.try_get_string("requested_shop_name").ok()?,
        requested_category: row.try_get_string("requested_category").ok()?,
        requested_landmark: row.try_get_string("requested_landmark").ok()?,
        requested_lat_e5: row.try_get_opt_i32("requested_lat_e5").ok()?,
        requested_lon_e5: row.try_get_opt_i32("requested_lon_e5").ok()?,
        steward_note: row.try_get_string("steward_note").ok()?,
        status: row.try_get_string("status").ok()?,
        reviewed_by_pubkey: row.try_get_opt_string("reviewed_by_pubkey").ok()?,
        review_reason: row.try_get_string("review_reason").ok()?,
        created_at_unix: row.try_get_i64("created_at_unix").ok()?,
        updated_at_unix: row.try_get_i64("updated_at_unix").ok()?,
    })
}

pub(crate) fn validate_steward_note(raw: Option<&str>) -> Option<String> {
    let Some(s) = raw else {
        return Some(String::new());
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Some(String::new());
    }
    validate_plain_text_field(trimmed, 1, 280, false)
}

fn mint_merchant_claim_id(entropy: &dyn core_ports::EntropyPort) -> String {
    let mut raw = [0u8; 12];
    entropy.fill_bytes(&mut raw);
    format!("mcl_{}", hex::encode(raw))
}

fn claim_json_ok<T: Serialize>(status: StatusCode, body: &T) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(body),
    )
        .into_response()
}

fn attach_no_store_headers(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

/// Authenticated `POST /api/v1/merchants/claims` (`ADR-0007` §10.3):
/// - Active non-banned members ONLY (`Tourist` denied `403 RELAY_CHANNEL_ACL_DENIED`).
/// - Max `1` pending claim per `claimant_pubkey` (`409 MERCHANT_CLAIM_ALREADY_PENDING`).
/// - Max `3` claims in trailing `30 d` (`429 MERCHANT_CLAIM_RATE_LIMITED`).
/// - Authoritatively pre-populates coords & shop fields from `regional_btcmap_merchants` for OSM claims.
pub async fn post_merchant_claim_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body_sha = sha256_hex(&body);
    let (caller_pk, _roles) = match authenticate_nip98_for_merchant_claim_member_pub(
        &headers,
        &state,
        "POST",
        "/api/v1/merchants/claims",
        Some(&body_sha),
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            record_nip98_auth_err_pub(&state, MODULE_BOUNDARY, err.0);
            return attach_no_store_headers(err.into_response());
        }
    };

    let Ok(req) = serde_json::from_slice::<MerchantClaimSubmitRequest>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "MERCHANT_CLAIM_INVALID_PAYLOAD");
    };

    let Some(steward_note) = validate_steward_note(req.steward_note.as_deref()) else {
        return json_err(StatusCode::BAD_REQUEST, "MERCHANT_CLAIM_INVALID_NOTE");
    };
    if let Some(nid) = req.osm_node_id {
        if nid <= 0 {
            return json_err(StatusCode::BAD_REQUEST, "MERCHANT_CLAIM_INVALID_PAYLOAD");
        }
    }

    let now = state.clock.now_unix();
    let window_cutoff = now.saturating_sub(MERCHANT_CLAIM_RATE_WINDOW_SECONDS);
    let effective = state.effective_map_config_snapshot();

    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayUnreachable);
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    // Re-verify active non-banned member standing inside write tx
    let member_row = match tx
        .fetch_optional(
            "SELECT roles_json, is_banned FROM community_members WHERE pubkey_hex64 = ?1 LIMIT 1",
            &[BindParam::Text(&caller_pk)],
        )
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::FORBIDDEN, ErrorCode::RelayMembershipDenied.as_str());
        }
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    if member_row.try_get_i32("is_banned").unwrap_or(1) != 0 {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return json_err(StatusCode::FORBIDDEN, ErrorCode::RelayMembershipDenied.as_str());
    }
    let live_roles: Vec<CommunityRole> = member_row
        .try_get_string("roles_json")
        .ok()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();
    if !is_allowed_merchant_claim_member(&live_roles) {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return json_err(StatusCode::FORBIDDEN, ErrorCode::RelayChannelAclDenied.as_str());
    }

    // 0. SEC-SF-02: Existing VerifiedMerchant or storefront owner CANNOT submit a second claim (`409`)
    let already_owns_storefront = match tx
        .fetch_optional(
            "SELECT 1 FROM verified_merchant_storefronts WHERE merchant_pubkey = ?1 LIMIT 1",
            &[BindParam::Text(&caller_pk)],
        )
        .await
    {
        Ok(opt) => opt.is_some(),
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    if !is_eligible_merchant_claimant(&live_roles) || already_owns_storefront {
        let _ = tx.rollback().await;
        drop(_write_guard);
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::MerchantShopAlreadyClaimed);
        return json_err(
            StatusCode::CONFLICT,
            ErrorCode::MerchantShopAlreadyClaimed.as_str(),
        );
    }

    // 1. Anti-spam: max 1 active pending claim per claimant_pubkey
    let pending_exists = match tx
        .fetch_optional(
            "SELECT 1 FROM merchant_verification_claims WHERE claimant_pubkey = ?1 AND status = 'pending' LIMIT 1",
            &[BindParam::Text(&caller_pk)],
        )
        .await
    {
        Ok(opt) => opt.is_some(),
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    if pending_exists {
        let _ = tx.rollback().await;
        drop(_write_guard);
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::MerchantClaimAlreadyPending);
        return json_err(
            StatusCode::CONFLICT,
            ErrorCode::MerchantClaimAlreadyPending.as_str(),
        );
    }

    // 2. Anti-spam: max 3 claims in trailing 30d window
    let recent_count = match tx
        .fetch_scalar_i64(
            "SELECT COUNT(*) FROM merchant_verification_claims \
             WHERE claimant_pubkey = ?1 AND created_at_unix >= ?2",
            &[BindParam::Text(&caller_pk), BindParam::I64(window_cutoff)],
        )
        .await
    {
        Ok(c) => c,
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    if recent_count >= MERCHANT_CLAIM_MAX_PER_30_DAYS {
        let _ = tx.rollback().await;
        drop(_write_guard);
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::MerchantClaimRateLimited);
        return json_err(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::MerchantClaimRateLimited.as_str(),
        );
    }

    // 3. Resolve authoritative shop fields (OSM DB row vs new non-OSM shop)
    let (
        requested_shop_name,
        requested_category,
        requested_landmark,
        requested_lat_e5,
        requested_lon_e5,
    ) = if let Some(nid) = req.osm_node_id {
        let osm_row = match tx
            .fetch_optional(
                "SELECT name, category, lat_e5, lon_e5, neighborhood \
                 FROM regional_btcmap_merchants WHERE osm_node_id = ?1 LIMIT 1",
                &[BindParam::I64(nid)],
            )
            .await
        {
            Ok(Some(r)) => r,
            Ok(None) => {
                let _ = tx.rollback().await;
                drop(_write_guard);
                return json_err(StatusCode::NOT_FOUND, "MERCHANT_OSM_SHOP_NOT_FOUND");
            }
            Err(_) => {
                let _ = tx.rollback().await;
                drop(_write_guard);
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
            }
        };

        let already_claimed = match tx
            .fetch_optional(
                "SELECT 1 FROM verified_merchant_storefronts WHERE osm_node_id = ?1 LIMIT 1",
                &[BindParam::I64(nid)],
            )
            .await
        {
            Ok(opt) => opt.is_some(),
            Err(_) => {
                let _ = tx.rollback().await;
                drop(_write_guard);
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
            }
        };
        if already_claimed {
            let _ = tx.rollback().await;
            drop(_write_guard);
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::MerchantShopAlreadyClaimed);
            return json_err(
                StatusCode::CONFLICT,
                ErrorCode::MerchantShopAlreadyClaimed.as_str(),
            );
        }

        let osm_name_raw = osm_row.try_get_string("name").unwrap_or_default();
        let osm_name_trunc: String = osm_name_raw.trim().chars().take(64).collect();
        let shop_name = validate_plain_text_field(&osm_name_trunc, 1, 64, false)
            .unwrap_or_else(|| "Bitcoin Merchant".to_string());
        let osm_cat_raw = osm_row
            .try_get_string("category")
            .unwrap_or_else(|_| "merchant".to_string());
        let shop_category =
            validate_shop_category(Some(&osm_cat_raw)).unwrap_or_else(|| "merchant".to_string());
        let osm_nb_raw = osm_row.try_get_string("neighborhood").unwrap_or_default();
        let osm_nb_trunc: String = osm_nb_raw.trim().chars().take(96).collect();
        let landmark = if osm_nb_trunc.is_empty() {
            "OpenStreetMap location".to_string()
        } else {
            validate_plain_text_field(&osm_nb_trunc, 1, 96, false)
                .unwrap_or_else(|| "OpenStreetMap location".to_string())
        };
        let (Ok(lat_e5), Ok(lon_e5)) = (
            osm_row.try_get_i32("lat_e5"),
            osm_row.try_get_i32("lon_e5"),
        ) else {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        };
        // SEC-SF-07: Enforce active bbox containment on OSM claims at POST time (zero clamping!)
        let Some(bbox) = effective.bbox else {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
        };
        if !bbox.contains_e5(lat_e5, lon_e5) {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
        }
        (shop_name, shop_category, landmark, Some(lat_e5), Some(lon_e5))
    } else {
        let Some(raw_name) = req.requested_shop_name.as_deref() else {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_NAME");
        };
        let Some(shop_name) = validate_plain_text_field(raw_name, 1, 64, true) else {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_NAME");
        };
        let Some(shop_category) = validate_shop_category(req.requested_category.as_deref()) else {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_CATEGORY");
        };
        let Some(raw_landmark) = req.requested_landmark.as_deref() else {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_LABEL");
        };
        let Some(landmark) = validate_plain_text_field(raw_landmark, 1, 96, true) else {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_LABEL");
        };

        let (lat_opt, lon_opt) = match (req.requested_lat_e5, req.requested_lon_e5) {
            (None, None) => (None, None),
            (Some(lat), Some(lon)) => {
                let Some(bbox) = effective.bbox else {
                    let _ = tx.rollback().await;
                    drop(_write_guard);
                    return json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
                };
                if !bbox.contains_e5(lat, lon) {
                    let _ = tx.rollback().await;
                    drop(_write_guard);
                    return json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
                }
                (Some(lat), Some(lon))
            }
            _ => {
                let _ = tx.rollback().await;
                drop(_write_guard);
                return json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
            }
        };
        (shop_name, shop_category, landmark, lat_opt, lon_opt)
    };

    let claim_id = mint_merchant_claim_id(state.entropy.as_ref());
    if let Err(err) = tx
        .execute(
            "INSERT INTO merchant_verification_claims \
             (claim_id, claimant_pubkey, osm_node_id, requested_shop_name, requested_category, \
              requested_landmark, requested_lat_e5, requested_lon_e5, steward_note, status, \
              reviewed_by_pubkey, review_reason, created_at_unix, updated_at_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'pending', NULL, '', ?10, ?10)",
            &[
                BindParam::Text(&claim_id),
                BindParam::Text(&caller_pk),
                BindParam::OptI64(req.osm_node_id),
                BindParam::Text(&requested_shop_name),
                BindParam::Text(&requested_category),
                BindParam::Text(&requested_landmark),
                BindParam::OptI32(requested_lat_e5),
                BindParam::OptI32(requested_lon_e5),
                BindParam::Text(&steward_note),
                BindParam::I64(now),
            ],
        )
        .await
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        let lower = err.to_string().to_ascii_lowercase();
        if lower.contains("unique") || lower.contains("duplicate") {
            return json_err(
                StatusCode::CONFLICT,
                ErrorCode::MerchantClaimAlreadyPending.as_str(),
            );
        }
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    let dto = MerchantVerificationClaimDto {
        claim_id,
        claimant_pubkey: caller_pk,
        osm_node_id: req.osm_node_id,
        requested_shop_name,
        requested_category,
        requested_landmark,
        requested_lat_e5,
        requested_lon_e5,
        steward_note,
        status: "pending".to_string(),
        reviewed_by_pubkey: None,
        review_reason: String::new(),
        created_at_unix: now,
        updated_at_unix: now,
    };

    claim_json_ok(StatusCode::CREATED, &serde_json::json!({ "claim": dto }))
}

/// Authenticated `GET /api/v1/merchants/claims/me` (`ADR-0007` §10.3):
/// returns caller's active `pending` claim or most recent claim (`{ "claim": MerchantVerificationClaimDto | null }`).
pub async fn get_my_merchant_claim_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let (caller_pk, _roles) = match authenticate_nip98_for_merchant_claim_member_pub(
        &headers,
        &state,
        "GET",
        "/api/v1/merchants/claims/me",
        None,
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            record_nip98_auth_err_pub(&state, MODULE_BOUNDARY, err.0);
            return attach_no_store_headers(err.into_response());
        }
    };

    let row_opt = match state
        .pool
        .fetch_optional(
            "SELECT claim_id, claimant_pubkey, osm_node_id, requested_shop_name, requested_category, \
                    requested_landmark, requested_lat_e5, requested_lon_e5, steward_note, status, \
                    reviewed_by_pubkey, review_reason, created_at_unix, updated_at_unix \
             FROM merchant_verification_claims \
             WHERE claimant_pubkey = ?1 \
             ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END ASC, created_at_unix DESC, claim_id DESC \
             LIMIT 1",
            &[BindParam::Text(&caller_pk)],
        )
        .await
    {
        Ok(r) => r,
        Err(_) => {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayUnreachable);
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let claim = row_opt.as_ref().and_then(decode_merchant_claim_row);
    claim_json_ok(StatusCode::OK, &serde_json::json!({ "claim": claim }))
}

/// Authenticated `DELETE /api/v1/merchants/claims/me` (`ADR-0007` §10.3):
/// withdraws caller's active `pending` claim (`status = 'withdrawn'`), returning `200 OK { "claim": ... }`
/// or `404` if none is pending.
pub async fn delete_my_merchant_claim_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let (caller_pk, _roles) = match authenticate_nip98_for_merchant_claim_member_pub(
        &headers,
        &state,
        "DELETE",
        "/api/v1/merchants/claims/me",
        None,
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            record_nip98_auth_err_pub(&state, MODULE_BOUNDARY, err.0);
            return attach_no_store_headers(err.into_response());
        }
    };

    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let existing_row = match tx
        .fetch_optional(
            "SELECT claim_id, claimant_pubkey, osm_node_id, requested_shop_name, requested_category, \
                    requested_landmark, requested_lat_e5, requested_lon_e5, steward_note, status, \
                    reviewed_by_pubkey, review_reason, created_at_unix, updated_at_unix \
             FROM merchant_verification_claims \
             WHERE claimant_pubkey = ?1 AND status = 'pending' LIMIT 1",
            &[BindParam::Text(&caller_pk)],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::NOT_FOUND, "MERCHANT_CLAIM_NOT_FOUND");
        }
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let Some(mut claim) = decode_merchant_claim_row(&existing_row) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };

    let updated = match tx
        .execute(
            "UPDATE merchant_verification_claims \
             SET status = 'withdrawn', updated_at_unix = ?1 \
             WHERE claim_id = ?2 AND claimant_pubkey = ?3 AND status = 'pending'",
            &[
                BindParam::I64(now),
                BindParam::Text(&claim.claim_id),
                BindParam::Text(&caller_pk),
            ],
        )
        .await
    {
        Ok(n) => n,
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    if updated != 1 {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return json_err(StatusCode::NOT_FOUND, "MERCHANT_CLAIM_NOT_FOUND");
    }

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    claim.status = "withdrawn".to_string();
    claim.updated_at_unix = now;
    claim_json_ok(StatusCode::OK, &serde_json::json!({ "claim": claim }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::map_tiles::bbox_and_zoom_for_radius;

    #[test]
    fn osm_overpass_parser_sanitizes_ways_nodes_drops_oob_and_dedups() {
        let (bbox, min_z, def_z, max_z) =
            bbox_and_zoom_for_radius(-115_000, 3_695_000, 5_000, "t-osm-bbox").unwrap();
        assert_eq!((min_z, def_z, max_z), (12, 13, 17));

        let payload = serde_json::json!({
            "elements": [
                {
                    "type": "node",
                    "id": 42001,
                    "lat": -1.15010,
                    "lon": 36.95020,
                    "tags": {
                        "name": "Kimbo Fresh Roasters",
                        "amenity": "cafe",
                        "addr:street": "Kenyatta Rd",
                        "addr:suburb": "Kimbo",
                        "opening_hours": "Mo-Sa 07:00-19:00",
                        "payment:lightning": "yes",
                        "currency:XBT": "yes"
                    }
                },
                {
                    "type": "way",
                    "id": 42002,
                    "center": { "lat": -1.14950, "lon": 36.95100 },
                    "tags": {
                        "name": "Ruiru Bakery",
                        "shop": "bakery",
                        "payment:bitcoin": "yes"
                    }
                },
                // Duplicate osm_node_id -> dropped
                {
                    "type": "node",
                    "id": 42001,
                    "lat": -1.15010,
                    "lon": 36.95020,
                    "tags": { "name": "Dup", "payment:lightning": "yes" }
                },
                // Unnamed node -> dropped
                {
                    "type": "node",
                    "id": 42003,
                    "lat": -1.15000,
                    "lon": 36.95000,
                    "tags": { "payment:lightning": "yes" }
                },
                // Out of bbox -> strictly dropped (never clamped!)
                {
                    "type": "node",
                    "id": 42004,
                    "lat": -4.04347,
                    "lon": 39.66821,
                    "tags": { "name": "Mombasa Shop", "payment:lightning": "yes" }
                },
                // XSS name -> dropped
                {
                    "type": "node",
                    "id": 42005,
                    "lat": -1.15000,
                    "lon": 36.95000,
                    "tags": { "name": "<script>alert(1)</script>", "payment:lightning": "yes" }
                }
            ]
        });

        let bytes = serde_json::to_vec(&payload).unwrap();
        let (rows, dropped) = parse_and_sanitize_osm_overpass_json(&bytes, bbox, "t-parse").unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(dropped, 4);

        assert_eq!(rows[0].btcmap_id, "osm:node:42001");
        assert_eq!(rows[0].osm_node_id, 42001);
        assert_eq!(rows[0].name, "Kimbo Fresh Roasters");
        assert_eq!(rows[0].category, "cafe");
        assert_eq!(rows[0].neighborhood, "Kenyatta Rd, Kimbo");
        assert_eq!(rows[0].opening_hours, "Mo-Sa 07:00-19:00");
        assert!(rows[0].accepts_lightning);
        assert!(rows[0].accepts_onchain);

        assert_eq!(rows[1].btcmap_id, "osm:way:42002");
        assert_eq!(rows[1].osm_node_id, 42002);
        assert_eq!(rows[1].name, "Ruiru Bakery");
        assert_eq!(rows[1].category, "bakery");
        assert!(!rows[1].accepts_lightning);
        assert!(rows[1].accepts_onchain);
    }

    #[test]
    fn map_merchant_source_serializes_osm_external_and_aliases_btcmap_regional() {
        let ser = serde_json::to_string(&MapMerchantSource::OsmExternal).unwrap();
        assert_eq!(ser, "\"osm_external\"");
        let de_new: MapMerchantSource = serde_json::from_str("\"osm_external\"").unwrap();
        let de_old: MapMerchantSource = serde_json::from_str("\"btcmap_regional\"").unwrap();
        assert_eq!(de_new, MapMerchantSource::OsmExternal);
        assert_eq!(de_old, MapMerchantSource::OsmExternal);
        assert_eq!(de_old, MapMerchantSource::BtcmapRegional);
    }

    #[test]
    fn overpass_query_and_ssrf_url_validation() {
        let (bbox, _, _, _) =
            bbox_and_zoom_for_radius(-115_000, 3_695_000, 1_000, "t-q").unwrap();
        let ql = build_osm_overpass_query(bbox);
        assert!(ql.contains("currency:XBT"));
        assert!(ql.contains("payment:lightning"));
        assert!(ql.contains("payment:bitcoin"));
        assert!(ql.contains("payment:onchain"));
        assert!(ql.contains("out center tags;"));

        // Reject non-HTTPS / private IP Overpass endpoints fail-closed
        assert!(PinnedHttpsOsmOverpassSync::new("http://overpass-api.de/api/interpreter", "t1").is_err());
        assert!(PinnedHttpsOsmOverpassSync::new("https://127.0.0.1/api/interpreter", "t2").is_err());
        assert!(PinnedHttpsOsmOverpassSync::new("https://169.254.169.254/latest", "t3").is_err());
        assert!(PinnedHttpsOsmOverpassSync::new_default("t4").is_ok());
    }

    #[tokio::test]
    async fn overpass_http11_stream_enforces_chunked_redirects_429_and_2mib_cap() {
        let (bbox, _, _, _) =
            bbox_and_zoom_for_radius(-115_000, 3_695_000, 1_000, "t-http").unwrap();
        let raw_req = build_osm_overpass_http_request("overpass-api.de", "/api/interpreter", bbox);

        // 1. Valid Content-Length JSON response
        {
            let (mut client, mut server) = tokio::io::duplex(8192);
            let srv = tokio::spawn(async move {
                let mut req_buf = vec![0u8; 4096];
                let n = server.read(&mut req_buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                assert!(req_str.starts_with("POST /api/interpreter HTTP/1.1\r\n"));
                assert!(req_str.contains("Content-Type: application/x-www-form-urlencoded\r\n"));
                let body = r#"{"elements":[]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                server.write_all(resp.as_bytes()).await.unwrap();
                server.shutdown().await.unwrap();
            });
            let got = execute_overpass_http11_over_stream(&mut client, &raw_req, "t-ok")
                .await
                .unwrap();
            assert_eq!(got, br#"{"elements":[]}"#);
            srv.await.unwrap();
        }

        // 2. Valid chunked transfer-encoding JSON response
        {
            let (mut client, mut server) = tokio::io::duplex(8192);
            let srv = tokio::spawn(async move {
                let mut req_buf = vec![0u8; 4096];
                let _ = server.read(&mut req_buf).await.unwrap();
                let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n{\"elemen\r\n7\r\nts\":[]}\r\n0\r\n\r\n";
                server.write_all(resp.as_bytes()).await.unwrap();
                server.shutdown().await.unwrap();
            });
            let got = execute_overpass_http11_over_stream(&mut client, &raw_req, "t-chunk")
                .await
                .unwrap();
            assert_eq!(got, br#"{"elements":[]}"#);
            srv.await.unwrap();
        }

        // 3. HTTP 302 redirect -> hard SSRF block (max_redirects = 0!)
        {
            let (mut client, mut server) = tokio::io::duplex(8192);
            let srv = tokio::spawn(async move {
                let mut req_buf = vec![0u8; 4096];
                let _ = server.read(&mut req_buf).await.unwrap();
                let resp = "HTTP/1.1 302 Found\r\nLocation: https://169.254.169.254/meta\r\nContent-Length: 0\r\n\r\n";
                server.write_all(resp.as_bytes()).await.unwrap();
                server.shutdown().await.unwrap();
            });
            let err = execute_overpass_http11_over_stream(&mut client, &raw_req, "t-302")
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::WalletLnurlSsrfBlocked);
            srv.await.unwrap();
        }

        // 4. HTTP 429 rate-limited -> RelayRateLimited
        {
            let (mut client, mut server) = tokio::io::duplex(8192);
            let srv = tokio::spawn(async move {
                let mut req_buf = vec![0u8; 4096];
                let _ = server.read(&mut req_buf).await.unwrap();
                let resp = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: 0\r\n\r\n";
                server.write_all(resp.as_bytes()).await.unwrap();
                server.shutdown().await.unwrap();
            });
            let err = execute_overpass_http11_over_stream(&mut client, &raw_req, "t-429")
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::RelayRateLimited);
            srv.await.unwrap();
        }

        // 5. Oversized Content-Length > 2 MiB -> BlossomQuotaExceeded
        {
            let (mut client, mut server) = tokio::io::duplex(8192);
            let srv = tokio::spawn(async move {
                let mut req_buf = vec![0u8; 4096];
                let _ = server.read(&mut req_buf).await.unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    MAX_BTCMAP_RESPONSE_BYTES + 1
                );
                server.write_all(resp.as_bytes()).await.unwrap();
                server.shutdown().await.unwrap();
            });
            let err = execute_overpass_http11_over_stream(&mut client, &raw_req, "t-big")
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::BlossomQuotaExceeded);
            srv.await.unwrap();
        }

        // 6. Truncated chunked response missing final CRLF after `0\r\n` -> BlossomMimeRejected (`SEC-SE-09`)
        {
            let (mut client, mut server) = tokio::io::duplex(8192);
            let srv = tokio::spawn(async move {
                let mut req_buf = vec![0u8; 4096];
                let _ = server.read(&mut req_buf).await.unwrap();
                let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n{\"elemen\r\n7\r\nts\":[]}\r\n0\r\n";
                server.write_all(resp.as_bytes()).await.unwrap();
                server.shutdown().await.unwrap();
            });
            let err = execute_overpass_http11_over_stream(&mut client, &raw_req, "t-trunc-chunk")
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::BlossomMimeRejected);
            srv.await.unwrap();
        }
    }
}
