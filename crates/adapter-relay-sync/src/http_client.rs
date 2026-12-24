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
    commerce::{
        default_market_listing_categories, validate_community_market_categories,
        validate_market_p2p_expiry_days,
    },
    directory_and_gps::{
        parse_and_validate_bare_https_origin, parse_and_validate_directory_card,
        validate_nip11_compliance_for_relay_host,
    },
    handles_and_profiles::is_canonical_hex64,
    ssrf::{is_valid_public_fqdn, validate_resolved_dial_ips_with_code, REQUIRED_HTTPS_PORT},
};
use core_types::{
    CircularEconomyNip11V1, CommunityRole, DomainError, ErrorCode, MediaClass,
    DEFAULT_MARKET_P2P_EXPIRY_DAYS, MARKET_LISTING_MAX_CUSTOM_CATEGORIES, MEDIA_IMAGE_MAX_BYTES,
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use zeroize::Zeroizing;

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
/// Single end-to-end deadline for Blossom upload/download (`30 s`, `SEC-M22-04`).
pub const BLOSSOM_TIMEOUT: Duration = Duration::from_secs(30);

/// Validated NIP-11 fetch result including optional top-level `pubkey`, canonical bare `blossom_url`,
/// community `p2p_listing_expiry_days` (`1..=365`, default `30`), and community `market_categories`
/// (`1..=20` unique plain-text categories, defaulting to the 12 canonical `MARKET_LISTING_CATEGORIES`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nip11FetchedDocument {
    pub canonical_wss_url: String,
    pub relay_host: String,
    pub canonical_blossom_url: String,
    pub pubkey: Option<String>,
    pub p2p_listing_expiry_days: u32,
    pub market_categories: Vec<String>,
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

    // Extract & validate optional `circular_economy_profile.market_categories` (`1..=20` unique
    // plain-text labels, `2..=32` chars each; absent/null/empty defaults to the 12 canonical
    // `MARKET_LISTING_CATEGORIES`) before strict `CircularEconomyNip11V1` (`deny_unknown_fields`)
    // deserialization.
    let market_categories = match val
        .get_mut("circular_economy_profile")
        .and_then(Value::as_object_mut)
        .and_then(|obj| obj.remove("market_categories"))
    {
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

    Ok(Nip11FetchedDocument {
        canonical_wss_url: format!("wss://{}", relay_host.to_ascii_lowercase()),
        relay_host: relay_host.to_ascii_lowercase(),
        canonical_blossom_url,
        pubkey: optional_pubkey,
        p2p_listing_expiry_days,
        market_categories,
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

fn extract_server_error_code(body: &[u8]) -> Option<ErrorCode> {
    let val: Value = serde_json::from_slice(body).ok()?;
    let code_str = val.get("error")?.as_str()?;
    serde_json::from_value::<ErrorCode>(Value::String(code_str.to_string())).ok()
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

    // Enforce `max_redirects = 0` strictly BEFORE reading any body!
    if (300..400).contains(&status) {
        return Err(DomainError::new(ssrf_err_code, MODULE_BOUNDARY, trace_id)
            .with_detail("HTTP redirects are strictly blocked (max_redirects=0)"));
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
        body: resp_body,
    })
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

    #[cfg(feature = "live-relay-tls")]
    mod live_tls_http_tests {
        use super::*;
        use adapter_blossom_security::strip_image_metadata_strict;
        use core_custody::SeparatedKeyVault;
        use core_ports::ClockPort;
        use core_protocol_engine::nip42::RelayBootConfig;
        use core_types::DirectoryCard7Fields;
        use relay_server::{
            startup_preflight::RelayServerConfig,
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
    }
}
