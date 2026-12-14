//! Tier-1 SSRF-Pinned HTTPS LNURL-Pay Transport & Parsers (`crates/adapter-wallet-spark/src/lnurl_http.rs`).
//!
//! Enforces `SEC-P4S5-CODE-06` (c) & `SEC-P4S6-SPEC-09` using strictly already-locked workspace
//! crates (`tokio`, `httparse`, `bytes`, zero `reqwest`, zero new crates in `Cargo.lock`):
//! - Strict `https://`-only, port 443, public FQDN pre-validation (`http://` -> `WalletPlaintextHttpLnurlBlocked`).
//! - Single-pass DNS resolution + multi-IP fail-closed global-unicast validation via canonical
//!   `core_protocol_engine::ssrf::validate_resolved_dial_ips_with_code`.
//! - Socket-level IP + TLS SNI pinning (`PinnedTlsConnector::connect_pinned(pinned_addr, fqdn)` —
//!   ZERO DNS re-resolution, ZERO plaintext downgrade).
//! - Hardened RFC 9112 HTTP/1.1 client over `httparse`: `max_redirects = 0`, bounded `16 KiB`
//!   header buffer & `<= 64` response headers, strict HTTP `200 OK` + `Content-Type: application/json*`,
//!   anti-smuggling (`CL`+`TE` conflict & duplicate header rejection), incremental `<= 32 KiB`
//!   streaming body cap (both `Content-Length` & `Transfer-Encoding: chunked`), single `5s`
//!   end-to-end deadline, and panic-free sync-to-async Tokio bridge.
//! - Zero attacker `reason` string echo in `DomainError.safe_detail` (`SEC-P4S6-SPEC-08`).

use core_ports::{LnurlHttpClientPort, LnurlHttpResponse};
use core_protocol_engine::{
    handles_and_profiles::is_canonical_hex64,
    nip57::MAX_BOLT11_AMOUNT_SATS,
    ssrf::{validate_lnurl_https_url, validate_resolved_dial_ips_with_code},
};
use core_types::{DomainError, ErrorCode};
use serde_json::Value;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

const MODULE_BOUNDARY: &str = "adapter-wallet-spark::lnurl_http";

/// Maximum permitted HTTP response body bytes for LNURL-pay JSON payloads (`32 KiB`).
pub const LNURL_MAX_RESPONSE_BYTES: usize = 32 * 1024;

/// Maximum HTTP/1.1 response header block byte ceiling (`16 KiB` — `SEC-P4S6-SPEC-09`).
pub const LNURL_MAX_HEADER_BUF_BYTES: usize = 16 * 1024;

/// Maximum permitted HTTP response header count (`SEC-P4S6-SPEC-09`).
pub const LNURL_MAX_RESPONSE_HEADERS: usize = 64;

/// Hard redirect ceiling for LNURL HTTPS requests (`max_redirects = 0`).
pub const LNURL_MAX_REDIRECTS: usize = 0;

/// Single end-to-end deadline covering DNS + TCP + TLS + headers + full body streaming (`5s`).
pub const LNURL_TOTAL_TIMEOUT_MS: u64 = 5_000;

/// Maximum accepted BOLT11 `pr` invoice length returned by LNURL callback.
const MAX_CALLBACK_BOLT11_LEN: usize = 2_048;

/// Maximum length of a single HTTP/1.1 chunk-size header line.
const MAX_CHUNK_HEADER_LINE_BYTES: usize = 64;

/// Injectable DNS resolver seam so `PinnedLnurlHttpsClient` validates all A/AAAA records
/// BEFORE dialing a single pinned `SocketAddr`.
pub trait DnsResolver: Send + Sync {
    fn resolve<'a>(
        &'a self,
        fqdn: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>>;
}

/// Injectable socket-pinned TLS connector seam (`ZERO` DNS re-resolution inside connector).
pub trait PinnedTlsConnector: Send + Sync {
    type Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static;

    /// Connects directly to `pinned_addr` (NEVER re-resolving `verified_fqdn`!) and completes
    /// a TLS 1.3+ handshake with SNI and X.509 hostname verification bound strictly to `verified_fqdn`.
    fn connect_pinned<'a>(
        &'a self,
        pinned_addr: SocketAddr,
        verified_fqdn: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Stream, String>> + Send + 'a>>;
}

/// Standard Tokio async DNS resolver using `tokio::net::lookup_host`.
#[derive(Debug, Default, Clone, Copy)]
pub struct TokioDnsResolver;

impl DnsResolver for TokioDnsResolver {
    fn resolve<'a>(
        &'a self,
        fqdn: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((fqdn, port))
                .await
                .map_err(|_| "dns lookup failed".to_string())?;
            Ok(addrs.map(|sa| sa.ip()).collect())
        })
    }
}

/// Fail-closed default TLS connector active whenever opt-in `live-tls` is NOT compiled.
/// Guarantees ZERO accidental plaintext HTTP downgrade in offline/default builds (`SEC-P4S6-SPEC-09`).
#[derive(Debug, Default, Clone, Copy)]
pub struct DisabledLiveTlsConnector;

impl PinnedTlsConnector for DisabledLiveTlsConnector {
    type Stream = tokio::io::DuplexStream;

    fn connect_pinned<'a>(
        &'a self,
        _pinned_addr: SocketAddr,
        _verified_fqdn: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Stream, String>> + Send + 'a>> {
        Box::pin(async { Err("live-tls feature not enabled".to_string()) })
    }
}

/// Tier-1 SSRF-pinned HTTPS JSON GET client implementing [`LnurlHttpClientPort`].
pub struct PinnedLnurlHttpsClient<R: DnsResolver, T: PinnedTlsConnector> {
    resolver: R,
    connector: T,
    timeout: Duration,
}

impl PinnedLnurlHttpsClient<TokioDnsResolver, DisabledLiveTlsConnector> {
    /// Creates the default fail-closed offline client (`DisabledLiveTlsConnector`, `5s` deadline).
    #[must_use]
    pub fn new_fail_closed_default() -> Self {
        Self::new(TokioDnsResolver, DisabledLiveTlsConnector)
    }
}

impl<R: DnsResolver, T: PinnedTlsConnector> PinnedLnurlHttpsClient<R, T> {
    #[must_use]
    pub fn new(resolver: R, connector: T) -> Self {
        Self {
            resolver,
            connector,
            timeout: Duration::from_millis(LNURL_TOTAL_TIMEOUT_MS),
        }
    }

    /// Overrides the single end-to-end deadline (clamped strictly to `1..=5_000` ms).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        let max_dur = Duration::from_millis(LNURL_TOTAL_TIMEOUT_MS);
        let min_dur = Duration::from_millis(1);
        self.timeout = timeout.clamp(min_dur, max_dur);
        self
    }

    /// Async implementation enforcing all SSRF, IP+SNI pinning, header-bound, status-200,
    /// `application/json`, `0`-redirect, `<= 32 KiB` streaming, and `<= 5s` timeout invariants.
    pub async fn get_https_json_async(
        &self,
        url: &str,
        trace_id: &str,
    ) -> Result<LnurlHttpResponse, DomainError> {
        // 1. Pre-validate scheme/port/public-FQDN/hygiene BEFORE any DNS or socket call.
        let validated = validate_lnurl_https_url(url, trace_id)?;

        // 2. Single end-to-end deadline enclosing DNS -> IP check -> pinned connect -> HTTP/1.1 -> body.
        let fut = async {
            let ips = self
                .resolver
                .resolve(&validated.fqdn, validated.port)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("LNURL DNS resolution failed")
                })?;

            // Fail closed if RRset is empty OR ANY returned IP is non-global-unicast.
            let validated_ip = validate_resolved_dial_ips_with_code(
                &ips,
                ErrorCode::WalletLnurlSsrfBlocked,
                MODULE_BOUNDARY,
                trace_id,
            )?;
            let pinned_addr = SocketAddr::new(validated_ip, validated.port);

            // Connect directly to validated SocketAddr with SNI/X.509 bound to verified_fqdn.
            let mut stream = self
                .connector
                .connect_pinned(pinned_addr, &validated.fqdn)
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("pinned TLS connection unavailable or failed")
                })?;

            // Minimal RFC 9112 GET with pinned Host header; ZERO Cookie/Authorization/X-Forwarded-*.
            let req_wire = format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
                validated.path_and_query, validated.fqdn
            );
            stream
                .write_all(req_wire.as_bytes())
                .await
                .map_err(|_| {
                    DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("failed writing LNURL HTTP/1.1 request")
                })?;
            stream.flush().await.map_err(|_| {
                DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed flushing LNURL HTTP/1.1 request")
            })?;

            // Read HTTP/1.1 response header block strictly bounded by `LNURL_MAX_HEADER_BUF_BYTES` (16 KiB).
            let mut raw_buf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                if let Some(pos) = find_crlf_crlf(&raw_buf) {
                    if pos > LNURL_MAX_HEADER_BUF_BYTES {
                        return Err(DomainError::new(
                            ErrorCode::WalletLnurlSsrfBlocked,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("LNURL response headers exceeded 16 KiB buffer cap"));
                    }
                    break pos;
                }
                if raw_buf.len() >= LNURL_MAX_HEADER_BUF_BYTES {
                    return Err(DomainError::new(
                        ErrorCode::WalletLnurlSsrfBlocked,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("LNURL response headers exceeded 16 KiB buffer cap"));
                }
                let n = stream.read(&mut tmp).await.map_err(|_| {
                    DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("failed reading LNURL response headers")
                })?;
                if n == 0 {
                    return Err(DomainError::new(
                        ErrorCode::WalletSspUnreachable,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("LNURL server closed connection before sending headers"));
                }
                raw_buf.extend_from_slice(&tmp[..n]);
            };

            // Parse strictly `<= 64` HTTP headers via `httparse`.
            let mut header_slots = [httparse::EMPTY_HEADER; LNURL_MAX_RESPONSE_HEADERS];
            let mut parsed = httparse::Response::new(&mut header_slots);
            let (http_minor_version, status) = match parsed.parse(&raw_buf[..header_end]) {
                Ok(httparse::Status::Complete(n)) if n == header_end => {
                    let code = parsed.code.ok_or_else(|| {
                        DomainError::new(
                            ErrorCode::WalletLnurlSsrfBlocked,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("LNURL response missing HTTP status code")
                    })?;
                    (parsed.version, code)
                }
                _ => {
                    return Err(DomainError::new(
                        ErrorCode::WalletLnurlSsrfBlocked,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("LNURL HTTP response headers malformed or exceeded 64 headers"));
                }
            };

            // Enforce `max_redirects = 0`.
            if (300..400).contains(&status) {
                return Err(DomainError::new(
                    ErrorCode::WalletLnurlSsrfBlocked,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("HTTP redirects are strictly blocked on LNURL transport (max_redirects=0)"));
            }

            // Enforce strict HTTP `200 OK`.
            if status != 200 {
                return Err(DomainError::new(
                    ErrorCode::WalletSspUnreachable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("LNURL server returned non-200 HTTP status"));
            }

            // Inspect headers with strict RFC 9112 anti-smuggling rules.
            let mut content_type_json: Option<bool> = None;
            let mut content_length: Option<usize> = None;
            let mut is_chunked = false;

            for hdr in parsed.headers.iter() {
                if hdr.name.eq_ignore_ascii_case("content-type") {
                    if content_type_json.is_some() {
                        return Err(DomainError::new(
                            ErrorCode::WalletLnurlSsrfBlocked,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("duplicate Content-Type header rejected"));
                    }
                    let ct_str = std::str::from_utf8(hdr.value).unwrap_or("");
                    let media_type = ct_str.split(';').next().unwrap_or("").trim();
                    content_type_json = Some(media_type.eq_ignore_ascii_case("application/json"));
                } else if hdr.name.eq_ignore_ascii_case("content-length") {
                    if content_length.is_some() {
                        return Err(DomainError::new(
                            ErrorCode::WalletLnurlSsrfBlocked,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("duplicate Content-Length header rejected"));
                    }
                    let cl_str = std::str::from_utf8(hdr.value).unwrap_or("").trim();
                    if cl_str.is_empty() || !cl_str.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(DomainError::new(
                            ErrorCode::WalletLnurlSsrfBlocked,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("malformed Content-Length header"));
                    }
                    let parsed_cl = cl_str.parse::<usize>().map_err(|_| {
                        DomainError::new(
                            ErrorCode::WalletLnurlSsrfBlocked,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("Content-Length overflow")
                    })?;
                    if parsed_cl > LNURL_MAX_RESPONSE_BYTES {
                        return Err(DomainError::new(
                            ErrorCode::WalletLnurlSsrfBlocked,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("LNURL Content-Length exceeds 32 KiB cap"));
                    }
                    content_length = Some(parsed_cl);
                } else if hdr.name.eq_ignore_ascii_case("transfer-encoding") {
                    // CR-P4S6-01: RFC 9112 strictly restricts `Transfer-Encoding: chunked` to HTTP/1.1.
                    if http_minor_version != Some(1) {
                        return Err(DomainError::new(
                            ErrorCode::WalletLnurlSsrfBlocked,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("Transfer-Encoding rejected on non-HTTP/1.1 response"));
                    }
                    let te_str = std::str::from_utf8(hdr.value).unwrap_or("").trim();
                    if is_chunked || !te_str.eq_ignore_ascii_case("chunked") {
                        return Err(DomainError::new(
                            ErrorCode::WalletLnurlSsrfBlocked,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail("unsupported or duplicate Transfer-Encoding header"));
                    }
                    is_chunked = true;
                }
            }

            if content_type_json != Some(true) {
                return Err(DomainError::new(
                    ErrorCode::WalletLnurlSsrfBlocked,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("LNURL response Content-Type must be application/json"));
            }

            if is_chunked && content_length.is_some() {
                return Err(DomainError::new(
                    ErrorCode::WalletLnurlSsrfBlocked,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("conflicting Transfer-Encoding and Content-Length headers rejected"));
            }

            let initial_body = &raw_buf[header_end..];
            let body = if is_chunked {
                read_chunked_body_bounded(&mut stream, initial_body, LNURL_MAX_RESPONSE_BYTES, trace_id)
                    .await?
            } else if let Some(expected_len) = content_length {
                read_fixed_body_bounded(&mut stream, initial_body, expected_len, trace_id).await?
            } else {
                read_eof_body_bounded(&mut stream, initial_body, LNURL_MAX_RESPONSE_BYTES, trace_id)
                    .await?
            };

            Ok(LnurlHttpResponse {
                status_code: status,
                body,
            })
        };

        tokio::time::timeout(self.timeout, fut).await.map_err(|_| {
            DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL HTTPS request exceeded total timeout deadline")
        })?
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

async fn read_fixed_body_bounded<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8],
    expected_len: usize,
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    if initial.len() > expected_len {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL server sent bytes exceeding Content-Length"),
        );
    }
    let mut out = Vec::with_capacity(expected_len);
    out.extend_from_slice(initial);
    let mut tmp = [0u8; 4096];
    while out.len() < expected_len {
        let remaining = expected_len - out.len();
        let to_read = remaining.min(tmp.len());
        let n = stream.read(&mut tmp[..to_read]).await.map_err(|_| {
            DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed reading LNURL response body")
        })?;
        if n == 0 {
            return Err(
                DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("LNURL response body truncated before Content-Length"),
            );
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

async fn read_eof_body_bounded<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8],
    max_bytes: usize,
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    if initial.len() > max_bytes {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL response body exceeded 32 KiB streaming cap"),
        );
    }
    let mut out = Vec::with_capacity(initial.len().min(4096));
    out.extend_from_slice(initial);
    let mut tmp = [0u8; 4096];
    loop {
        let n = stream.read(&mut tmp).await.map_err(|_| {
            DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed reading LNURL response body")
        })?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(
                DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                    .with_detail("LNURL response body exceeded 32 KiB streaming cap"),
            );
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

async fn read_chunked_body_bounded<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8],
    max_bytes: usize,
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    let mut pending = initial.to_vec();
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        // 1. Read chunk-size header line ending in CRLF
        let line_end = loop {
            if let Some(pos) = find_crlf(&pending) {
                if pos > MAX_CHUNK_HEADER_LINE_BYTES {
                    return Err(DomainError::new(
                        ErrorCode::WalletLnurlSsrfBlocked,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("malformed oversized HTTP chunk header line"));
                }
                break pos;
            }
            if pending.len() > MAX_CHUNK_HEADER_LINE_BYTES {
                return Err(DomainError::new(
                    ErrorCode::WalletLnurlSsrfBlocked,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("malformed oversized HTTP chunk header line"));
            }
            let n = stream.read(&mut tmp).await.map_err(|_| {
                DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed reading chunked LNURL body")
            })?;
            if n == 0 {
                return Err(DomainError::new(
                    ErrorCode::WalletSspUnreachable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("unexpected EOF inside chunked LNURL response"));
            }
            pending.extend_from_slice(&tmp[..n]);
        };

        // CR-P4S6-01: Never `.trim()` the chunk-size line; reject any bare CR/LF/control/non-ASCII
        // byte, enforce strict `1..=8` ASCII hex digits before optional `;ext` (zero leading/trailing
        // whitespace around chunk-size).
        let raw_line = std::str::from_utf8(&pending[..line_end]).map_err(|_| {
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("non-UTF8 HTTP chunk size line")
        })?;
        if !raw_line.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(
                DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                    .with_detail("invalid control or non-ASCII byte in HTTP chunk size line"),
            );
        }
        let size_str = match raw_line.split_once(';') {
            Some((size_part, ext_part)) => {
                if ext_part.is_empty() {
                    return Err(DomainError::new(
                        ErrorCode::WalletLnurlSsrfBlocked,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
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
            return Err(
                DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                    .with_detail("invalid HTTP chunk size line"),
            );
        }
        let chunk_len = usize::from_str_radix(size_str, 16).map_err(|_| {
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid HTTP chunk size hex")
        })?;
        pending.drain(..line_end + 2);

        if chunk_len == 0 {
            // Expect terminating CRLF (rejecting premature EOF, smuggled trailers, or oversized epilogue)
            while pending.len() < 2 {
                let n = stream.read(&mut tmp).await.map_err(|_| {
                    DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("failed reading final chunk terminator")
                })?;
                if n == 0 {
                    break;
                }
                pending.extend_from_slice(&tmp[..n]);
                if pending.len() > 1024 {
                    return Err(DomainError::new(
                        ErrorCode::WalletLnurlSsrfBlocked,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("oversized chunk trailer rejected"));
                }
            }
            if pending.len() < 2 || &pending[..2] != b"\r\n" {
                return Err(DomainError::new(
                    ErrorCode::WalletLnurlSsrfBlocked,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("malformed or truncated final chunk terminator"));
            }
            return Ok(out);
        }

        // Fast-fail BEFORE buffering any chunk that would exceed 32 KiB!
        if out
            .len()
            .checked_add(chunk_len)
            .is_none_or(|total| total > max_bytes)
        {
            return Err(
                DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                    .with_detail("LNURL chunked response body exceeded 32 KiB streaming cap"),
            );
        }

        let needed = chunk_len + 2; // chunk bytes + trailing CRLF
        while pending.len() < needed {
            let remaining = needed - pending.len();
            let to_read = remaining.min(tmp.len());
            let n = stream.read(&mut tmp[..to_read]).await.map_err(|_| {
                DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed reading chunked LNURL payload")
            })?;
            if n == 0 {
                return Err(DomainError::new(
                    ErrorCode::WalletSspUnreachable,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("unexpected EOF reading chunked LNURL payload"));
            }
            pending.extend_from_slice(&tmp[..n]);
        }

        if &pending[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(
                DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                    .with_detail("missing CRLF after HTTP chunk payload"),
            );
        }
        out.extend_from_slice(&pending[..chunk_len]);
        pending.drain(..needed);
    }
}

/// Panic-free sync-to-async bridge (`SEC-P4S6-SPEC-09`):
/// - When outside any Tokio runtime: builds a single-thread `current_thread` runtime and calls `block_on`.
/// - When INSIDE an existing Tokio runtime (including single-threaded `#[tokio::test]`): runs a
///   dedicated scoped worker thread owning its own `current_thread` runtime so `block_on` NEVER panics!
impl<R: DnsResolver, T: PinnedTlsConnector> LnurlHttpClientPort for PinnedLnurlHttpsClient<R, T> {
    fn get_https_json(&self, url: &str, trace_id: &str) -> Result<LnurlHttpResponse, DomainError> {
        let run_on_fresh_rt = || -> Result<LnurlHttpResponse, DomainError> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| {
                    DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                        .with_detail("failed to initialize LNURL async transport runtime")
                })?;
            let res = rt.block_on(self.get_https_json_async(url, trace_id));
            // CR-P4S6-02: Never allow hung blocking tasks (e.g. OS `getaddrinfo()`) to stall
            // `Runtime::drop` past the single 5s end-to-end deadline.
            rt.shutdown_background();
            res
        };

        if tokio::runtime::Handle::try_current().is_err() {
            run_on_fresh_rt()
        } else {
            std::thread::scope(|scope| {
                let handle = scope.spawn(run_on_fresh_rt);
                handle.join().unwrap_or_else(|_| {
                    Err(DomainError::new(
                        ErrorCode::WalletSspUnreachable,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("LNURL transport worker thread terminated unexpectedly"))
                })
            })
        }
    }
}

/// Parsed, validated `LUD-06`/`LUD-16`/`NIP-57` LNURL-pay metadata returned by [`fetch_lnurl_pay_metadata`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LnurlPayMetadata {
    pub callback: String,
    pub min_sendable_msat: u64,
    pub max_sendable_msat: u64,
    pub allows_nostr: bool,
    pub nostr_pubkey: String,
    pub comment_allowed: Option<u32>,
}

/// Fetches and strictly validates `payRequest` LNURL metadata (`SEC-P4S6-SPEC-08`, §1.2 Step 6a):
/// - Requires HTTP `200 OK`, `<= 32 KiB`, valid JSON object
/// - Rejects `{"status":"ERROR",...}` with a fixed static safe detail (ZERO attacker `reason` echo!)
/// - Verifies `tag == "payRequest"`, `allowsNostr == true`, canonical hex64 `nostrPubkey`,
///   `1_000 <= minSendable <= maxSendable <= 100_000_000_000`, valid `https://` port-443 public-FQDN
///   `callback`, and optional `u32` `commentAllowed`.
pub fn fetch_lnurl_pay_metadata(
    client: &dyn LnurlHttpClientPort,
    lnurlp_url: &str,
    trace_id: &str,
) -> Result<LnurlPayMetadata, DomainError> {
    let _ = validate_lnurl_https_url(lnurlp_url, trace_id)?;
    let mut resp = client.get_https_json(lnurlp_url, trace_id)?;

    if resp.status_code != 200 {
        resp.body.zeroize();
        return Err(
            DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL payRequest endpoint returned non-200 status"),
        );
    }
    if resp.body.len() > LNURL_MAX_RESPONSE_BYTES {
        resp.body.zeroize();
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL payRequest body exceeded 32 KiB cap"),
        );
    }

    let parsed_res = serde_json::from_slice::<Value>(&resp.body);
    resp.body.zeroize();
    let parsed = parsed_res.map_err(|_| {
        DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
            .with_detail("LNURL payRequest response is not valid JSON")
    })?;

    let obj = parsed.as_object().ok_or_else(|| {
        DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
            .with_detail("LNURL payRequest JSON root must be an object")
    })?;

    // SEC-P4S6-SPEC-08: NEVER echo attacker-controlled `reason` field!
    if obj
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("ERROR"))
    {
        return Err(
            DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL payRequest server returned error status"),
        );
    }

    if obj.get("tag").and_then(Value::as_str) != Some("payRequest") {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL metadata tag must equal payRequest"),
        );
    }

    if obj.get("allowsNostr").and_then(Value::as_bool) != Some(true) {
        return Err(
            DomainError::new(ErrorCode::WalletZapReceiptInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL server does not advertise allowsNostr=true"),
        );
    }

    let nostr_pubkey = obj
        .get("nostrPubkey")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            DomainError::new(ErrorCode::WalletZapReceiptInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL metadata missing nostrPubkey")
        })?;
    if !is_canonical_hex64(nostr_pubkey) {
        return Err(
            DomainError::new(ErrorCode::WalletZapReceiptInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL metadata nostrPubkey must be canonical 64-char lowercase hex"),
        );
    }

    let min_sendable_msat = obj
        .get("minSendable")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL metadata missing valid minSendable")
        })?;
    let max_sendable_msat = obj
        .get("maxSendable")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL metadata missing valid maxSendable")
        })?;
    let max_allowed_msat = MAX_BOLT11_AMOUNT_SATS.saturating_mul(1_000);
    if min_sendable_msat < 1_000
        || max_sendable_msat < min_sendable_msat
        || max_sendable_msat > max_allowed_msat
    {
        return Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL metadata minSendable/maxSendable out of bounds"),
        );
    }

    let callback_raw = obj
        .get("callback")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL metadata missing callback URL")
        })?;
    let validated_cb = validate_lnurl_https_url(callback_raw, trace_id)?;

    let comment_allowed = match obj.get("commentAllowed") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                    .with_detail("LNURL metadata commentAllowed must be non-negative integer")
            })?;
            let clamped = u32::try_from(n).map_err(|_| {
                DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                    .with_detail("LNURL metadata commentAllowed overflow")
            })?;
            Some(clamped)
        }
    };

    Ok(LnurlPayMetadata {
        callback: validated_cb.canonical_url(),
        min_sendable_msat,
        max_sendable_msat,
        allows_nostr: true,
        nostr_pubkey: nostr_pubkey.to_string(),
        comment_allowed,
    })
}

/// Fetches the BOLT11 `pr` invoice from an LNURL-pay callback URL (`SEC-P4S6-SPEC-08`, §1.2 Step 6b),
/// returning a zeroizing `Zeroizing<String>` and NEVER echoing attacker `reason` strings!
pub fn fetch_lnurl_callback_invoice(
    client: &dyn LnurlHttpClientPort,
    callback_url: &str,
    trace_id: &str,
) -> Result<Zeroizing<String>, DomainError> {
    let _ = validate_lnurl_https_url(callback_url, trace_id)?;
    let mut resp = client.get_https_json(callback_url, trace_id)?;

    if resp.status_code != 200 {
        resp.body.zeroize();
        return Err(
            DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL callback endpoint returned non-200 status"),
        );
    }
    if resp.body.len() > LNURL_MAX_RESPONSE_BYTES {
        resp.body.zeroize();
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL callback body exceeded 32 KiB cap"),
        );
    }

    let parsed_res = serde_json::from_slice::<Value>(&resp.body);
    resp.body.zeroize();
    let parsed = parsed_res.map_err(|_| {
        DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
            .with_detail("LNURL callback response is not valid JSON")
    })?;

    let obj = parsed.as_object().ok_or_else(|| {
        DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
            .with_detail("LNURL callback JSON root must be an object")
    })?;

    // SEC-P4S6-SPEC-08: NEVER echo attacker-controlled `reason` field!
    if obj
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("ERROR"))
    {
        return Err(
            DomainError::new(ErrorCode::WalletSspUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL callback server returned error status"),
        );
    }

    let pr = obj
        .get("pr")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= MAX_CALLBACK_BOLT11_LEN)
        .ok_or_else(|| {
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL callback response missing valid pr BOLT11 invoice")
        })?;

    Ok(Zeroizing::new(pr.to_string()))
}

// STRICT FEATURE-GATE INVARIANT (`SEC-P4S6-SPEC-09`):
// `LoopbackTestConnector` is compiled STRICTLY under `#[cfg(test)]` — NEVER under
// `test-ffi-harness` or `test-fault-injection`!
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::body::{Body, Frame, SizeHint};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::net::{TcpListener, TcpStream};

    struct StaticDnsResolver {
        ips: Vec<IpAddr>,
    }

    impl DnsResolver for StaticDnsResolver {
        fn resolve<'a>(
            &'a self,
            _fqdn: &'a str,
            _port: u16,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
            let out = self.ips.clone();
            Box::pin(async move { Ok(out) })
        }
    }

    struct LoopbackTestConnector {
        local_addr: SocketAddr,
        expected_pinned_addr: SocketAddr,
        expected_fqdn: String,
        dial_count: Arc<AtomicUsize>,
    }

    impl PinnedTlsConnector for LoopbackTestConnector {
        type Stream = TcpStream;

        fn connect_pinned<'a>(
            &'a self,
            pinned_addr: SocketAddr,
            verified_fqdn: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Self::Stream, String>> + Send + 'a>> {
            let local_addr = self.local_addr;
            let expected_pinned = self.expected_pinned_addr;
            let expected_fqdn = self.expected_fqdn.clone();
            let counter = self.dial_count.clone();
            let got_fqdn = verified_fqdn.to_string();
            Box::pin(async move {
                counter.fetch_add(1, Ordering::SeqCst);
                assert_eq!(pinned_addr, expected_pinned, "pinned SocketAddr mismatch");
                assert_eq!(got_fqdn, expected_fqdn, "verified SNI FQDN mismatch");
                TcpStream::connect(local_addr)
                    .await
                    .map_err(|e| e.to_string())
            })
        }
    }

    fn spawn_http_server<F, Fut>(handler: F) -> SocketAddr
    where
        F: Fn(http::Request<hyper::body::Incoming>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = http::Response<Full<Bytes>>> + Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        let handler = Arc::new(handler);
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let _ = tx.send(addr);
                while let Ok((stream, _)) = listener.accept().await {
                    let h = handler.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                io,
                                service_fn(move |req| {
                                    let h = h.clone();
                                    async move { Ok::<_, Infallible>(h(req).await) }
                                }),
                            )
                            .await;
                    });
                }
            });
        });
        rx.recv().unwrap()
    }

    #[tokio::test]
    async fn pinned_client_pins_host_and_enforces_redirects_status_content_type_headers_and_32kib() {
        let observed_headers: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let obs_clone = observed_headers.clone();

        let server_addr = spawn_http_server(move |req| {
            let obs = obs_clone.clone();
            async move {
                {
                    let mut g = obs.lock().unwrap();
                    g.clear();
                    for (k, v) in req.headers() {
                        g.push((k.as_str().to_string(), v.to_str().unwrap_or("").to_string()));
                    }
                }
                match req.uri().path() {
                    "/ok" => http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json; charset=utf-8")
                        .body(Full::new(Bytes::from_static(br#"{"tag":"payRequest"}"#)))
                        .unwrap(),
                    "/redirect-302" => http::Response::builder()
                        .status(302)
                        .header("location", "https://127.0.0.1/secret")
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from_static(b"{}")))
                        .unwrap(),
                    "/redirect-307" => http::Response::builder()
                        .status(307)
                        .header("location", "https://pay.example.org/ok")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                    "/status-500" => http::Response::builder()
                        .status(500)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from_static(b"{}")))
                        .unwrap(),
                    "/html" => http::Response::builder()
                        .status(200)
                        .header("content-type", "text/html")
                        .body(Full::new(Bytes::from_static(b"<html></html>")))
                        .unwrap(),
                    "/too-many-headers" => {
                        let mut b = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json");
                        for i in 0..65 {
                            b = b.header(format!("x-extra-{i}"), "v");
                        }
                        b.body(Full::new(Bytes::from_static(b"{}"))).unwrap()
                    }
                    "/exact-32k" => {
                        let mut payload = vec![b' '; LNURL_MAX_RESPONSE_BYTES];
                        payload[0] = b'{';
                        payload[LNURL_MAX_RESPONSE_BYTES - 1] = b'}';
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(payload)))
                            .unwrap()
                    }
                    "/slow" => {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from_static(b"{}")))
                            .unwrap()
                    }
                    _ => http::Response::builder()
                        .status(404)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                }
            }
        });

        let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
        let dial_count = Arc::new(AtomicUsize::new(0));
        let client = PinnedLnurlHttpsClient::new(
            StaticDnsResolver {
                ips: vec![public_ip],
            },
            LoopbackTestConnector {
                local_addr: server_addr,
                expected_pinned_addr: SocketAddr::new(public_ip, 443),
                expected_fqdn: "pay.example.org".to_string(),
                dial_count: dial_count.clone(),
            },
        )
        .with_timeout(Duration::from_millis(150));

        // 1. Happy path + Host pinning + minimal headers (zero Cookie/Authorization/X-Forwarded-*)
        let ok = client
            .get_https_json_async("https://pay.example.org/ok", "t-ok")
            .await
            .unwrap();
        assert_eq!(ok.status_code, 200);
        assert_eq!(ok.body, br#"{"tag":"payRequest"}"#);
        let hdrs = observed_headers.lock().unwrap().clone();
        assert!(hdrs
            .iter()
            .any(|(k, v)| k == "host" && v == "pay.example.org"));
        assert!(hdrs
            .iter()
            .any(|(k, v)| k == "accept" && v == "application/json"));
        assert!(!hdrs.iter().any(|(k, _)| matches!(
            k.as_str(),
            "cookie" | "authorization" | "x-forwarded-for" | "x-forwarded-host"
        )));

        // 2. Sync bridge called INSIDE single-threaded #[tokio::test] succeeds without panic!
        let sync_ok = client
            .get_https_json("https://pay.example.org/ok", "t-sync-in-tokio")
            .unwrap();
        assert_eq!(sync_ok.status_code, 200);

        // 3. Redirects 302 / 307 fail closed with WalletLnurlSsrfBlocked (0 redirects followed)
        let before_redir = dial_count.load(Ordering::SeqCst);
        assert_eq!(
            client
                .get_https_json_async("https://pay.example.org/redirect-302", "t-302")
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );
        assert_eq!(dial_count.load(Ordering::SeqCst), before_redir + 1);
        assert_eq!(
            client
                .get_https_json_async("https://pay.example.org/redirect-307", "t-307")
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );

        // 4. Non-200 status & non-JSON Content-Type fail closed
        assert_eq!(
            client
                .get_https_json_async("https://pay.example.org/status-500", "t-500")
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletSspUnreachable
        );
        assert_eq!(
            client
                .get_https_json_async("https://pay.example.org/html", "t-html")
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );

        // 5. > 64 headers fail closed
        assert_eq!(
            client
                .get_https_json_async("https://pay.example.org/too-many-headers", "t-hdr")
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );

        // 6. Exact 32,768 bytes succeeds
        let exact = client
            .get_https_json_async("https://pay.example.org/exact-32k", "t-32k")
            .await
            .unwrap();
        assert_eq!(exact.body.len(), LNURL_MAX_RESPONSE_BYTES);

        // 7. Slow server stalling past timeout aborts cleanly with WalletSspUnreachable
        assert_eq!(
            client
                .get_https_json_async("https://pay.example.org/slow", "t-slow")
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletSspUnreachable
        );
    }

    #[tokio::test]
    async fn chunked_body_exact_32kib_succeeds_and_over_32kib_or_oversized_headers_abort_mid_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(|req: http::Request<hyper::body::Incoming>| async move {
                                if req.uri().path() == "/huge-header" {
                                    let big = "a".repeat(20 * 1024);
                                    let body = VecChunkBody::new(vec![Bytes::from_static(b"{}")]);
                                    return Ok::<_, Infallible>(
                                        http::Response::builder()
                                            .status(200)
                                            .header("content-type", "application/json")
                                            .header("x-huge", big)
                                            .body(body)
                                            .unwrap(),
                                    );
                                }
                                if req.uri().path() == "/chunked-exact-32k" {
                                    let mut c1 = vec![b' '; 16 * 1024];
                                    c1[0] = b'{';
                                    let mut c2 = vec![b' '; 16 * 1024];
                                    c2[16 * 1024 - 1] = b'}';
                                    let body = VecChunkBody::new(vec![Bytes::from(c1), Bytes::from(c2)]);
                                    return Ok::<_, Infallible>(
                                        http::Response::builder()
                                            .status(200)
                                            .header("content-type", "application/json")
                                            .body(body)
                                            .unwrap(),
                                    );
                                }
                                // 32,769 bytes streamed in two chunks (no Content-Length)
                                let chunk1 = Bytes::from(vec![b'a'; 16 * 1024]);
                                let chunk2 = Bytes::from(vec![b'b'; 16 * 1024 + 1]);
                                let body = VecChunkBody::new(vec![chunk1, chunk2]);
                                Ok::<_, Infallible>(
                                    http::Response::builder()
                                        .status(200)
                                        .header("content-type", "application/json")
                                        .body(body)
                                        .unwrap(),
                                )
                            }),
                        )
                        .await;
                });
            }
        });

        let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
        let client = PinnedLnurlHttpsClient::new(
            StaticDnsResolver {
                ips: vec![public_ip],
            },
            LoopbackTestConnector {
                local_addr: addr,
                expected_pinned_addr: SocketAddr::new(public_ip, 443),
                expected_fqdn: "pay.example.org".to_string(),
                dial_count: Arc::new(AtomicUsize::new(0)),
            },
        );

        let chunked_ok = client
            .get_https_json_async("https://pay.example.org/chunked-exact-32k", "t-chunk-ok")
            .await
            .unwrap();
        assert_eq!(chunked_ok.body.len(), LNURL_MAX_RESPONSE_BYTES);
        assert_eq!(chunked_ok.body[0], b'{');
        assert_eq!(chunked_ok.body[LNURL_MAX_RESPONSE_BYTES - 1], b'}');

        assert_eq!(
            client
                .get_https_json_async("https://pay.example.org/chunked-32k-plus-1", "t-chunk")
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );
        assert_eq!(
            client
                .get_https_json_async("https://pay.example.org/huge-header", "t-huge-hdr")
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );
    }

    struct VecChunkBody {
        chunks: std::collections::VecDeque<Bytes>,
    }

    impl VecChunkBody {
        fn new(chunks: Vec<Bytes>) -> Self {
            Self {
                chunks: chunks.into(),
            }
        }
    }

    impl Body for VecChunkBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(self.chunks.pop_front().map(|b| Ok(Frame::data(b))))
        }

        fn size_hint(&self) -> SizeHint {
            // Deliberately unbounded so hyper sends Transfer-Encoding: chunked (NO Content-Length!).
            SizeHint::default()
        }
    }

    #[tokio::test]
    async fn private_dns_ips_disabled_live_tls_and_attacker_reason_echo_fail_closed() {
        let dial_count = Arc::new(AtomicUsize::new(0));
        let mixed_client = PinnedLnurlHttpsClient::new(
            StaticDnsResolver {
                ips: vec![
                    "93.184.216.34".parse().unwrap(),
                    "3fff::1".parse().unwrap(),
                ],
            },
            LoopbackTestConnector {
                local_addr: "127.0.0.1:1".parse().unwrap(),
                expected_pinned_addr: "93.184.216.34:443".parse().unwrap(),
                expected_fqdn: "pay.example.org".to_string(),
                dial_count: dial_count.clone(),
            },
        );
        assert_eq!(
            mixed_client
                .get_https_json_async("https://pay.example.org/.well-known/lnurlp/grace", "t-ssrf")
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );
        assert_eq!(
            dial_count.load(Ordering::SeqCst),
            0,
            "connector must NEVER be dialed on blocked IP"
        );

        // DisabledLiveTlsConnector fails closed without plaintext fallback
        let disabled = PinnedLnurlHttpsClient::new(
            StaticDnsResolver {
                ips: vec!["93.184.216.34".parse().unwrap()],
            },
            DisabledLiveTlsConnector,
        );
        assert_eq!(
            disabled
                .get_https_json_async("https://pay.example.org/.well-known/lnurlp/grace", "t-notls")
                .await
                .unwrap_err()
                .code,
            ErrorCode::WalletSspUnreachable
        );

        // Attacker ERROR reason MUST NEVER be echoed in DomainError.safe_detail
        struct StaticJsonClient(Vec<u8>);
        impl LnurlHttpClientPort for StaticJsonClient {
            fn get_https_json(
                &self,
                _url: &str,
                _trace_id: &str,
            ) -> Result<LnurlHttpResponse, DomainError> {
                Ok(LnurlHttpResponse {
                    status_code: 200,
                    body: self.0.clone(),
                })
            }
        }
        let evil = StaticJsonClient(
            br#"{"status":"ERROR","reason":"ATTACKER_REFLECTED_SECRET_<script>"}"#.to_vec(),
        );
        let err_meta = fetch_lnurl_pay_metadata(
            &evil,
            "https://pay.example.org/.well-known/lnurlp/grace",
            "t-err-meta",
        )
        .unwrap_err();
        assert_eq!(err_meta.code, ErrorCode::WalletSspUnreachable);
        assert!(
            !err_meta
                .safe_detail
                .as_deref()
                .unwrap_or("")
                .contains("ATTACKER_REFLECTED")
        );

        let err_cb = fetch_lnurl_callback_invoice(
            &evil,
            "https://pay.example.org/cb?amount=1000",
            "t-err-cb",
        )
        .unwrap_err();
        assert_eq!(err_cb.code, ErrorCode::WalletSspUnreachable);
        assert!(
            !err_cb
                .safe_detail
                .as_deref()
                .unwrap_or("")
                .contains("ATTACKER_REFLECTED")
        );
    }

    async fn spawn_raw_wire_response(raw_response: &'static [u8]) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 4096];
                let _ = stream.read(&mut req_buf).await;
                let _ = stream.write_all(raw_response).await;
                let _ = stream.shutdown().await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn cr_p4s6_01_chunked_eof_smuggling_http10_and_cl_te_conflict_fail_closed() {
        let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
        let pinned_target = SocketAddr::new(public_ip, 443);

        let forbidden_wires: [(&str, &'static [u8]); 8] = [
            (
                "eof-after-0-crlf",
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n",
            ),
            (
                "eof-after-0-crlf-cr",
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r",
            ),
            (
                "eof-after-0-crlf-x",
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nX",
            ),
            (
                "cl-te-conflict",
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
            ),
            (
                "http10-chunked",
                b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
            ),
            (
                "chunk-size-leading-space",
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n 2\r\n{}\r\n0\r\n\r\n",
            ),
            (
                "chunk-size-trailing-space",
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2 \r\n{}\r\n0\r\n\r\n",
            ),
            (
                "chunk-size-bare-cr",
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\r\n{}\r\n0\r\n\r\n",
            ),
        ];

        for (case_name, wire) in forbidden_wires {
            let addr = spawn_raw_wire_response(wire).await;
            let client = PinnedLnurlHttpsClient::new(
                StaticDnsResolver {
                    ips: vec![public_ip],
                },
                LoopbackTestConnector {
                    local_addr: addr,
                    expected_pinned_addr: pinned_target,
                    expected_fqdn: "pay.example.org".to_string(),
                    dial_count: Arc::new(AtomicUsize::new(0)),
                },
            );
            let err = client
                .get_https_json_async("https://pay.example.org/chunk", case_name)
                .await
                .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::WalletLnurlSsrfBlocked,
                "expected WalletLnurlSsrfBlocked for case {case_name}, got {err:?}"
            );
        }

        // Strict `1..=8` ASCII hex digits with valid optional `;ext` succeeds cleanly.
        let ext_addr = spawn_raw_wire_response(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2;ext=1\r\n{}\r\n0\r\n\r\n",
        )
        .await;
        let ext_client = PinnedLnurlHttpsClient::new(
            StaticDnsResolver {
                ips: vec![public_ip],
            },
            LoopbackTestConnector {
                local_addr: ext_addr,
                expected_pinned_addr: pinned_target,
                expected_fqdn: "pay.example.org".to_string(),
                dial_count: Arc::new(AtomicUsize::new(0)),
            },
        );
        let ok = ext_client
            .get_https_json_async("https://pay.example.org/chunk-ext", "t-chunk-ext")
            .await
            .unwrap();
        assert_eq!(ok.body, b"{}");
    }

    #[test]
    fn cr_p4s6_02_sync_bridge_shuts_down_runtime_in_background_on_stalled_dns() {
        struct StalledBlockingDnsResolver {
            release_rx: Arc<Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
            blocking_exited: Arc<std::sync::atomic::AtomicBool>,
        }

        impl DnsResolver for StalledBlockingDnsResolver {
            fn resolve<'a>(
                &'a self,
                _fqdn: &'a str,
                _port: u16,
            ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
                let rx_opt = self.release_rx.lock().unwrap().take();
                let exited = self.blocking_exited.clone();
                Box::pin(async move {
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Some(rx) = rx_opt {
                            let _ = rx.recv_timeout(Duration::from_secs(30));
                        }
                        exited.store(true, Ordering::SeqCst);
                    })
                    .await;
                    Ok(vec!["93.184.216.34".parse().unwrap()])
                })
            }
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let blocking_exited = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let client = PinnedLnurlHttpsClient::new(
            StalledBlockingDnsResolver {
                release_rx: Arc::new(Mutex::new(Some(rx))),
                blocking_exited: blocking_exited.clone(),
            },
            DisabledLiveTlsConnector,
        )
        .with_timeout(Duration::from_millis(50));

        let err = client
            .get_https_json("https://pay.example.org/.well-known/lnurlp/grace", "t-stall")
            .unwrap_err();
        let exited_before_return = blocking_exited.load(Ordering::SeqCst);
        let _ = tx.send(());

        assert_eq!(err.code, ErrorCode::WalletSspUnreachable);
        assert!(
            !exited_before_return,
            "sync bridge must return via shutdown_background() without waiting for hung blocking DNS task"
        );
    }
}
