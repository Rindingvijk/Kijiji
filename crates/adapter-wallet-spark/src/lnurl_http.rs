//! Tier-1 SSRF-Pinned HTTPS LNURL-Pay Transport & Parsers (`crates/adapter-wallet-spark/src/lnurl_http.rs`).
//!
//! Enforces `SEC-P4S5-CODE-06` (c) & `SEC-P4S6-SPEC-09` with `default = []` compiling zero TLS
//! crates (`tokio`, `httparse`, `bytes`, zero `reqwest`) while opt-in `live-tls` wires pure-Rust
//! `rustls` (`ring`), `tokio-rustls`, and `webpki-roots` (`ARCH-P5S3-001` Part A):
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

/// Indicates whether opt-in live `https://` TLS transport (`live-tls`) is compiled in.
/// Always `false` under default offline R3 CI builds (`ARCH-P5S3-001` Part A).
#[must_use]
pub const fn is_live_tls_enabled() -> bool {
    cfg!(feature = "live-tls")
}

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

/// Opt-in pure-Rust TLS 1.3/1.2 pinned connector (`ARCH-P5S3-001` Part A, `SEC-P5S3-SPEC-01`):
/// - Explicit `ring` CryptoProvider (zero process-global `CryptoProvider::install_default()` race).
/// - Protocol versions strictly pinned to `[TLSv1.3, TLSv1.2]`.
/// - Embedded Mozilla root CAs (`webpki-roots`), no client auth, strict `http/1.1` ALPN.
/// - Connects directly to pre-validated `pinned_addr` (ZERO DNS re-resolution!) with strict
///   DNS-only SNI/X.509 verification (rejects raw IP literals fail-closed BEFORE TCP dial!).
/// - Maps all TCP/TLS errors to static strings (ZERO raw peer IP, hostname, or X.509 details echoed!).
#[cfg(feature = "live-tls")]
#[derive(Clone)]
pub struct RustlsPinnedTlsConnector {
    connector: tokio_rustls::TlsConnector,
}

#[cfg(feature = "live-tls")]
impl std::fmt::Debug for RustlsPinnedTlsConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RustlsPinnedTlsConnector")
            .field("provider", &"ring")
            .field("versions", &["TLSv1.3", "TLSv1.2"])
            .field("alpn", &"http/1.1")
            .finish()
    }
}

#[cfg(feature = "live-tls")]
impl RustlsPinnedTlsConnector {
    /// Creates a production pinned TLS connector backed by embedded Mozilla CAs (`webpki-roots`).
    pub fn new() -> Result<Self, DomainError> {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Self::from_root_store(roots)
    }

    /// Strictly `#[cfg(test)]`-only custom `RootCertStore` constructor (`SEC-P5S3-SPEC-01`)
    /// enabling deterministic offline loopback TLS 1.3 tests without exposing custom trust-anchor
    /// injection in non-test production binaries.
    #[cfg(test)]
    fn with_root_store(roots: rustls::RootCertStore) -> Result<Self, DomainError> {
        Self::from_root_store(roots)
    }

    fn from_root_store(roots: rustls::RootCertStore) -> Result<Self, DomainError> {
        // ARCH-P5S3-001 §0.2: explicit `ring` provider (zero `aws-lc-rs`/`aws-lc-sys`/`openssl-sys`).
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::WalletSspUnreachable,
                    MODULE_BOUNDARY,
                    "rustls-config",
                )
                .with_detail("failed configuring TLS 1.3/1.2 rustls provider")
            })?
            .with_root_certificates(roots)
            .with_no_client_auth();
        // Force HTTP/1.1 ALPN so servers never negotiate h2 over our RFC 9112 HTTP/1.1 parser.
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            connector: tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg)),
        })
    }
}

#[cfg(feature = "live-tls")]
impl PinnedTlsConnector for RustlsPinnedTlsConnector {
    type Stream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

    fn connect_pinned<'a>(
        &'a self,
        pinned_addr: SocketAddr,
        verified_fqdn: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Stream, String>> + Send + 'a>> {
        let connector = self.connector.clone();
        let fqdn = verified_fqdn.to_string();
        Box::pin(async move {
            // 1. Strict DNS-only ServerName binding — reject raw IP literals fail-closed BEFORE TCP dial!
            if fqdn.parse::<IpAddr>().is_ok() {
                return Err("invalid tls sni hostname".to_string());
            }
            let dns_name = rustls_pki_types::DnsName::try_from(fqdn)
                .map_err(|_| "invalid tls sni hostname".to_string())?;
            let server_name = rustls_pki_types::ServerName::DnsName(dns_name);

            // 2. Dial ONLY the pre-validated SocketAddr — ZERO DNS re-resolution!
            let tcp = tokio::net::TcpStream::connect(pinned_addr)
                .await
                .map_err(|_| "pinned tcp connect failed".to_string())?;
            let _ = tcp.set_nodelay(true);

            // 3. Complete TLS 1.3/1.2 handshake with SNI + X.509 hostname verification bound to `verified_fqdn`.
            //    NEVER echo raw peer IP, hostname, or X.509 certificate metadata!
            connector
                .connect(server_name, tcp)
                .await
                .map_err(|_| "tls handshake or certificate verification failed".to_string())
        })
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

#[cfg(feature = "live-tls")]
impl PinnedLnurlHttpsClient<TokioDnsResolver, RustlsPinnedTlsConnector> {
    /// Creates the opt-in pure-Rust live TLS 1.3/1.2 SSRF-pinned HTTPS client (`live-tls` feature).
    pub fn new_live_tls() -> Result<Self, DomainError> {
        Ok(Self::new(TokioDnsResolver, RustlsPinnedTlsConnector::new()?))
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

    // -------------------------------------------------------------------------
    // Ephemeral In-RAM Pure-Rust DER Ed25519 X.509v3 Test PKI (Zero PEM Headers! — SEC-P5S3-SPEC-05)
    // -------------------------------------------------------------------------

    mod test_der_pki {
        use ring::signature::{Ed25519KeyPair, KeyPair};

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
            let mut body = Vec::new();
            for p in parts {
                body.extend_from_slice(p);
            }
            der_tlv(0x30, &body)
        }

        fn der_set(parts: &[&[u8]]) -> Vec<u8> {
            let mut body = Vec::new();
            for p in parts {
                body.extend_from_slice(p);
            }
            der_tlv(0x31, &body)
        }

        fn der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
            let mut body = Vec::with_capacity(bytes.len() + 1);
            body.push(unused_bits);
            body.extend_from_slice(bytes);
            der_tlv(0x03, &body)
        }

        fn der_cn_name(cn: &str) -> Vec<u8> {
            let atv = der_seq(&[OID_CN, &der_tlv(0x0C, cn.as_bytes())]);
            let rdn = der_set(&[&atv]);
            der_seq(&[&rdn])
        }

        fn der_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
            let oct = der_tlv(0x04, value_der);
            if critical {
                der_seq(&[oid, &[0x01, 0x01, 0xFF], &oct])
            } else {
                der_seq(&[oid, &oct])
            }
        }

        fn ed25519_pkcs8_v1_der(seed: [u8; 32]) -> Vec<u8> {
            let mut out = Vec::with_capacity(48);
            out.extend_from_slice(&[
                0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22,
                0x04, 0x20,
            ]);
            out.extend_from_slice(&seed);
            out
        }

        pub struct EphemeralCa {
            pub cert_der: Vec<u8>,
            cn: String,
            keypair: Ed25519KeyPair,
        }

        pub struct EphemeralLeaf {
            pub cert_der: Vec<u8>,
            pub pkcs8_der: Vec<u8>,
        }

        impl EphemeralCa {
            pub fn generate(cn: &str, seed_byte: u8) -> Self {
                let pkcs8 = ed25519_pkcs8_v1_der([seed_byte; 32]);
                let keypair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8).unwrap();
                let name = der_cn_name(cn);
                let spki = der_seq(&[ED25519_ALG_ID, &der_bit_string(keypair.public_key().as_ref(), 0)]);
                let validity = der_seq(&[
                    &der_tlv(0x17, b"200101000000Z"),
                    &der_tlv(0x17, b"491231235959Z"),
                ]);
                let bc = der_extension(OID_BASIC_CONSTRAINTS, true, &der_seq(&[&[0x01, 0x01, 0xFF]]));
                let ku = der_extension(OID_KEY_USAGE, true, &der_bit_string(&[0x04], 2));
                let exts = der_tlv(0xA3, &der_seq(&[&bc, &ku]));
                let tbs = der_seq(&[
                    &[0xA0, 0x03, 0x02, 0x01, 0x02],
                    &[0x02, 0x01, 0x01],
                    ED25519_ALG_ID,
                    &name,
                    &validity,
                    &name,
                    &spki,
                    &exts,
                ]);
                let sig = keypair.sign(&tbs);
                let cert_der = der_seq(&[&tbs, ED25519_ALG_ID, &der_bit_string(sig.as_ref(), 0)]);
                Self {
                    cert_der,
                    cn: cn.to_string(),
                    keypair,
                }
            }

            pub fn issue_server_leaf(
                &self,
                dns_san: &str,
                serial: u8,
                seed_byte: u8,
                not_before_utc: &str,
                not_after_utc: &str,
            ) -> EphemeralLeaf {
                let pkcs8_der = ed25519_pkcs8_v1_der([seed_byte; 32]);
                let leaf_kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8_der).unwrap();
                let issuer = der_cn_name(&self.cn);
                let subject = der_cn_name(dns_san);
                let spki = der_seq(&[ED25519_ALG_ID, &der_bit_string(leaf_kp.public_key().as_ref(), 0)]);
                let validity = der_seq(&[
                    &der_tlv(0x17, not_before_utc.as_bytes()),
                    &der_tlv(0x17, not_after_utc.as_bytes()),
                ]);
                let bc = der_extension(OID_BASIC_CONSTRAINTS, true, &der_seq(&[]));
                let ku = der_extension(OID_KEY_USAGE, true, &der_bit_string(&[0x80], 7));
                let eku = der_extension(OID_EXT_KEY_USAGE, false, &der_seq(&[OID_SERVER_AUTH]));
                let san_entry = der_tlv(0x82, dns_san.as_bytes());
                let san = der_extension(OID_SAN, false, &der_seq(&[&san_entry]));
                let exts = der_tlv(0xA3, &der_seq(&[&bc, &ku, &eku, &san]));
                let tbs = der_seq(&[
                    &[0xA0, 0x03, 0x02, 0x01, 0x02],
                    &[0x02, 0x01, serial],
                    ED25519_ALG_ID,
                    &issuer,
                    &validity,
                    &subject,
                    &spki,
                    &exts,
                ]);
                let sig = self.keypair.sign(&tbs);
                let cert_der = der_seq(&[&tbs, ED25519_ALG_ID, &der_bit_string(sig.as_ref(), 0)]);
                EphemeralLeaf {
                    cert_der,
                    pkcs8_der,
                }
            }
        }
    }

    #[test]
    fn ephemeral_der_pki_synthesizes_valid_der_with_zero_pem_headers() {
        let ca = test_der_pki::EphemeralCa::generate("PCA Test CA", 0x11);
        let leaf = ca.issue_server_leaf(
            "lnurl.test.example",
            2,
            0x22,
            "200101000000Z",
            "491231235959Z",
        );
        assert_eq!(ca.cert_der[0], 0x30);
        assert_eq!(leaf.cert_der[0], 0x30);
        assert_eq!(leaf.pkcs8_der.len(), 48);
        assert!(!leaf.pkcs8_der.windows(5).any(|w| w == b"BEGIN"));
    }

    #[cfg(not(feature = "live-tls"))]
    #[tokio::test]
    async fn default_build_reports_live_tls_disabled_and_fails_closed() {
        assert!(!is_live_tls_enabled());

        // Direct DisabledLiveTlsConnector check: fails closed with zero network/DNS call.
        let direct_err = DisabledLiveTlsConnector
            .connect_pinned("93.184.216.34:443".parse().unwrap(), "lnurl.test.example")
            .await
            .unwrap_err();
        assert_eq!(direct_err, "live-tls feature not enabled");

        // End-to-end client with static public IP + DisabledLiveTlsConnector fails closed with WalletSspUnreachable.
        let offline_https = PinnedLnurlHttpsClient::new(
            StaticDnsResolver {
                ips: vec!["93.184.216.34".parse().unwrap()],
            },
            DisabledLiveTlsConnector,
        );
        let https_err = offline_https
            .get_https_json_async(
                "https://lnurl.test.example/.well-known/lnurlp/grace",
                "t-def-https",
            )
            .await
            .unwrap_err();
        assert_eq!(https_err.code, ErrorCode::WalletSspUnreachable);
        assert_eq!(
            https_err.safe_detail.as_deref(),
            Some("pinned TLS connection unavailable or failed")
        );

        let client = PinnedLnurlHttpsClient::new_fail_closed_default();
        let err = client
            .get_https_json("http://lnurl.test.example/.well-known/lnurlp/grace", "t-def")
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::WalletPlaintextHttpLnurlBlocked);
    }

    #[cfg(feature = "live-tls")]
    mod live_tls_tests {
        use super::*;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        struct LoopbackRemapTlsConnector {
            local_tls_addr: SocketAddr,
            expected_pinned_addr: SocketAddr,
            inner: RustlsPinnedTlsConnector,
            dial_count: Arc<AtomicUsize>,
        }

        impl PinnedTlsConnector for LoopbackRemapTlsConnector {
            type Stream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

            fn connect_pinned<'a>(
                &'a self,
                pinned_addr: SocketAddr,
                verified_fqdn: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Self::Stream, String>> + Send + 'a>> {
                let local_tls_addr = self.local_tls_addr;
                let expected_pinned = self.expected_pinned_addr;
                let inner = self.inner.clone();
                let counter = self.dial_count.clone();
                let fqdn = verified_fqdn.to_string();
                Box::pin(async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(pinned_addr, expected_pinned, "SSRF-pinned SocketAddr mismatch");
                    inner.connect_pinned(local_tls_addr, &fqdn).await
                })
            }
        }

        fn make_tls_acceptor(leaf: &test_der_pki::EphemeralLeaf) -> tokio_rustls::TlsAcceptor {
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(leaf.cert_der.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.pkcs8_der.clone())),
                )
                .unwrap();
            server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg))
        }

        fn spawn_tls_http_server<F, Fut>(
            acceptor: tokio_rustls::TlsAcceptor,
            observed_sni: Arc<Mutex<Vec<Option<String>>>>,
            handler: F,
        ) -> SocketAddr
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
                    while let Ok((tcp, _)) = listener.accept().await {
                        let acc = acceptor.clone();
                        let h = handler.clone();
                        let sni_log = observed_sni.clone();
                        tokio::spawn(async move {
                            if let Ok(tls_stream) = acc.accept(tcp).await {
                                let sni = tls_stream.get_ref().1.server_name().map(str::to_string);
                                sni_log.lock().unwrap().push(sni);
                                let io = TokioIo::new(tls_stream);
                                let _ = hyper::server::conn::http1::Builder::new()
                                    .serve_connection(
                                        io,
                                        service_fn(move |req| {
                                            let h = h.clone();
                                            async move { Ok::<_, Infallible>(h(req).await) }
                                        }),
                                    )
                                    .await;
                            }
                        });
                    }
                });
            });
            rx.recv().unwrap()
        }

        #[tokio::test]
        async fn live_tls_handshake_tls13_alpn_sni_and_end_to_end_lnurl_flow_succeeds() {
            assert!(is_live_tls_enabled());
            // Production constructor initializes cleanly with Mozilla webpki-roots.
            let _prod = PinnedLnurlHttpsClient::new_live_tls().unwrap();

            let ca = test_der_pki::EphemeralCa::generate("PCA LNURL Offline CA", 0x31);
            let leaf = ca.issue_server_leaf(
                "lnurl.test.example",
                2,
                0x32,
                "200101000000Z",
                "491231235959Z",
            );
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(ca.cert_der.clone())).unwrap();
            let connector = RustlsPinnedTlsConnector::with_root_store(roots).unwrap();

            let observed_sni: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
            let pubkey_hex = "a".repeat(64);
            let meta_json = format!(
                r#"{{"tag":"payRequest","callback":"https://lnurl.test.example/cb","minSendable":1000,"maxSendable":5000000,"allowsNostr":true,"nostrPubkey":"{pubkey_hex}","commentAllowed":64}}"#
            );
            let tls_addr = spawn_tls_http_server(
                make_tls_acceptor(&leaf),
                observed_sni.clone(),
                move |req| {
                    let meta_json = meta_json.clone();
                    async move {
                        match req.uri().path() {
                            "/.well-known/lnurlp/grace" => http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(meta_json)))
                                .unwrap(),
                            "/cb" => http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(
                                    br#"{"pr":"lnbc10u1p0testinvoiceexample"}"#,
                                )))
                                .unwrap(),
                            "/redir" => http::Response::builder()
                                .status(302)
                                .header("location", "https://127.0.0.1/secret")
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(b"{}")))
                                .unwrap(),
                            _ => http::Response::builder()
                                .status(404)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        }
                    }
                },
            );

            // 1. Direct RustlsPinnedTlsConnector proof: TLS 1.3 + http/1.1 ALPN + exact SNI
            let tls_stream = connector
                .connect_pinned(tls_addr, "lnurl.test.example")
                .await
                .unwrap();
            assert_eq!(
                tls_stream.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(
                tls_stream.get_ref().1.alpn_protocol(),
                Some(b"http/1.1".as_slice())
            );
            drop(tls_stream);

            // 2. Full SSRF-pinned PinnedLnurlHttpsClient -> real TLS 1.3 -> HTTP/1.1 LNURL-pay + callback
            let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
            let dial_count = Arc::new(AtomicUsize::new(0));
            let client = PinnedLnurlHttpsClient::new(
                StaticDnsResolver {
                    ips: vec![public_ip],
                },
                LoopbackRemapTlsConnector {
                    local_tls_addr: tls_addr,
                    expected_pinned_addr: SocketAddr::new(public_ip, 443),
                    inner: connector.clone(),
                    dial_count: dial_count.clone(),
                },
            );

            let meta = fetch_lnurl_pay_metadata(
                &client,
                "https://lnurl.test.example/.well-known/lnurlp/grace",
                "t-tls-meta",
            )
            .unwrap();
            assert_eq!(meta.callback, "https://lnurl.test.example/cb");
            assert!(meta.allows_nostr);
            assert_eq!(meta.nostr_pubkey, pubkey_hex);

            let pr = fetch_lnurl_callback_invoice(
                &client,
                "https://lnurl.test.example/cb?amount=10000",
                "t-tls-cb",
            )
            .unwrap();
            assert_eq!(pr.as_str(), "lnbc10u1p0testinvoiceexample");
            assert_eq!(dial_count.load(Ordering::SeqCst), 2);

            // Server observed exact SNI on all handshakes
            let snis = observed_sni.lock().unwrap().clone();
            assert!(snis.len() >= 2);
            assert!(snis.iter().all(|s| s.as_deref() == Some("lnurl.test.example")));

            // 3. Redirects over TLS still fail closed (max_redirects = 0)
            let redir_err = client
                .get_https_json_async("https://lnurl.test.example/redir", "t-tls-302")
                .await
                .unwrap_err();
            assert_eq!(redir_err.code, ErrorCode::WalletLnurlSsrfBlocked);

            // 4. Private IP DNS answer blocked BEFORE TLS dial!
            let ssrf_dials = Arc::new(AtomicUsize::new(0));
            let ssrf_client = PinnedLnurlHttpsClient::new(
                StaticDnsResolver {
                    ips: vec!["169.254.169.254".parse().unwrap()],
                },
                LoopbackRemapTlsConnector {
                    local_tls_addr: tls_addr,
                    expected_pinned_addr: SocketAddr::new(public_ip, 443),
                    inner: connector,
                    dial_count: ssrf_dials.clone(),
                },
            );
            assert_eq!(
                ssrf_client
                    .get_https_json_async(
                        "https://lnurl.test.example/.well-known/lnurlp/grace",
                        "t-tls-ssrf"
                    )
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::WalletLnurlSsrfBlocked
            );
            assert_eq!(ssrf_dials.load(Ordering::SeqCst), 0);
        }

        #[tokio::test]
        async fn live_tls_rejects_wrong_sni_untrusted_ca_expired_cert_and_ip_literals_fail_closed() {
            let ca_a = test_der_pki::EphemeralCa::generate("PCA Test CA Alpha", 0x41);
            let ca_b = test_der_pki::EphemeralCa::generate("PCA Test CA Beta", 0x42);
            let valid_leaf = ca_a.issue_server_leaf(
                "lnurl.test.example",
                2,
                0x43,
                "200101000000Z",
                "491231235959Z",
            );
            let expired_leaf = ca_a.issue_server_leaf(
                "lnurl.test.example",
                3,
                0x44,
                "200101000000Z",
                "210101000000Z",
            );

            let mut roots_a = rustls::RootCertStore::empty();
            roots_a
                .add(CertificateDer::from(ca_a.cert_der.clone()))
                .unwrap();
            let mut roots_b = rustls::RootCertStore::empty();
            roots_b
                .add(CertificateDer::from(ca_b.cert_der.clone()))
                .unwrap();

            let conn_trust_a = RustlsPinnedTlsConnector::with_root_store(roots_a).unwrap();
            let conn_trust_b = RustlsPinnedTlsConnector::with_root_store(roots_b).unwrap();
            let conn_prod_webpki = RustlsPinnedTlsConnector::new().unwrap();

            let valid_addr = spawn_tls_http_server(
                make_tls_acceptor(&valid_leaf),
                Arc::new(Mutex::new(Vec::new())),
                |_req| async {
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from_static(b"{}")))
                        .unwrap()
                },
            );

            // 1. Wrong SNI hostname against cert signed for lnurl.test.example -> rejected fail-closed!
            let err_sni = conn_trust_a
                .connect_pinned(valid_addr, "other.test.example")
                .await
                .unwrap_err();
            assert_eq!(err_sni, "tls handshake or certificate verification failed");
            assert!(!err_sni.contains("lnurl.test.example"));
            assert!(!err_sni.contains("127.0.0.1"));

            // 2. Untrusted CA (default Mozilla webpki-roots AND wrong test CA-B) -> rejected fail-closed!
            let err_webpki = conn_prod_webpki
                .connect_pinned(valid_addr, "lnurl.test.example")
                .await
                .unwrap_err();
            assert_eq!(err_webpki, "tls handshake or certificate verification failed");

            let err_ca_b = conn_trust_b
                .connect_pinned(valid_addr, "lnurl.test.example")
                .await
                .unwrap_err();
            assert_eq!(err_ca_b, "tls handshake or certificate verification failed");

            // 3. Expired certificate (notAfter in 2021) signed by trusted CA-A -> rejected fail-closed!
            let expired_addr = spawn_tls_http_server(
                make_tls_acceptor(&expired_leaf),
                Arc::new(Mutex::new(Vec::new())),
                |_req| async {
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from_static(b"{}")))
                        .unwrap()
                },
            );
            let err_exp = conn_trust_a
                .connect_pinned(expired_addr, "lnurl.test.example")
                .await
                .unwrap_err();
            assert_eq!(err_exp, "tls handshake or certificate verification failed");

            // 4. Raw IP literals rejected BEFORE TCP dial (0 accepts observed)!
            let accept_count = Arc::new(AtomicUsize::new(0));
            let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let probe_addr = probe_listener.local_addr().unwrap();
            let accept_counter_bg = accept_count.clone();
            let probe_task = tokio::spawn(async move {
                while probe_listener.accept().await.is_ok() {
                    accept_counter_bg.fetch_add(1, Ordering::SeqCst);
                }
            });
            for bad_host in ["127.0.0.1", "::1", "[::1]", "93.184.216.34"] {
                let err_ip = conn_trust_a
                    .connect_pinned(probe_addr, bad_host)
                    .await
                    .unwrap_err();
                assert_eq!(err_ip, "invalid tls sni hostname");
            }
            tokio::task::yield_now().await;
            assert_eq!(
                accept_count.load(Ordering::SeqCst),
                0,
                "IP literal SNI must be rejected BEFORE any TCP dial"
            );

            probe_task.abort();
        }
    }
}
