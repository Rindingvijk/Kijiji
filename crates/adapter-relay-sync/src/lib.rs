//! Tier-2 Dual-Scope Nostr Relay Sync Client (`crates/adapter-relay-sync`, `ADR-0002`, `ADR-0004`, `INT-01`, `NEG-01`, `NEG-02`, `NEG-13`).
//!
//! Hardened against `SEC-P4S2-01`, `SEC-P4S2-07`, `SEC-P4S2-10`, and `CR-P4S2-03`:
//! - Production `CommunityRelayClient::connect_and_authenticate` accepts a SINGLE `wss://` URL,
//!   canonicalizes it, dials THAT exact host with bounded `WebSocketConfig` (`512 KiB` message / `64 KiB` frame),
//!   requires `challenge.len() >= 16`, binds `NIP-42` `AUTH` strictly to the dialed URL (`NEG-02`),
//!   and verifies `OK.event_id == auth_ev.id`.
//! - Loopback test dialer (`connect_and_authenticate_loopback`) strictly restricts `ws://` to
//!   `127.0.0.1` / `[::1]` and rejects any remote or non-loopback `ws://` fail-closed.
//! - `PublicRelayGuard` compares normalized bare hosts (stripping trailing `.`, `:443`, `/path`, `?query`, `#frag`
//!   and rejecting control chars/`@`/`\`) against `known_private_community_relays` (`NEG-01`).
//! - `publish_local_event` enforces an absolute deadline so continuous `NOTICE`/`EVENT` frames cannot stall it,
//!   and inbound `EVENT` frames undergo real BIP-340 Schnorr signature verification!

pub mod http_client;

use core_custody::{verify_nostr_event_signature, SeparatedKeyVault};
use core_protocol_engine::{
    handles_and_profiles::{has_forbidden_control_or_bidi, is_canonical_hex64},
    nip42::canonicalize_wss_relay_url,
    scope_firewall::validate_outbound_scope,
    ssrf::{is_valid_public_fqdn, validate_resolved_dial_ips_with_code, REQUIRED_HTTPS_PORT},
};
use core_types::{DomainError, ErrorCode, NostrEventEnvelope, RelayScope};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{protocol::WebSocketConfig, Message as WsMessage},
    MaybeTlsStream, WebSocketStream,
};

const MAX_CLIENT_WS_MESSAGE_BYTES: usize = 512 * 1024;
const MAX_CLIENT_WS_FRAME_BYTES: usize = 64 * 1024;
const MIN_NIP42_CHALLENGE_LEN: usize = 16;

/// Maximum NIP-01 `REQ` filter `limit` requested from any relay (`SEC-M22-SPEC-05`).
pub const MAX_REQ_LIMIT: usize = 200;
/// Hard client-side cap on inbound events drained per sync call (`SEC-M22-SPEC-05`).
pub const MAX_EVENTS_PER_SYNC: usize = 200;
/// Maximum serialized byte length of a single inbound `EVENT` frame (`64 KiB`, `SEC-M22-SPEC-05`).
pub const MAX_INBOUND_EVENT_BYTES: usize = 64 * 1024;
/// Maximum tag count permitted on any single inbound Nostr event (`SEC-M22-SPEC-05`).
pub const MAX_INBOUND_EVENT_TAGS: usize = 256;

/// Indicates whether opt-in live `wss://` TLS transport (`live-relay-tls`) is compiled in.
/// Always `false` under default offline R3 CI builds (`PHASE_4_SLICE_6_LIVE_BOUNDARIES_AND_R3_CONTRACT.md` §3.5).
#[must_use]
pub const fn is_live_relay_tls_enabled() -> bool {
    cfg!(feature = "live-relay-tls")
}

/// Typed Nostr client-visible inbound relay frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayInboundFrame {
    Auth {
        challenge: String,
    },
    Event {
        sub_id: String,
        event: Box<NostrEventEnvelope>,
    },
    Eose {
        sub_id: String,
    },
    Closed {
        sub_id: String,
        reason: String,
    },
    Ok {
        event_id: String,
        accepted: bool,
        message: String,
    },
    Notice {
        message: String,
    },
}

/// Strictly extracts canonical `(bare_lowercase_host, 443)` from a raw `wss://` relay URL
/// (`SEC-P4S2-07`, `CR-P4S2-03`, `SEC-P5S3-SPEC-02`, `SEC-M22-SPEC-01`):
/// - Enforces strict port `443` (non-443 ports rejected fail-closed in production).
/// - Enforces canonical public lowercase FQDN via `core_protocol_engine::ssrf::is_valid_public_fqdn`
///   (rejects IP literals, `.localhost`, `.local`, `.internal`, `.onion`, `xn--`, single-label, numeric TLDs).
/// - Rejects leading/trailing whitespace, control/BiDi chars, `\`, `#`, `?`, `%`, `..`, and `@`.
pub fn extract_canonical_wss_host_port(
    url: &str,
    trace_id: &str,
) -> Result<(String, u16), DomainError> {
    if url != url.trim()
        || has_forbidden_control_or_bidi(url, false)
        || url
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "adapter-relay-sync::url",
            trace_id,
        )
        .with_detail("control chars, BiDi, whitespace, or backslash forbidden in relay URL"));
    }
    if url.contains('#')
        || url.contains('?')
        || url.contains('%')
        || url.contains("..")
        || url.contains('@')
    {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "adapter-relay-sync::url",
            trace_id,
        )
        .with_detail(
            "query strings, fragments, percent-encoding, dot-dot traversal, and '@' forbidden in relay URL",
        ));
    }
    let Some(rest) = url
        .get(6..)
        .filter(|_| url.len() > 6 && url[..6].eq_ignore_ascii_case("wss://"))
    else {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "adapter-relay-sync::url",
            trace_id,
        )
        .with_detail("relay target must use wss://"));
    };
    let authority = match rest.find('/') {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    if authority.is_empty()
        || authority.contains('[')
        || authority.contains(']')
    {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "adapter-relay-sync::url",
            trace_id,
        )
        .with_detail("empty authority or IPv6 literals forbidden"));
    }
    let (host_raw, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "adapter-relay-sync::url",
                trace_id,
            )
            .with_detail("raw IPv6 literal forbidden in relay URL"));
        }
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "adapter-relay-sync::url",
                trace_id,
            )
            .with_detail("invalid numeric port in relay URL"));
        }
        let parsed_port = p.parse::<u16>().map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "adapter-relay-sync::url",
                trace_id,
            )
            .with_detail("invalid numeric port in relay URL")
        })?;
        if parsed_port != REQUIRED_HTTPS_PORT {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "adapter-relay-sync::url",
                trace_id,
            )
            .with_detail("only WSS port 443 is permitted in production"));
        }
        (h, parsed_port)
    } else {
        (authority, REQUIRED_HTTPS_PORT)
    };
    if host_raw.is_empty() || host_raw.starts_with('.') {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "adapter-relay-sync::url",
            trace_id,
        )
        .with_detail("empty DNS label forbidden in relay host"));
    }
    // Permit at most a single FQDN root trailing dot (e.g. `relay.example.`) while rejecting `..`.
    let bare_raw = host_raw.strip_suffix('.').unwrap_or(host_raw);
    let host = bare_raw.to_ascii_lowercase();
    if !is_valid_public_fqdn(&host) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "adapter-relay-sync::url",
            trace_id,
        )
        .with_detail("relay host must be a valid public DNS FQDN (IP/private/xn-- forbidden)"));
    }
    #[cfg(feature = "live-relay-tls")]
    if rustls_pki_types::DnsName::try_from(host.clone()).is_err() {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "adapter-relay-sync::url",
            trace_id,
        )
        .with_detail("relay host is not a valid TLS DNS ServerName"));
    }
    Ok((host, port))
}

/// Validates a raw community `wss://` relay origin BEFORE dialing (`SEC-P5S3-SPEC-02`, `SEC-M22-SPEC-01`):
/// - Plaintext `ws://` maps deterministically to `ErrorCode::SignerRelayUrlMismatch`.
/// - Enforces strict port `443`, public lowercase FQDN, zero smuggling chars, and root-only path
///   (empty or `"/"` — non-root paths on community origins fail closed!).
pub fn validate_raw_wss_relay_url(raw_url: &str, trace_id: &str) -> Result<String, DomainError> {
    if raw_url.len() >= 5 && raw_url[..5].eq_ignore_ascii_case("ws://") {
        return Err(DomainError::new(
            ErrorCode::SignerRelayUrlMismatch,
            "adapter-relay-sync::community_client",
            trace_id,
        )
        .with_detail("relay URL must use tls wss://"));
    }
    let (host, _port) = extract_canonical_wss_host_port(raw_url, trace_id)?;
    let rest = &raw_url[6..];
    if let Some(slash_idx) = rest.find('/') {
        let path = &rest[slash_idx..];
        if path != "/" {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "adapter-relay-sync::url",
                trace_id,
            )
            .with_detail("non-root path forbidden on community relay wss origin"));
        }
    }
    canonicalize_wss_relay_url(&format!("wss://{host}"), trace_id)
}

/// Validates a raw International `NIP-65` `wss://` relay URL (`SEC-M22-SPEC-01`), enforcing
/// strict port `443` and public lowercase FQDN and returning `(canonical_url, host, 443)`.
pub fn validate_public_wss_url(
    raw_url: &str,
    trace_id: &str,
) -> Result<(String, String, u16), DomainError> {
    if raw_url.len() >= 5 && raw_url[..5].eq_ignore_ascii_case("ws://") {
        return Err(DomainError::new(
            ErrorCode::SignerRelayUrlMismatch,
            "adapter-relay-sync::public_client",
            trace_id,
        )
        .with_detail("public relay URL must use tls wss://"));
    }
    let (host, port) = extract_canonical_wss_host_port(raw_url, trace_id)?;
    let rest = &raw_url[6..];
    let path_suffix = match rest.find('/') {
        Some(idx) => {
            let trimmed = rest[idx..].trim_end_matches('/');
            if trimmed.is_empty() { "" } else { trimmed }
        }
        None => "",
    };
    let canonical = format!("wss://{host}{path_suffix}");
    Ok((canonical, host, port))
}

/// Post-DNS SSRF IP-pinning guard shared by BOTH Community AND Public International `wss://` dials (`SEC-M22-SPEC-01`).
pub fn select_pinned_wss_dial_addr(
    host: &str,
    port: u16,
    resolved_ips: &[IpAddr],
    trace_id: &str,
) -> Result<SocketAddr, DomainError> {
    if port != REQUIRED_HTTPS_PORT || !is_valid_public_fqdn(host) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "adapter-relay-sync::ws_ssrf",
            trace_id,
        )
        .with_detail("WSS dial target must be a public FQDN on port 443"));
    }
    let validated_ip = validate_resolved_dial_ips_with_code(
        resolved_ips,
        ErrorCode::RelayFailClosedMisconfigured,
        "adapter-relay-sync::ws_ssrf",
        trace_id,
    )?;
    Ok(SocketAddr::new(validated_ip, port))
}

#[cfg(feature = "live-relay-tls")]
fn build_relay_rustls_config_with_roots(
    roots: rustls::RootCertStore,
    trace_id: &str,
) -> Result<std::sync::Arc<rustls::ClientConfig>, DomainError> {
    // ARCH-P5S3-001 §0.2: explicit `ring` provider (zero `aws-lc-rs`/`aws-lc-sys`/`openssl-sys`).
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "adapter-relay-sync::ws",
                trace_id,
            )
            .with_detail("failed configuring TLS 1.3/1.2 rustls provider")
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(std::sync::Arc::new(cfg))
}

#[cfg(feature = "live-relay-tls")]
fn build_relay_rustls_config(
    trace_id: &str,
) -> Result<std::sync::Arc<rustls::ClientConfig>, DomainError> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    build_relay_rustls_config_with_roots(roots, trace_id)
}

fn bounded_ws_config() -> WebSocketConfig {
    let mut cfg = WebSocketConfig::default();
    cfg.max_message_size = Some(MAX_CLIENT_WS_MESSAGE_BYTES);
    cfg.max_frame_size = Some(MAX_CLIENT_WS_FRAME_BYTES);
    cfg
}

/// Fail-closed pre-publish egress guard for the Public International relay pool (`NEG-01`).
/// Must ALWAYS be invoked BEFORE opening or sending any frame to a public relay.
pub struct PublicRelayGuard;

impl PublicRelayGuard {
    /// Rejects any `LocalCommunity` event, `["-"]`-tagged event, `NIP-04` event, or event/target
    /// referencing a known private community relay host (`0` frames transmitted on error).
    pub fn validate_before_public_publish(
        event: &NostrEventEnvelope,
        origin_scope: RelayScope,
        known_private_community_relays: &[&str],
        target_public_relay_url: &str,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let (target_host, _target_port) =
            extract_canonical_wss_host_port(target_public_relay_url, trace_id)?;

        for &priv_url in known_private_community_relays {
            if let Ok((priv_host, _)) = extract_canonical_wss_host_port(priv_url, trace_id) {
                if priv_host == target_host {
                    return Err(DomainError::new(
                        ErrorCode::RelayScopeLeakBlocked,
                        "adapter-relay-sync::public_guard",
                        trace_id,
                    )
                    .with_detail("refusing to dial a private community relay host inside the public pool"));
                }
            }
        }

        validate_outbound_scope(
            event,
            origin_scope,
            RelayScope::PublicInternational,
            known_private_community_relays,
            trace_id,
        )
    }
}

/// Authenticated WebSocket client bound to a single closed Community Relay (`NIP-42` + `NIP-70`).
pub struct CommunityRelayClient {
    canonical_relay_url: String,
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl CommunityRelayClient {
    /// Production connector: accepts a SINGLE `wss://` `canonical_relay_url`, validates raw URL
    /// hygiene + DNS-only FQDN BEFORE canonicalizing (`SEC-P5S3-SPEC-02`), dials THAT exact origin
    /// with bounded frame caps and explicit `ring` TLS 1.3/1.2 (`live-relay-tls`), verifies `NIP-42`
    /// `AUTH` challenge under a single end-to-end deadline, and confirms matching `OK` (`SEC-P4S2-01` / `NEG-02`).
    pub async fn connect_and_authenticate(
        canonical_relay_url: &str,
        vault: &SeparatedKeyVault,
        now_unix: i64,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        let canonical = validate_raw_wss_relay_url(canonical_relay_url, trace_id)?;
        Self::connect_internal(&canonical, &canonical, vault, now_unix, io_timeout, trace_id).await
    }

    /// Loopback-only test/dev connector strictly permitting `ws://127.0.0.1:<port>/...` or `ws://[::1]:<port>/...`
    /// while still validating `canonical_relay_url` is a strict `wss://` URL (`SEC-P4S2-01` / `CR-P4S2-03`).
    pub async fn connect_and_authenticate_loopback(
        loopback_ws_url: &str,
        canonical_relay_url: &str,
        vault: &SeparatedKeyVault,
        now_unix: i64,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        let is_strict_loopback = loopback_ws_url.starts_with("ws://127.0.0.1:")
            || loopback_ws_url.starts_with("ws://[::1]:");
        if !is_strict_loopback
            || loopback_ws_url
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || b == b'@' || b == b'\\')
        {
            return Err(DomainError::new(
                ErrorCode::SignerRelayUrlMismatch,
                "adapter-relay-sync::community_client",
                trace_id,
            )
            .with_detail("plaintext ws:// is strictly forbidden outside 127.0.0.1 / [::1] loopback"));
        }
        let canonical = validate_raw_wss_relay_url(canonical_relay_url, trace_id)?;
        Self::connect_internal(
            loopback_ws_url,
            &canonical,
            vault,
            now_unix,
            io_timeout,
            trace_id,
        )
        .await
    }

    /// Production connector using a custom NIP-42 signer callback (e.g., `AppRuntime::security().sign_nip42_auth`),
    /// preserving zero private-key export out of the custody boundary (`ADR-0002`, `NEG-02`).
    pub async fn connect_and_authenticate_with_signer<F>(
        canonical_relay_url: &str,
        sign_nip42: F,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Self, DomainError>
    where
        F: FnOnce(&str, &str, &str) -> Result<NostrEventEnvelope, DomainError>,
    {
        let canonical = validate_raw_wss_relay_url(canonical_relay_url, trace_id)?;
        Self::connect_internal_with_signer(&canonical, &canonical, sign_nip42, io_timeout, trace_id)
            .await
    }

    /// Injectable post-DNS IP-pinning dial seam (`SEC-M22-SPEC-01`) enabling deterministic offline
    /// `NEG-M22-01` DNS-rebind verification without network I/O.
    pub async fn dial_with_resolved_ips<F>(
        canonical_relay_url: &str,
        resolved_ips: &[IpAddr],
        sign_nip42: F,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Self, DomainError>
    where
        F: FnOnce(&str, &str, &str) -> Result<NostrEventEnvelope, DomainError>,
    {
        let canonical = validate_raw_wss_relay_url(canonical_relay_url, trace_id)?;
        let (host, port) = extract_canonical_wss_host_port(&canonical, trace_id)?;
        let pinned_addr = select_pinned_wss_dial_addr(&host, port, resolved_ips, trace_id)?;

        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (pinned_addr, sign_nip42, io_timeout);
            Err(DomainError::new(
                ErrorCode::RelayUnreachable,
                "adapter-relay-sync::ws",
                trace_id,
            )
            .with_detail("live-relay-tls feature not enabled"))
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let tls_cfg = build_relay_rustls_config(trace_id)?;
            let deadline = tokio::time::Instant::now() + io_timeout;
            tokio::time::timeout_at(deadline, async {
                let tcp = TcpStream::connect(pinned_addr).await.map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::ws",
                        trace_id,
                    )
                    .with_detail("relay pinned tcp connect failed")
                })?;
                let _ = tcp.set_nodelay(true);
                let (ws, _) = tokio_tungstenite::client_async_tls_with_config(
                    &canonical,
                    tcp,
                    Some(bounded_ws_config()),
                    Some(tokio_tungstenite::Connector::Rustls(tls_cfg)),
                )
                .await
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::ws",
                        trace_id,
                    )
                    .with_detail("relay tls or websocket handshake failed")
                })?;
                Self::complete_nip42_auth_until(ws, &canonical, sign_nip42, deadline, trace_id)
                    .await
            })
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::ws",
                    trace_id,
                )
                .with_detail("relay connection or authentication timed out")
            })?
        }
    }

    /// Loopback-only connector using a custom NIP-42 signer callback (`ws://127.0.0.1:` / `ws://[::1]:` only).
    pub async fn connect_and_authenticate_loopback_with_signer<F>(
        loopback_ws_url: &str,
        canonical_relay_url: &str,
        sign_nip42: F,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Self, DomainError>
    where
        F: FnOnce(&str, &str, &str) -> Result<NostrEventEnvelope, DomainError>,
    {
        let is_strict_loopback = loopback_ws_url.starts_with("ws://127.0.0.1:")
            || loopback_ws_url.starts_with("ws://[::1]:");
        if !is_strict_loopback
            || loopback_ws_url
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || b == b'@' || b == b'\\')
        {
            return Err(DomainError::new(
                ErrorCode::SignerRelayUrlMismatch,
                "adapter-relay-sync::community_client",
                trace_id,
            )
            .with_detail(
                "plaintext ws:// is strictly forbidden outside 127.0.0.1 / [::1] loopback",
            ));
        }
        let canonical = validate_raw_wss_relay_url(canonical_relay_url, trace_id)?;
        Self::connect_internal_with_signer(
            loopback_ws_url,
            &canonical,
            sign_nip42,
            io_timeout,
            trace_id,
        )
        .await
    }

    /// Strictly `#[cfg(test)]`-only pinned loopback TLS 1.3 connector (`SEC-P5S3-SPEC-01`, `SEC-P5S3-SPEC-02`):
    /// - Never compiled into non-test production binaries and never `pub`.
    /// - Routes caller `RootCertStore` strictly through `build_relay_rustls_config_with_roots`
    ///   (`ring` + `[&TLS13, &TLS12]` + `alpn = http/1.1` — never an arbitrary `Arc<ClientConfig>`).
    /// - Encloses TCP + TLS + WS upgrade + NIP-42 AUTH challenge/send/OK under a single end-to-end deadline.
    #[cfg(all(test, feature = "live-relay-tls"))]
    async fn connect_and_authenticate_tls_with_connector<F>(
        pinned_addr: std::net::SocketAddr,
        canonical_relay_url: &str,
        roots: rustls::RootCertStore,
        sign_nip42: F,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Self, DomainError>
    where
        F: FnOnce(&str, &str, &str) -> Result<NostrEventEnvelope, DomainError>,
    {
        let canonical = validate_raw_wss_relay_url(canonical_relay_url, trace_id)?;
        let tls_cfg = build_relay_rustls_config_with_roots(roots, trace_id)?;
        let deadline = tokio::time::Instant::now() + io_timeout;

        tokio::time::timeout_at(deadline, async {
            let tcp = TcpStream::connect(pinned_addr).await.map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::ws",
                    trace_id,
                )
                .with_detail("relay tcp connect failed")
            })?;
            let _ = tcp.set_nodelay(true);

            let (ws, _) = tokio_tungstenite::client_async_tls_with_config(
                &canonical,
                tcp,
                Some(bounded_ws_config()),
                Some(tokio_tungstenite::Connector::Rustls(tls_cfg)),
            )
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::ws",
                    trace_id,
                )
                .with_detail("relay tls or websocket handshake failed")
            })?;

            Self::complete_nip42_auth_until(ws, &canonical, sign_nip42, deadline, trace_id).await
        })
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "adapter-relay-sync::ws",
                trace_id,
            )
            .with_detail("relay connection or authentication timed out")
        })?
    }

    async fn connect_internal(
        dial_url: &str,
        canonical_relay_url: &str,
        vault: &SeparatedKeyVault,
        now_unix: i64,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        Self::connect_internal_with_signer(
            dial_url,
            canonical_relay_url,
            |conn_url, decl_url, challenge| {
                vault.sign_nip42_auth_with_trace(conn_url, decl_url, challenge, now_unix, trace_id)
            },
            io_timeout,
            trace_id,
        )
        .await
    }

    async fn connect_internal_with_signer<F>(
        dial_url: &str,
        canonical_relay_url: &str,
        sign_nip42: F,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Self, DomainError>
    where
        F: FnOnce(&str, &str, &str) -> Result<NostrEventEnvelope, DomainError>,
    {
        // SEC-P5S3-SPEC-03: Fail closed immediately when `live-relay-tls` is disabled on `wss://`
        // WITHOUT dialing any network socket!
        #[cfg(not(feature = "live-relay-tls"))]
        if dial_url.starts_with("wss://") {
            return Err(DomainError::new(
                ErrorCode::RelayUnreachable,
                "adapter-relay-sync::ws",
                trace_id,
            )
            .with_detail("live-relay-tls feature not enabled"));
        }

        // SEC-P5S3-SPEC-02 & SEC-M22-SPEC-01: Single end-to-end deadline enclosing DNS + SSRF IP filter
        // + pinned TCP + TLS + WS upgrade + NIP-42 AUTH!
        let deadline = tokio::time::Instant::now() + io_timeout;

        tokio::time::timeout_at(deadline, async {
            let ws = if dial_url.starts_with("wss://") {
                #[cfg(feature = "live-relay-tls")]
                {
                    let (host, port) = extract_canonical_wss_host_port(dial_url, trace_id)?;
                    let ips: Vec<IpAddr> = tokio::net::lookup_host((host.as_str(), port))
                        .await
                        .map_err(|_| {
                            DomainError::new(
                                ErrorCode::RelayUnreachable,
                                "adapter-relay-sync::ws",
                                trace_id,
                            )
                            .with_detail("relay DNS resolution failed")
                        })?
                        .map(|sa| sa.ip())
                        .collect();
                    let pinned_addr = select_pinned_wss_dial_addr(&host, port, &ips, trace_id)?;
                    let tls_cfg = build_relay_rustls_config(trace_id)?;
                    let tcp = TcpStream::connect(pinned_addr).await.map_err(|_| {
                        DomainError::new(
                            ErrorCode::RelayUnreachable,
                            "adapter-relay-sync::ws",
                            trace_id,
                        )
                        .with_detail("relay pinned tcp connect failed")
                    })?;
                    let _ = tcp.set_nodelay(true);
                    let (ws, _) = tokio_tungstenite::client_async_tls_with_config(
                        dial_url,
                        tcp,
                        Some(bounded_ws_config()),
                        Some(tokio_tungstenite::Connector::Rustls(tls_cfg)),
                    )
                    .await
                    .map_err(|_| {
                        DomainError::new(
                            ErrorCode::RelayUnreachable,
                            "adapter-relay-sync::ws",
                            trace_id,
                        )
                        .with_detail("relay tls or websocket handshake failed")
                    })?;
                    ws
                }
                #[cfg(not(feature = "live-relay-tls"))]
                {
                    return Err(DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::ws",
                        trace_id,
                    )
                    .with_detail("live-relay-tls feature not enabled"));
                }
            } else {
                let (ws, _) = connect_async_with_config(dial_url, Some(bounded_ws_config()), false)
                    .await
                    .map_err(|_| {
                        DomainError::new(
                            ErrorCode::RelayUnreachable,
                            "adapter-relay-sync::ws",
                            trace_id,
                        )
                        .with_detail("relay websocket handshake failed")
                    })?;
                ws
            };

            Self::complete_nip42_auth_until(
                ws,
                canonical_relay_url,
                sign_nip42,
                deadline,
                trace_id,
            )
            .await
        })
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "adapter-relay-sync::ws",
                trace_id,
            )
            .with_detail("relay connection or authentication timed out")
        })?
    }

    async fn complete_nip42_auth_until<F>(
        ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
        canonical_relay_url: &str,
        sign_nip42: F,
        deadline: tokio::time::Instant,
        trace_id: &str,
    ) -> Result<Self, DomainError>
    where
        F: FnOnce(&str, &str, &str) -> Result<NostrEventEnvelope, DomainError>,
    {
        let mut client = Self {
            canonical_relay_url: canonical_relay_url.to_string(),
            ws,
        };

        let challenge = match client.next_frame_until(deadline, trace_id).await? {
            RelayInboundFrame::Auth { challenge } if challenge.len() >= MIN_NIP42_CHALLENGE_LEN => {
                challenge
            }
            _ => {
                return Err(DomainError::new(
                    ErrorCode::RelayAuthChallengeFailed,
                    "adapter-relay-sync::community_client",
                    trace_id,
                )
                .with_detail(
                    "community relay did not issue valid >=16-char NIP-42 AUTH challenge",
                ));
            }
        };

        // Pass `canonical_relay_url` for both connected and declared (guaranteed equal to `dial_url` in prod!)
        let auth_ev = sign_nip42(
            &client.canonical_relay_url,
            &client.canonical_relay_url,
            &challenge,
        )?;
        let auth_frame = serde_json::json!(["AUTH", auth_ev]).to_string();
        client.send_text_until(auth_frame, deadline, trace_id).await?;

        match client.next_frame_until(deadline, trace_id).await? {
            RelayInboundFrame::Ok {
                event_id,
                accepted: true,
                ..
            } if event_id == auth_ev.id => Ok(client),
            RelayInboundFrame::Ok {
                event_id,
                accepted: false,
                message,
            } if event_id == auth_ev.id => {
                let code = if message.contains(ErrorCode::RelayMembershipDenied.as_str()) {
                    ErrorCode::RelayMembershipDenied
                } else if message.contains(ErrorCode::RelayRateLimited.as_str()) {
                    ErrorCode::RelayRateLimited
                } else {
                    ErrorCode::RelayAuthChallengeFailed
                };
                Err(DomainError::new(
                    code,
                    "adapter-relay-sync::community_client",
                    trace_id,
                ))
            }
            _ => Err(DomainError::new(
                ErrorCode::RelayAuthChallengeFailed,
                "adapter-relay-sync::community_client",
                trace_id,
            )),
        }
    }

    /// Enforces `NIP-70` & `NIP-04` egress firewall locally (`NEG-01`) BEFORE sending `["EVENT", ev]`
    /// to the Community Relay, awaiting the matching `OK` within an absolute `io_timeout` deadline (`SEC-P4S2-10`).
    pub async fn publish_local_event(
        &mut self,
        event: &NostrEventEnvelope,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<(bool, String), DomainError> {
        validate_outbound_scope(
            event,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &[],
            trace_id,
        )?;
        let deadline = tokio::time::Instant::now() + io_timeout;
        let frame = serde_json::json!(["EVENT", event]).to_string();
        self.send_text_until(frame, deadline, trace_id).await?;

        loop {
            let now_inst = tokio::time::Instant::now();
            if now_inst >= deadline {
                return Err(DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::community_client",
                    trace_id,
                ));
            }
            let remaining = deadline.saturating_duration_since(now_inst);
            match self.next_frame(remaining, trace_id).await? {
                RelayInboundFrame::Ok {
                    event_id,
                    accepted,
                    message,
                } if event_id == event.id => return Ok((accepted, message)),
                RelayInboundFrame::Closed { reason, .. }
                    if reason.contains(ErrorCode::RelayMembershipDenied.as_str()) =>
                {
                    return Err(DomainError::new(
                        ErrorCode::RelayMembershipDenied,
                        "adapter-relay-sync::community_client",
                        trace_id,
                    )
                    .with_detail("community relay closed session due to membership revocation"));
                }
                RelayInboundFrame::Closed { reason, .. }
                    if reason.contains(ErrorCode::RelayChannelAclDenied.as_str()) =>
                {
                    return Err(DomainError::new(
                        ErrorCode::RelayChannelAclDenied,
                        "adapter-relay-sync::community_client",
                        trace_id,
                    )
                    .with_detail("community relay closed session with channel ACL denial"));
                }
                RelayInboundFrame::Event { .. } | RelayInboundFrame::Notice { .. } => continue,
                _ => {
                    return Err(DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::community_client",
                        trace_id,
                    ));
                }
            }
        }
    }

    /// Opens a channel-scoped `REQ` subscription (`#h`) on the Community Relay.
    pub async fn subscribe_channel(
        &mut self,
        sub_id: &str,
        channel_scope: &str,
        kinds: Option<&[u16]>,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let mut filter = serde_json::Map::new();
        filter.insert(
            "#h".to_string(),
            serde_json::json!([channel_scope.trim_start_matches('#')]),
        );
        if let Some(ks) = kinds {
            filter.insert("kinds".to_string(), serde_json::json!(ks));
        }
        let frame = serde_json::json!(["REQ", sub_id, Value::Object(filter)]).to_string();
        self.send_text(frame, io_timeout, trace_id).await
    }

    /// Sends `["CLOSE", sub_id]` to cleanly unsubscribe.
    pub async fn close_subscription(
        &mut self,
        sub_id: &str,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let frame = serde_json::json!(["CLOSE", sub_id]).to_string();
        self.send_text(frame, io_timeout, trace_id).await
    }

    /// Reads the next Nostr JSON protocol frame from the WebSocket within `io_timeout`.
    pub async fn next_frame(
        &mut self,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<RelayInboundFrame, DomainError> {
        let deadline = tokio::time::Instant::now() + io_timeout;
        self.next_frame_until(deadline, trace_id).await
    }

    async fn next_frame_until(
        &mut self,
        deadline: tokio::time::Instant,
        trace_id: &str,
    ) -> Result<RelayInboundFrame, DomainError> {
        loop {
            let now_inst = tokio::time::Instant::now();
            if now_inst >= deadline {
                return Err(DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::community_client",
                    trace_id,
                )
                .with_detail("relay connection or authentication timed out"));
            }
            let raw = tokio::time::timeout_at(deadline, self.ws.next())
                .await
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::community_client",
                        trace_id,
                    )
                    .with_detail("relay connection or authentication timed out")
                })?
                .ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::community_client",
                        trace_id,
                    )
                })?
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::community_client",
                        trace_id,
                    )
                })?;

            match raw {
                WsMessage::Text(text) => return parse_inbound_frame(&text, trace_id),
                WsMessage::Ping(payload) => {
                    let _ = tokio::time::timeout_at(deadline, self.ws.send(WsMessage::Pong(payload)))
                        .await;
                }
                WsMessage::Close(_) => {
                    return Err(DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::community_client",
                        trace_id,
                    ));
                }
                _ => continue,
            }
        }
    }

    /// Gracefully closes the underlying WebSocket connection.
    pub async fn close(mut self) {
        let _ = self.ws.close(None).await;
    }

    /// Sends a custom NIP-01 `REQ` filter JSON object (clamped to `limit <= 200`, `SEC-M22-SPEC-05`)
    /// and drains up to `MAX_EVENTS_PER_SYNC` (`200`) BIP-340-verified backfill `EVENT` frames until
    /// `EOSE` (failing closed with `RelayChannelAclDenied` on `CLOSED`).
    pub async fn fetch_events_until_eose(
        &mut self,
        sub_id: &str,
        filter: Value,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Vec<NostrEventEnvelope>, DomainError> {
        let (events, _) = self
            .fetch_events_with_eose_flag(sub_id, filter, io_timeout, trace_id)
            .await?;
        Ok(events)
    }

    /// Variant of [`Self::fetch_events_until_eose`] returning `(events, reached_clean_eose)` where
    /// `reached_clean_eose` is `true` STRICTLY when the relay delivered `EOSE` with
    /// `events.len() < MAX_EVENTS_PER_SYNC` (never truncated at `200`, `SEC-FB-05`).
    pub async fn fetch_events_with_eose_flag(
        &mut self,
        sub_id: &str,
        filter: Value,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<(Vec<NostrEventEnvelope>, bool), DomainError> {
        let deadline = tokio::time::Instant::now() + io_timeout;
        let bounded_filter = clamp_req_filter_limit(filter);
        let req_frame = serde_json::json!(["REQ", sub_id, bounded_filter]).to_string();
        self.send_text_until(req_frame, deadline, trace_id).await?;

        let mut events = Vec::new();
        loop {
            let now_inst = tokio::time::Instant::now();
            if now_inst >= deadline {
                return Err(DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::community_client",
                    trace_id,
                ));
            }
            let remaining = deadline.saturating_duration_since(now_inst);
            match self.next_frame(remaining, trace_id).await? {
                RelayInboundFrame::Event {
                    sub_id: ev_sub,
                    event,
                } if ev_sub == sub_id => {
                    if events.len() < MAX_EVENTS_PER_SYNC {
                        events.push(*event);
                    }
                    if events.len() >= MAX_EVENTS_PER_SYNC {
                        let _ = self.close_subscription(sub_id, remaining, trace_id).await;
                        return Ok((events, false));
                    }
                }
                RelayInboundFrame::Eose { sub_id: eose_sub } if eose_sub == sub_id => {
                    let _ = self.close_subscription(sub_id, remaining, trace_id).await;
                    let clean_eose = events.len() < MAX_EVENTS_PER_SYNC;
                    return Ok((events, clean_eose));
                }
                RelayInboundFrame::Closed {
                    sub_id: closed_sub,
                    ..
                } if closed_sub == sub_id => {
                    return Err(DomainError::new(
                        ErrorCode::RelayChannelAclDenied,
                        "adapter-relay-sync::community_client",
                        trace_id,
                    ));
                }
                _ => continue,
            }
        }
    }

    async fn send_text(
        &mut self,
        frame: String,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let deadline = tokio::time::Instant::now() + io_timeout;
        self.send_text_until(frame, deadline, trace_id).await
    }

    async fn send_text_until(
        &mut self,
        frame: String,
        deadline: tokio::time::Instant,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        tokio::time::timeout_at(deadline, self.ws.send(WsMessage::Text(frame.into())))
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::community_client",
                    trace_id,
                )
            })?
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::community_client",
                    trace_id,
                )
            })
    }
}

fn parse_inbound_frame(raw: &str, trace_id: &str) -> Result<RelayInboundFrame, DomainError> {
    let arr: Vec<Value> = serde_json::from_str(raw).map_err(|_| {
        DomainError::new(
            ErrorCode::RelayUnreachable,
            "adapter-relay-sync::parse",
            trace_id,
        )
    })?;
    let cmd = arr.first().and_then(Value::as_str).unwrap_or("");
    match cmd {
        "AUTH" => {
            let challenge = arr
                .get(1)
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::RelayAuthChallengeFailed,
                        "adapter-relay-sync::parse",
                        trace_id,
                    )
                })?
                .to_string();
            Ok(RelayInboundFrame::Auth { challenge })
        }
        "EVENT" => {
            // SEC-M22-SPEC-05: Enforce <= 64 KiB per inbound EVENT frame & <= 256 tags BEFORE signature check!
            if raw.len() > MAX_INBOUND_EVENT_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayRateLimited,
                    "adapter-relay-sync::parse",
                    trace_id,
                )
                .with_detail("inbound EVENT frame exceeded 64 KiB cap"));
            }
            let sub_id = arr
                .get(1)
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::parse",
                        trace_id,
                    )
                })?
                .to_string();
            let ev_val = arr.get(2).cloned().ok_or_else(|| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::parse",
                    trace_id,
                )
            })?;
            let event: NostrEventEnvelope = serde_json::from_value(ev_val).map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::parse",
                    trace_id,
                )
            })?;
            if event.tags.len() > MAX_INBOUND_EVENT_TAGS {
                return Err(DomainError::new(
                    ErrorCode::RelayRateLimited,
                    "adapter-relay-sync::parse",
                    trace_id,
                )
                .with_detail("inbound EVENT exceeded 256 tags cap"));
            }
            // SEC-P4S2-10: Never trust unverified inbound EVENT payloads from a relay; verify BIP-340 signature!
            verify_nostr_event_signature(&event, trace_id)?;
            Ok(RelayInboundFrame::Event {
                sub_id,
                event: Box::new(event),
            })
        }
        "EOSE" => {
            let sub_id = arr
                .get(1)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            Ok(RelayInboundFrame::Eose { sub_id })
        }
        "CLOSED" => {
            let sub_id = arr
                .get(1)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let reason = arr
                .get(2)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            Ok(RelayInboundFrame::Closed { sub_id, reason })
        }
        "OK" => {
            let event_id = arr
                .get(1)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let accepted = arr.get(2).and_then(Value::as_bool).unwrap_or(false);
            let message = arr
                .get(3)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            Ok(RelayInboundFrame::Ok {
                event_id,
                accepted,
                message,
            })
        }
        "NOTICE" => {
            let message = arr
                .get(1)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            Ok(RelayInboundFrame::Notice { message })
        }
        _ => Err(DomainError::new(
            ErrorCode::RelayUnreachable,
            "adapter-relay-sync::parse",
            trace_id,
        )),
    }
}

/// High-level live WebSocket synchronization bridge between `AppRuntime`-signed Nostr events
/// (Townsquare `kind: 1`, `kind: 0` profiles, `kind: 1059` NIP-17 DMs, & `kind: 9735` Zap Receipts)
/// and an authenticated closed `NIP-42` Community Relay (`ADR-0002`, `ADR-0004`, `NEG-01`, `NEG-13`).
pub struct AppRuntimeRelaySyncBridge {
    client: CommunityRelayClient,
}

impl AppRuntimeRelaySyncBridge {
    /// Connects and authenticates via production `wss://` using an `AppRuntime` NIP-42 signer closure.
    pub async fn connect_with_signer<F>(
        canonical_relay_url: &str,
        sign_nip42: F,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Self, DomainError>
    where
        F: FnOnce(&str, &str, &str) -> Result<NostrEventEnvelope, DomainError>,
    {
        let client = CommunityRelayClient::connect_and_authenticate_with_signer(
            canonical_relay_url,
            sign_nip42,
            io_timeout,
            trace_id,
        )
        .await?;
        Ok(Self { client })
    }

    /// Connects and authenticates over loopback `ws://127.0.0.1:<port>` for offline integration tests.
    pub async fn connect_loopback_with_signer<F>(
        loopback_ws_url: &str,
        canonical_relay_url: &str,
        sign_nip42: F,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Self, DomainError>
    where
        F: FnOnce(&str, &str, &str) -> Result<NostrEventEnvelope, DomainError>,
    {
        let client = CommunityRelayClient::connect_and_authenticate_loopback_with_signer(
            loopback_ws_url,
            canonical_relay_url,
            sign_nip42,
            io_timeout,
            trace_id,
        )
        .await?;
        Ok(Self { client })
    }

    /// Publishes an `AppRuntime`-signed `LocalCommunity` event (`kind: 0`, `1`, `1059`, `9735`, etc.)
    /// over live `NIP-42` WebSocket after running local `NEG-01` scope validation.
    pub async fn publish_signed_event(
        &mut self,
        event: &NostrEventEnvelope,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<(bool, String), DomainError> {
        self.client
            .publish_local_event(event, io_timeout, trace_id)
            .await
    }

    /// Fetches all BIP-340-verified events matching a NIP-01 `REQ` filter until `EOSE`.
    pub async fn fetch_events(
        &mut self,
        sub_id: &str,
        filter: Value,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Vec<NostrEventEnvelope>, DomainError> {
        self.client
            .fetch_events_until_eose(sub_id, filter, io_timeout, trace_id)
            .await
    }

    /// Opens a live channel-scoped `REQ` subscription (`#h`) directly on the bridge WebSocket.
    pub async fn subscribe_channel(
        &mut self,
        sub_id: &str,
        channel_scope: &str,
        kinds: Option<&[u16]>,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        self.client
            .subscribe_channel(sub_id, channel_scope, kinds, io_timeout, trace_id)
            .await
    }

    /// Reads the next BIP-340-verified inbound Nostr protocol frame directly from the live bridge.
    pub async fn next_frame(
        &mut self,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<RelayInboundFrame, DomainError> {
        self.client.next_frame(io_timeout, trace_id).await
    }

    /// Sends `["CLOSE", sub_id]` directly over the bridge WebSocket.
    pub async fn close_subscription(
        &mut self,
        sub_id: &str,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        self.client
            .close_subscription(sub_id, io_timeout, trace_id)
            .await
    }

    /// Gracefully closes the underlying WebSocket bridge.
    pub async fn close(self) {
        self.client.close().await;
    }
}

/// Clamps any NIP-01 `REQ` filter JSON object so `limit` is strictly present and `1..=MAX_REQ_LIMIT` (`200`, `SEC-M22-SPEC-05`).
pub fn clamp_req_filter_limit(mut filter: Value) -> Value {
    if let Some(obj) = filter.as_object_mut() {
        let clamped = obj
            .get("limit")
            .and_then(Value::as_u64)
            .filter(|&v| v > 0)
            .map_or(MAX_REQ_LIMIT as u64, |v| v.min(MAX_REQ_LIMIT as u64));
        obj.insert("limit".to_string(), Value::from(clamped));
    }
    filter
}

/// SSRF-pinned WebSocket client for Public International `NIP-65` relays (`ARCH-M2S2-001` §1.2, `NEG-01`).
/// Uses the exact same port-443 `is_valid_public_fqdn` + post-DNS IP-pinning + `ring`/`webpki-roots`
/// TLS 1.3/1.2 transport as `CommunityRelayClient`, and runs `PublicRelayGuard` before EVERY publish!
pub struct PublicInternationalRelayClient {
    canonical_relay_url: String,
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl PublicInternationalRelayClient {
    /// Production connector for a public International `wss://` relay (`port == 443`, post-DNS IP-pinned).
    pub async fn connect(
        raw_relay_url: &str,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        let (canonical, host, port) = validate_public_wss_url(raw_relay_url, trace_id)?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (canonical, host, port, io_timeout);
            Err(DomainError::new(
                ErrorCode::RelayUnreachable,
                "adapter-relay-sync::public_client",
                trace_id,
            )
            .with_detail("live-relay-tls feature not enabled"))
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let deadline = tokio::time::Instant::now() + io_timeout;
            tokio::time::timeout_at(deadline, async {
                let ips: Vec<IpAddr> = tokio::net::lookup_host((host.as_str(), port))
                    .await
                    .map_err(|_| {
                        DomainError::new(
                            ErrorCode::RelayUnreachable,
                            "adapter-relay-sync::public_client",
                            trace_id,
                        )
                        .with_detail("public relay DNS resolution failed")
                    })?
                    .map(|sa| sa.ip())
                    .collect();
                let pinned_addr = select_pinned_wss_dial_addr(&host, port, &ips, trace_id)?;
                let tls_cfg = build_relay_rustls_config(trace_id)?;
                let tcp = TcpStream::connect(pinned_addr).await.map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::public_client",
                        trace_id,
                    )
                    .with_detail("public relay pinned tcp connect failed")
                })?;
                let _ = tcp.set_nodelay(true);
                let (ws, _) = tokio_tungstenite::client_async_tls_with_config(
                    &canonical,
                    tcp,
                    Some(bounded_ws_config()),
                    Some(tokio_tungstenite::Connector::Rustls(tls_cfg)),
                )
                .await
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::public_client",
                        trace_id,
                    )
                    .with_detail("public relay tls or websocket handshake failed")
                })?;
                Ok(Self {
                    canonical_relay_url: canonical,
                    ws,
                })
            })
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::public_client",
                    trace_id,
                )
                .with_detail("public relay connection timed out")
            })?
        }
    }

    /// Injectable post-DNS IP-pinning seam for deterministic offline `NEG-M22-01` International DNS-rebind tests.
    pub async fn dial_with_resolved_ips(
        raw_relay_url: &str,
        resolved_ips: &[IpAddr],
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        let (canonical, host, port) = validate_public_wss_url(raw_relay_url, trace_id)?;
        let pinned_addr = select_pinned_wss_dial_addr(&host, port, resolved_ips, trace_id)?;
        #[cfg(not(feature = "live-relay-tls"))]
        {
            let _ = (canonical, pinned_addr, io_timeout);
            Err(DomainError::new(
                ErrorCode::RelayUnreachable,
                "adapter-relay-sync::public_client",
                trace_id,
            )
            .with_detail("live-relay-tls feature not enabled"))
        }
        #[cfg(feature = "live-relay-tls")]
        {
            let tls_cfg = build_relay_rustls_config(trace_id)?;
            let deadline = tokio::time::Instant::now() + io_timeout;
            tokio::time::timeout_at(deadline, async {
                let tcp = TcpStream::connect(pinned_addr).await.map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::public_client",
                        trace_id,
                    )
                    .with_detail("public relay pinned tcp connect failed")
                })?;
                let _ = tcp.set_nodelay(true);
                let (ws, _) = tokio_tungstenite::client_async_tls_with_config(
                    &canonical,
                    tcp,
                    Some(bounded_ws_config()),
                    Some(tokio_tungstenite::Connector::Rustls(tls_cfg)),
                )
                .await
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::public_client",
                        trace_id,
                    )
                    .with_detail("public relay tls or websocket handshake failed")
                })?;
                Ok(Self {
                    canonical_relay_url: canonical,
                    ws,
                })
            })
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::public_client",
                    trace_id,
                )
                .with_detail("public relay connection timed out")
            })?
        }
    }

    /// Loopback-only offline test connector strictly permitting `ws://127.0.0.1:` / `ws://[::1]:`.
    pub async fn connect_loopback(
        loopback_ws_url: &str,
        canonical_public_wss: &str,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        let is_strict_loopback = loopback_ws_url.starts_with("ws://127.0.0.1:")
            || loopback_ws_url.starts_with("ws://[::1]:");
        if !is_strict_loopback
            || loopback_ws_url
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || b == b'@' || b == b'\\')
        {
            return Err(DomainError::new(
                ErrorCode::SignerRelayUrlMismatch,
                "adapter-relay-sync::public_client",
                trace_id,
            )
            .with_detail("plaintext ws:// is strictly forbidden outside 127.0.0.1 / [::1] loopback"));
        }
        let (canonical, _, _) = validate_public_wss_url(canonical_public_wss, trace_id)?;
        let deadline = tokio::time::Instant::now() + io_timeout;
        let (ws, _) = tokio::time::timeout_at(
            deadline,
            connect_async_with_config(loopback_ws_url, Some(bounded_ws_config()), false),
        )
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "adapter-relay-sync::public_client",
                trace_id,
            )
        })?
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "adapter-relay-sync::public_client",
                trace_id,
            )
        })?;
        Ok(Self {
            canonical_relay_url: canonical,
            ws,
        })
    }

    /// Publishes an event to the public International relay strictly AFTER `PublicRelayGuard` passes (`NEG-01`).
    pub async fn publish_public_event(
        &mut self,
        event: &NostrEventEnvelope,
        origin_scope: RelayScope,
        known_private_community_relays: &[&str],
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<(bool, String), DomainError> {
        PublicRelayGuard::validate_before_public_publish(
            event,
            origin_scope,
            known_private_community_relays,
            &self.canonical_relay_url,
            trace_id,
        )?;
        let deadline = tokio::time::Instant::now() + io_timeout;
        let frame = serde_json::json!(["EVENT", event]).to_string();
        self.send_text_until(frame, deadline, trace_id).await?;

        loop {
            let now_inst = tokio::time::Instant::now();
            if now_inst >= deadline {
                return Err(DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::public_client",
                    trace_id,
                ));
            }
            match self.next_frame_until(deadline, trace_id).await? {
                RelayInboundFrame::Ok {
                    event_id,
                    accepted,
                    message,
                } if event_id == event.id => return Ok((accepted, message)),
                RelayInboundFrame::Event { .. } | RelayInboundFrame::Notice { .. } => continue,
                _ => {
                    return Err(DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::public_client",
                        trace_id,
                    ));
                }
            }
        }
    }

    /// Fetches up to `MAX_EVENTS_PER_SYNC` (`200`) BIP-340-verified events until `EOSE` (`SEC-M22-SPEC-05`).
    pub async fn fetch_events_until_eose(
        &mut self,
        sub_id: &str,
        filter: Value,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Vec<NostrEventEnvelope>, DomainError> {
        let deadline = tokio::time::Instant::now() + io_timeout;
        self.fetch_events_until_eose_until(sub_id, filter, deadline, trace_id)
            .await
    }

    /// Variant of [`Self::fetch_events_until_eose`] bounded strictly by a shared `deadline`
    /// (`SEC-FB-07` — single shared `overall_deadline` across multi-pass Trending fetches).
    pub async fn fetch_events_until_eose_until(
        &mut self,
        sub_id: &str,
        filter: Value,
        deadline: tokio::time::Instant,
        trace_id: &str,
    ) -> Result<Vec<NostrEventEnvelope>, DomainError> {
        if tokio::time::Instant::now() >= deadline {
            return Err(DomainError::new(
                ErrorCode::RelayUnreachable,
                "adapter-relay-sync::public_client",
                trace_id,
            ));
        }
        let bounded_filter = clamp_req_filter_limit(filter);
        let req_frame = serde_json::json!(["REQ", sub_id, bounded_filter]).to_string();
        self.send_text_until(req_frame, deadline, trace_id).await?;

        let mut events = Vec::new();
        loop {
            let now_inst = tokio::time::Instant::now();
            if now_inst >= deadline {
                return Err(DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::public_client",
                    trace_id,
                ));
            }
            match self.next_frame_until(deadline, trace_id).await? {
                RelayInboundFrame::Event {
                    sub_id: ev_sub,
                    event,
                } if ev_sub == sub_id => {
                    if events.len() < MAX_EVENTS_PER_SYNC {
                        events.push(*event);
                    }
                    if events.len() >= MAX_EVENTS_PER_SYNC {
                        let _ = self
                            .send_text_until(
                                serde_json::json!(["CLOSE", sub_id]).to_string(),
                                deadline,
                                trace_id,
                            )
                            .await;
                        return Ok(events);
                    }
                }
                RelayInboundFrame::Eose { sub_id: eose_sub } if eose_sub == sub_id => {
                    let _ = self
                        .send_text_until(
                            serde_json::json!(["CLOSE", sub_id]).to_string(),
                            deadline,
                            trace_id,
                        )
                        .await;
                    return Ok(events);
                }
                RelayInboundFrame::Closed {
                    sub_id: closed_sub,
                    ..
                } if closed_sub == sub_id => {
                    return Err(DomainError::new(
                        ErrorCode::RelayChannelAclDenied,
                        "adapter-relay-sync::public_client",
                        trace_id,
                    ));
                }
                _ => continue,
            }
        }
    }

    /// Queries a single author's newest verified `kind:0` profile metadata event from this public relay
    /// via `REQ ["sub-k0-hydrate", {"authors": [pubkey_hex64], "kinds": [0], "limit": 1}]`.
    /// Strictly validates `is_canonical_hex64`, `ev.kind == 0`, `ev.pubkey == pubkey_hex64`, and
    /// real BIP-340 Schnorr signature verification, picking the newest `created_at`.
    pub async fn fetch_author_kind0_until_eose(
        &mut self,
        pubkey_hex64: &str,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Option<NostrEventEnvelope>, DomainError> {
        let clean_pk = pubkey_hex64.trim().to_ascii_lowercase();
        if !is_canonical_hex64(&clean_pk) {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                "adapter-relay-sync::public_client",
                trace_id,
            )
            .with_detail("target author pubkey must be canonical 64-char lowercase hex"));
        }
        let filter = serde_json::json!({
            "authors": [clean_pk],
            "kinds": [0],
            "limit": 1
        });
        let events = self
            .fetch_events_until_eose("sub-k0-hydrate", filter, io_timeout, trace_id)
            .await?;
        let mut newest: Option<NostrEventEnvelope> = None;
        for ev in events {
            if ev.kind != 0 || ev.pubkey != clean_pk {
                continue;
            }
            if verify_nostr_event_signature(&ev, trace_id).is_err() {
                continue;
            }
            let replace = match &newest {
                None => true,
                Some(prev) => {
                    ev.created_at > prev.created_at
                        || (ev.created_at == prev.created_at && ev.id < prev.id)
                }
            };
            if replace {
                newest = Some(ev);
            }
        }
        Ok(newest)
    }

    pub async fn close(mut self) {
        let _ = self.ws.close(None).await;
    }

    async fn send_text_until(
        &mut self,
        frame: String,
        deadline: tokio::time::Instant,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        tokio::time::timeout_at(deadline, self.ws.send(WsMessage::Text(frame.into())))
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::public_client",
                    trace_id,
                )
            })?
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::public_client",
                    trace_id,
                )
            })
    }

    async fn next_frame_until(
        &mut self,
        deadline: tokio::time::Instant,
        trace_id: &str,
    ) -> Result<RelayInboundFrame, DomainError> {
        loop {
            let now_inst = tokio::time::Instant::now();
            if now_inst >= deadline {
                return Err(DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::public_client",
                    trace_id,
                ));
            }
            let raw = tokio::time::timeout_at(deadline, self.ws.next())
                .await
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::public_client",
                        trace_id,
                    )
                })?
                .ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::public_client",
                        trace_id,
                    )
                })?
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::public_client",
                        trace_id,
                    )
                })?;
            match raw {
                WsMessage::Text(text) => return parse_inbound_frame(&text, trace_id),
                WsMessage::Ping(payload) => {
                    let _ = tokio::time::timeout_at(deadline, self.ws.send(WsMessage::Pong(payload)))
                        .await;
                }
                WsMessage::Close(_) => {
                    return Err(DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::public_client",
                        trace_id,
                    ));
                }
                _ => continue,
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use test_doubles::{SeededDeterministicRng, VirtualClock};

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
    fn ephemeral_relay_der_pki_has_zero_pem_headers() {
        let ca = test_der_pki::EphemeralCa::generate("PCA Relay CA", 0x51);
        let leaf = ca.issue_server_leaf(
            "relay.test.example",
            2,
            0x52,
            "200101000000Z",
            "491231235959Z",
        );
        assert_eq!(ca.cert_der[0], 0x30);
        assert_eq!(leaf.cert_der[0], 0x30);
        assert_eq!(leaf.pkcs8_der.len(), 48);
        assert!(!leaf.pkcs8_der.windows(5).any(|w| w == b"BEGIN"));
    }

    #[test]
    fn sec_p5s3_spec_02_raw_wss_url_hygiene_rejects_smuggling_ips_and_port_zero() {
        for bad_url in [
            " wss://relay.test.example",
            "wss://relay.test.example ",
            "wss://relay.test.example\n",
            "wss://relay.test.example#frag",
            "wss://relay.test.example?token=leak",
            "wss://relay%2etest.example",
            "wss://user@relay.test.example",
            "wss://.relay.test.example",
            "wss://relay..test.example",
            "wss://127.0.0.1",
            "wss://127.0.0.1:443",
            "wss://[::1]:443",
            "wss://relay.test.example:0",
            "wss://relay.test.example:+443/ws",
            "wss://relay.test.example:-443/ws",
            "wss://relay.test.example/ws/../metrics",
            "wss://relay.test.example/ws/%2e%2e/readyz",
            "wss://relay.test.example/ws/@admin",
            "wss://localhost",
            "wss://relay.1234",
        ] {
            let err = extract_canonical_wss_host_port(bad_url, "t-url-bad").unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::RelayFailClosedMisconfigured,
                "expected RelayFailClosedMisconfigured for {bad_url:?}, got {err:?}"
            );
            assert!(
                validate_raw_wss_relay_url(bad_url, "t-url-bad-dial").is_err(),
                "validate_raw_wss_relay_url must reject {bad_url:?}"
            );
        }

        // Non-443 port (`:8443`), `.onion`, `.local`, `.internal`, Punycode, and BiDi are strictly rejected (`SEC-M22-SPEC-01`)!
        for extra_bad in [
            "wss://relay.test.example:8443/",
            "wss://relay.test.example:8443",
            "wss://hidden.onion",
            "wss://printer.local",
            "wss://api.internal",
            "wss://xn--bcher-kva.example",
            "wss://relay.test\u{202E}.example",
        ] {
            assert_eq!(
                extract_canonical_wss_host_port(extra_bad, "t-m22-bad")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayFailClosedMisconfigured,
                "expected RelayFailClosedMisconfigured for {extra_bad:?}"
            );
        }

        // Mixed-case plaintext `ws://` schemes map deterministically to SignerRelayUrlMismatch.
        assert_eq!(
            validate_raw_wss_relay_url("Ws://evil.relay.example/ws", "t-ws-mixed")
                .unwrap_err()
                .code,
            ErrorCode::SignerRelayUrlMismatch
        );

        // Non-root path `/ws` is rejected on community origins (`SEC-M22-SPEC-01`), while root `/` succeeds.
        assert_eq!(
            validate_raw_wss_relay_url("wss://relay.test.example/ws", "t-non-root")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        assert_eq!(
            validate_raw_wss_relay_url("wss://RELAY.TEST.EXAMPLE.:443/", "t-root-ok").unwrap(),
            "wss://relay.test.example"
        );

        // Valid canonical FQDNs on port 443 & single trailing root dot succeed.
        assert_eq!(
            extract_canonical_wss_host_port("wss://relay.test.example/ws", "t-ok").unwrap(),
            ("relay.test.example".to_string(), 443)
        );
        assert_eq!(
            extract_canonical_wss_host_port("wss://RELAY.TEST.EXAMPLE.:443/", "t-ok2").unwrap(),
            ("relay.test.example".to_string(), 443)
        );
    }

    #[tokio::test]
    async fn neg_m22_01_wss_dial_with_resolved_ips_blocks_dns_rebind_for_community_and_international()
    {
        for bad_ips in [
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
            let err_comm = CommunityRelayClient::dial_with_resolved_ips(
                "wss://relay.test.example",
                &bad_ips,
                |_, _, _| unreachable!("must fail before signing"),
                Duration::from_secs(2),
                "t-rebind-comm",
            )
            .await
            .err()
            .unwrap();
            assert_eq!(err_comm.code, ErrorCode::RelayFailClosedMisconfigured);

            let err_pub = PublicInternationalRelayClient::dial_with_resolved_ips(
                "wss://public.relay.example",
                &bad_ips,
                Duration::from_secs(2),
                "t-rebind-pub",
            )
            .await
            .err()
            .unwrap();
            assert_eq!(err_pub.code, ErrorCode::RelayFailClosedMisconfigured);
        }
    }

    #[tokio::test]
    async fn public_client_fetch_author_kind0_verifies_author_sig_and_picks_newest() {
        let rng = SeededDeterministicRng::new(9201);
        let author_vault = SeparatedKeyVault::generate_new(&rng, "123456", "t-k0-a").unwrap();
        let other_vault = SeparatedKeyVault::generate_new(
            &SeededDeterministicRng::new(9202),
            "123456",
            "t-k0-b",
        )
        .unwrap();
        let author_pk = author_vault.nostr_pubkey_hex64().to_string();

        let ev_old = author_vault
            .sign_nostr_event(
                1_750_000_100,
                0,
                vec![],
                serde_json::json!({"display_name": "Old Name"}).to_string(),
                "t-k0-old",
            )
            .unwrap();
        let ev_new = author_vault
            .sign_nostr_event(
                1_750_000_200,
                0,
                vec![],
                serde_json::json!({"display_name": "Newest Name", "lud16": "satoshi@primal.net"})
                    .to_string(),
                "t-k0-new",
            )
            .unwrap();
        let ev_wrong_author = other_vault
            .sign_nostr_event(
                1_750_000_999,
                0,
                vec![],
                serde_json::json!({"display_name": "Impostor"}).to_string(),
                "t-k0-imp",
            )
            .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ev_old_s = ev_old.clone();
        let ev_new_s = ev_new.clone();
        let ev_imp_s = ev_wrong_author.clone();
        let expected_pk = author_pk.clone();

        let srv = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                    if let Some(Ok(WsMessage::Text(req_txt))) = ws.next().await {
                        let req_val: Value = serde_json::from_str(&req_txt).unwrap();
                        assert_eq!(req_val[0], "REQ");
                        assert_eq!(req_val[1], "sub-k0-hydrate");
                        assert_eq!(req_val[2]["authors"], serde_json::json!([expected_pk]));
                        assert_eq!(req_val[2]["kinds"], serde_json::json!([0]));
                        assert_eq!(req_val[2]["limit"], serde_json::json!(1));
                        for ev in [&ev_old_s, &ev_imp_s, &ev_new_s] {
                            let f = serde_json::json!(["EVENT", "sub-k0-hydrate", ev]).to_string();
                            let _ = ws.send(WsMessage::Text(f.into())).await;
                        }
                        let eose = serde_json::json!(["EOSE", "sub-k0-hydrate"]).to_string();
                        let _ = ws.send(WsMessage::Text(eose.into())).await;
                    }
                }
            }
        });

        let mut client = PublicInternationalRelayClient::connect_loopback(
            &format!("ws://127.0.0.1:{}", addr.port()),
            "wss://purplepag.es",
            Duration::from_secs(5),
            "t-k0-conn",
        )
        .await
        .unwrap();
        let fetched = client
            .fetch_author_kind0_until_eose(&author_pk, Duration::from_secs(5), "t-k0-fetch")
            .await
            .unwrap()
            .expect("expected newest kind:0 event");
        assert_eq!(fetched.id, ev_new.id);
        assert_eq!(fetched.created_at, 1_750_000_200);
        client.close().await;
        let _ = srv.await;

        // Invalid hex64 rejected fail-closed before sending any REQ
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener2.accept().await {
                let _ = tokio_tungstenite::accept_async(tcp).await;
            }
        });
        let mut client2 = PublicInternationalRelayClient::connect_loopback(
            &format!("ws://127.0.0.1:{}", addr2.port()),
            "wss://purplepag.es",
            Duration::from_secs(5),
            "t-k0-conn2",
        )
        .await
        .unwrap();
        assert_eq!(
            client2
                .fetch_author_kind0_until_eose("not-a-hex64", Duration::from_secs(2), "t-k0-bad")
                .await
                .unwrap_err()
                .code,
            ErrorCode::ProfileMetadataInvalid
        );
        client2.close().await;
        srv2.abort();

        // CR-SD-NB02: Same-timestamp replaceable kind:0 MUST select the lowest lexical event id (NIP-01)
        let ev_tie_a = author_vault
            .sign_nostr_event(
                1_750_000_500,
                0,
                vec![],
                serde_json::json!({"display_name": "Tie A"}).to_string(),
                "t-k0-tie-a",
            )
            .unwrap();
        let ev_tie_b = author_vault
            .sign_nostr_event(
                1_750_000_500,
                0,
                vec![],
                serde_json::json!({"display_name": "Tie B"}).to_string(),
                "t-k0-tie-b",
            )
            .unwrap();
        let (expected_low, other_high) = if ev_tie_a.id < ev_tie_b.id {
            (ev_tie_a, ev_tie_b)
        } else {
            (ev_tie_b, ev_tie_a)
        };
        let listener3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let high_s = other_high.clone();
        let low_s = expected_low.clone();
        let srv3 = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener3.accept().await {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                    if let Some(Ok(WsMessage::Text(_))) = ws.next().await {
                        // Send higher id first, then lower id, AND test reverse on another pass
                        for ev in [&high_s, &low_s] {
                            let f = serde_json::json!(["EVENT", "sub-k0-hydrate", ev]).to_string();
                            let _ = ws.send(WsMessage::Text(f.into())).await;
                        }
                        let eose = serde_json::json!(["EOSE", "sub-k0-hydrate"]).to_string();
                        let _ = ws.send(WsMessage::Text(eose.into())).await;
                    }
                }
            }
        });
        let mut client3 = PublicInternationalRelayClient::connect_loopback(
            &format!("ws://127.0.0.1:{}", addr3.port()),
            "wss://purplepag.es",
            Duration::from_secs(5),
            "t-k0-conn3",
        )
        .await
        .unwrap();
        let fetched_tie = client3
            .fetch_author_kind0_until_eose(&author_pk, Duration::from_secs(5), "t-k0-tie")
            .await
            .unwrap()
            .expect("expected tie-broken kind:0");
        assert_eq!(
            fetched_tie.id, expected_low.id,
            "NIP-01 same-timestamp replaceable tie-breaker must choose lowest lexical id"
        );
        client3.close().await;
        let _ = srv3.await;
    }

    #[tokio::test]
    async fn sec_d_10_publish_local_event_classifies_closed_acl_vs_membership_revocation() {
        let rng = SeededDeterministicRng::new(9210);
        let vault = SeparatedKeyVault::generate_new(&rng, "123456", "t-secd10-v").unwrap();
        let local_ev = vault
            .sign_nostr_event(
                1_750_000_600,
                1,
                vec![vec!["-".to_string()]],
                "hello".to_string(),
                "t-secd10-ev",
            )
            .unwrap();

        for (closed_reason, expected_code) in [
            (
                "restricted: RELAY_CHANNEL_ACL_DENIED: channel write denied",
                ErrorCode::RelayChannelAclDenied,
            ),
            (
                "restricted: RELAY_MEMBERSHIP_DENIED: member revoked",
                ErrorCode::RelayMembershipDenied,
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let reason_owned = closed_reason.to_string();
            let srv = tokio::spawn(async move {
                if let Ok((tcp, _)) = listener.accept().await {
                    if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                        // 1. Send NIP-42 AUTH challenge (>= 16 chars)
                        let _ = ws
                            .send(WsMessage::Text(
                                serde_json::json!(["AUTH", "chal-secd10-1234567890"]).to_string().into(),
                            ))
                            .await;
                        // 2. Accept AUTH event
                        if let Some(Ok(WsMessage::Text(auth_txt))) = ws.next().await {
                            let val: Value = serde_json::from_str(&auth_txt).unwrap();
                            let auth_id = val[1]["id"].as_str().unwrap().to_string();
                            let _ = ws
                                .send(WsMessage::Text(
                                    serde_json::json!(["OK", auth_id, true, ""]).to_string().into(),
                                ))
                                .await;
                        }
                        // 3. Read EVENT frame and reply with CLOSED
                        if let Some(Ok(WsMessage::Text(_))) = ws.next().await {
                            let _ = ws
                                .send(WsMessage::Text(
                                    serde_json::json!(["CLOSED", "pub", reason_owned])
                                        .to_string()
                                        .into(),
                                ))
                                .await;
                        }
                    }
                }
            });

            let mut client = CommunityRelayClient::connect_and_authenticate_loopback(
                &format!("ws://127.0.0.1:{}", addr.port()),
                "wss://relay.secd10.example",
                &vault,
                1_750_000_600,
                Duration::from_secs(5),
                "t-secd10-conn",
            )
            .await
            .unwrap();
            let err = client
                .publish_local_event(&local_ev, Duration::from_secs(5), "t-secd10-pub")
                .await
                .unwrap_err();
            assert_eq!(err.code, expected_code);
            let _ = srv.await;
        }
    }

    #[cfg(not(feature = "live-relay-tls"))]
    #[tokio::test]
    async fn sec_p5s3_spec_03_default_build_fails_closed_on_wss_without_dialing() {
        use core_ports::ClockPort;

        assert!(!is_live_relay_tls_enabled());
        let rng = SeededDeterministicRng::new(901);
        let clock = VirtualClock::new(1_700_200_000);
        let vault = SeparatedKeyVault::generate_new(&rng, "123456", "t-no-tls-v").unwrap();

        let err = CommunityRelayClient::connect_and_authenticate(
            "wss://relay.test.example",
            &vault,
            clock.now_unix(),
            Duration::from_secs(5),
            "t-no-tls-dial",
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.code, ErrorCode::RelayUnreachable);
        assert_eq!(
            err.safe_detail.as_deref(),
            Some("live-relay-tls feature not enabled")
        );
    }

    #[cfg(feature = "live-relay-tls")]
    mod live_relay_tls_tests {
        use super::*;
        use core_ports::ClockPort;
        use core_protocol_engine::nip42::RelayBootConfig;
        use core_types::{CommunityRole, DirectoryCard7Fields};
        use relay_server::{
            startup_preflight::RelayServerConfig,
            ws_transport::{build_router, init_sqlite_pool, RelayAppState},
        };
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        fn make_server_acceptor(leaf: &test_der_pki::EphemeralLeaf) -> tokio_rustls::TlsAcceptor {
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

        async fn spawn_tls_proxy(
            acceptor: tokio_rustls::TlsAcceptor,
            backend_addr: std::net::SocketAddr,
            observed_sni: Arc<Mutex<Vec<Option<String>>>>,
            handshake_ok_count: Arc<AtomicUsize>,
        ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tls_addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                while let Ok((client_tcp, _)) = listener.accept().await {
                    let acc = acceptor.clone();
                    let sni_log = observed_sni.clone();
                    let ok_cnt = handshake_ok_count.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls_stream) = acc.accept(client_tcp).await {
                            let sni = tls_stream.get_ref().1.server_name().map(str::to_string);
                            assert_eq!(
                                tls_stream.get_ref().1.protocol_version(),
                                Some(rustls::ProtocolVersion::TLSv1_3)
                            );
                            sni_log.lock().unwrap().push(sni);
                            ok_cnt.fetch_add(1, Ordering::SeqCst);
                            if let Ok(mut backend) = TcpStream::connect(backend_addr).await {
                                let _ =
                                    tokio::io::copy_bidirectional(&mut tls_stream, &mut backend)
                                        .await;
                            }
                        }
                    });
                }
            });
            (tls_addr, task)
        }

        #[tokio::test]
        async fn live_relay_tls_end_to_end_tls13_nip42_event_req_and_revocation_closed() {
            assert!(is_live_relay_tls_enabled());
            // Verify production Mozilla webpki-roots TLS config initializes cleanly.
            let _prod_cfg = build_relay_rustls_config("t-prod-cfg").unwrap();

            let rng = Arc::new(SeededDeterministicRng::new(991));
            let clock = Arc::new(VirtualClock::new(1_700_300_000));
            let owner =
                SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-tls-own").unwrap();
            let mother =
                SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-tls-mom").unwrap();

            let canonical_wss = "wss://other.test.example";
            let cfg = RelayServerConfig {
                community_slug: "tls-offline-community".to_string(),
                boot: RelayBootConfig {
                    require_relay_membership: true,
                    nip42_enforce_read: true,
                    nip42_enforce_write: true,
                    reject_legacy_nip04: true,
                    canonical_wss_url: canonical_wss.to_string(),
                    rate_limiter_enabled: true,
                    owner_pubkey_hex64: owner.nostr_pubkey_hex64().to_string(),
                },
                blossom_url: "https://media.relay.test.example".to_string(),
                max_connections_per_pubkey: 5,
                events_per_minute_per_pubkey: 60,
                pre_auth_timeout_secs: 15,
                enforce_blossom_host_header: false,
                allow_shop_manager_in_merchants: true,
                directory_card: DirectoryCard7Fields {
                    name: "Offline TLS Community".to_string(),
                    welcome_summary: "Deterministic loopback TLS 1.3 relay verification.".to_string(),
                    approx_member_count: 10,
                    verified_merchant_count: 2,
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
            let state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-tls-boot")
                .await
                .unwrap();
            state
                .upsert_member(
                    mother.nostr_pubkey_hex64(),
                    &[CommunityRole::ProgramMember],
                    &[],
                    false,
                    "t-tls-admit",
                )
                .await
                .unwrap();

            let app = build_router(state.clone());
            let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend_addr = backend_listener.local_addr().unwrap();
            let backend_task = tokio::spawn(async move {
                let _ = axum::serve(backend_listener, app).await;
            });

            let ca = test_der_pki::EphemeralCa::generate("PCA Relay Offline CA", 0x61);
            let leaf = ca.issue_server_leaf(
                "relay.test.example",
                2,
                0x62,
                "200101000000Z",
                "491231235959Z",
            );
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(ca.cert_der.clone())).unwrap();

            let observed_sni: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
            let handshake_ok = Arc::new(AtomicUsize::new(0));
            let (tls_addr, proxy_task) = spawn_tls_proxy(
                make_server_acceptor(&leaf),
                backend_addr,
                observed_sni.clone(),
                handshake_ok.clone(),
            )
            .await;

            let now = clock.now_unix();
            let timeout = Duration::from_secs(5);

            // Verify strict NIP-42 URL binding: dialing `wss://relay.test.example` against a relay booted with
            // `canonical_wss_url = "wss://other.test.example"` fails closed.
            let mut owner_client = CommunityRelayClient::connect_and_authenticate_tls_with_connector(
                tls_addr,
                "wss://relay.test.example",
                roots.clone(),
                |conn_url, decl_url, ch| {
                    owner.sign_nip42_auth_with_trace(conn_url, decl_url, ch, now, "t-tls-own-sign")
                },
                timeout,
                "t-tls-own-ws",
            )
            .await;
            assert!(owner_client.is_err());

            // Boot a second relay whose `canonical_wss_url` matches the bare origin `wss://relay.test.example`.
            let canonical_ws_path = "wss://relay.test.example";
            let cfg2 = RelayServerConfig {
                community_slug: "tls-offline-community-2".to_string(),
                boot: RelayBootConfig {
                    require_relay_membership: true,
                    nip42_enforce_read: true,
                    nip42_enforce_write: true,
                    reject_legacy_nip04: true,
                    canonical_wss_url: canonical_ws_path.to_string(),
                    rate_limiter_enabled: true,
                    owner_pubkey_hex64: owner.nostr_pubkey_hex64().to_string(),
                },
                blossom_url: "https://media.relay.test.example".to_string(),
                max_connections_per_pubkey: 5,
                events_per_minute_per_pubkey: 60,
                pre_auth_timeout_secs: 15,
                enforce_blossom_host_header: false,
                allow_shop_manager_in_merchants: true,
                directory_card: DirectoryCard7Fields {
                    name: "Offline TLS Community".to_string(),
                    welcome_summary: "Deterministic loopback TLS 1.3 relay verification.".to_string(),
                    approx_member_count: 10,
                    verified_merchant_count: 2,
                    supported_languages: vec!["en".to_string()],
                    local_currency: "KES".to_string(),
                    public_classroom_preview_refs: vec![],
                },
                lnurl_profile: None,
                lnurl_min_sendable_msats: 1_000,
                lnurl_max_sendable_msats: 10_000_000_000,
                platform_lnurl_nostr_pubkey: None,
            };
            let pool2 = init_sqlite_pool("sqlite::memory:").await.unwrap();
            let state2 =
                RelayAppState::try_new(pool2, cfg2, clock.clone(), rng.clone(), "t-tls-boot2")
                    .await
                    .unwrap();
            state2
                .upsert_member(
                    mother.nostr_pubkey_hex64(),
                    &[CommunityRole::ProgramMember],
                    &[],
                    false,
                    "t-tls-admit2",
                )
                .await
                .unwrap();
            let app2 = build_router(state2.clone());
            let backend_listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend_addr2 = backend_listener2.local_addr().unwrap();
            let backend_task2 = tokio::spawn(async move {
                let _ = axum::serve(backend_listener2, app2).await;
            });
            let (tls_addr2, proxy_task2) = spawn_tls_proxy(
                make_server_acceptor(&leaf),
                backend_addr2,
                observed_sni.clone(),
                handshake_ok.clone(),
            )
            .await;

            owner_client = CommunityRelayClient::connect_and_authenticate_tls_with_connector(
                tls_addr2,
                canonical_ws_path,
                roots.clone(),
                |conn_url, decl_url, ch| {
                    owner.sign_nip42_auth_with_trace(conn_url, decl_url, ch, now, "t-tls-own-sign")
                },
                timeout,
                "t-tls-own-ok",
            )
            .await;
            let mut owner_client = owner_client.unwrap();

            let mut mother_client = CommunityRelayClient::connect_and_authenticate_tls_with_connector(
                tls_addr2,
                canonical_ws_path,
                roots,
                |conn_url, decl_url, ch| {
                    mother.sign_nip42_auth_with_trace(conn_url, decl_url, ch, now, "t-tls-mom-sign")
                },
                timeout,
                "t-tls-mom-ok",
            )
            .await
            .unwrap();

            // Subscribe -> publish NIP-70 event -> fetch via REQ/EOSE -> live CLOSED on revocation!
            mother_client
                .subscribe_channel("sub-tls", "program-mothers", Some(&[1]), timeout, "t-sub")
                .await
                .unwrap();
            assert_eq!(
                mother_client.next_frame(timeout, "t-eose").await.unwrap(),
                RelayInboundFrame::Eose {
                    sub_id: "sub-tls".to_string(),
                }
            );

            let note = owner
                .sign_nostr_event(
                    now,
                    1,
                    vec![
                        vec!["-".to_string()],
                        vec!["h".to_string(), "program-mothers".to_string()],
                    ],
                    "TLS 1.3 NIP-70 community update".to_string(),
                    "t-tls-note",
                )
                .unwrap();
            let (accepted, _) = owner_client
                .publish_local_event(&note, timeout, "t-tls-pub")
                .await
                .unwrap();
            assert!(accepted);

            match mother_client.next_frame(timeout, "t-tls-live").await.unwrap() {
                RelayInboundFrame::Event { sub_id, event } => {
                    assert_eq!(sub_id, "sub-tls");
                    assert_eq!(event.id, note.id);
                }
                other => panic!("expected live EVENT over TLS 1.3, got {other:?}"),
            }

            let fetched = owner_client
                .fetch_events_until_eose(
                    "sub-backfill",
                    serde_json::json!({ "#h": ["program-mothers"], "kinds": [1] }),
                    timeout,
                    "t-tls-req",
                )
                .await
                .unwrap();
            assert_eq!(fetched.len(), 1);
            assert_eq!(fetched[0].id, note.id);

            let closed_cnt = state2
                .revoke_member_access_live(
                    mother.nostr_pubkey_hex64(),
                    &[CommunityRole::Neighbor],
                    &[],
                    false,
                    Some("program-mothers"),
                    "t-tls-revoke",
                )
                .await
                .unwrap();
            assert_eq!(closed_cnt, 1);
            match mother_client.next_frame(timeout, "t-tls-closed").await.unwrap() {
                RelayInboundFrame::Closed { sub_id, reason } => {
                    assert_eq!(sub_id, "sub-tls");
                    assert!(reason.contains(ErrorCode::RelayChannelAclDenied.as_str()));
                }
                other => panic!("expected CLOSED after live revocation, got {other:?}"),
            }

            let snis = observed_sni.lock().unwrap().clone();
            assert!(snis.len() >= 2);
            assert!(snis.iter().all(|s| s.as_deref() == Some("relay.test.example")));

            owner_client.close().await;
            mother_client.close().await;
            proxy_task.abort();
            proxy_task2.abort();
            backend_task.abort();
            backend_task2.abort();
        }

        #[tokio::test]
        async fn live_relay_tls_rejects_wrong_san_untrusted_ca_expired_cert_302_redirect_and_slowloris() {
            let rng = SeededDeterministicRng::new(992);
            let clock = VirtualClock::new(1_700_300_000);
            let vault = SeparatedKeyVault::generate_new(&rng, "123456", "t-neg-v").unwrap();
            let now = clock.now_unix();

            let ca_a = test_der_pki::EphemeralCa::generate("PCA Relay CA Alpha", 0x71);
            let ca_b = test_der_pki::EphemeralCa::generate("PCA Relay CA Beta", 0x72);
            let valid_leaf = ca_a.issue_server_leaf(
                "relay.test.example",
                2,
                0x73,
                "200101000000Z",
                "491231235959Z",
            );
            let expired_leaf = ca_a.issue_server_leaf(
                "relay.test.example",
                3,
                0x74,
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
            let roots_webpki = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };

            // TLS acceptor that records if any client ever completes TLS handshake
            let tls_ok_count = Arc::new(AtomicUsize::new(0));
            let dummy_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dummy_addr = dummy_backend.local_addr().unwrap();
            let (valid_tls_addr, valid_task) = spawn_tls_proxy(
                make_server_acceptor(&valid_leaf),
                dummy_addr,
                Arc::new(Mutex::new(Vec::new())),
                tls_ok_count.clone(),
            )
            .await;

            let signer_called = Arc::new(AtomicUsize::new(0));
            let sc1 = signer_called.clone();
            // 1. Wrong SAN hostname -> rejected fail-closed during TLS handshake (0 AUTH frames!)
            let err_san = CommunityRelayClient::connect_and_authenticate_tls_with_connector(
                valid_tls_addr,
                "wss://spoof.test.example",
                roots_a.clone(),
                move |c, d, ch| {
                    sc1.fetch_add(1, Ordering::SeqCst);
                    vault.sign_nip42_auth_with_trace(c, d, ch, now, "t-san")
                },
                Duration::from_secs(3),
                "t-neg-san",
            )
            .await
            .err()
            .unwrap();
            assert_eq!(err_san.code, ErrorCode::RelayUnreachable);
            assert_eq!(
                err_san.safe_detail.as_deref(),
                Some("relay tls or websocket handshake failed")
            );
            assert_eq!(signer_called.load(Ordering::SeqCst), 0);

            // 2. Untrusted CA (wrong CA-B AND production Mozilla webpki-roots) -> rejected fail-closed!
            let vault2 = SeparatedKeyVault::generate_new(&rng, "123456", "t-neg-v2").unwrap();
            for bad_roots in [roots_b, roots_webpki] {
                let err_ca = CommunityRelayClient::connect_and_authenticate_tls_with_connector(
                    valid_tls_addr,
                    "wss://relay.test.example",
                    bad_roots,
                    |c, d, ch| vault2.sign_nip42_auth_with_trace(c, d, ch, now, "t-ca"),
                    Duration::from_secs(3),
                    "t-neg-ca",
                )
                .await
                .err()
                .unwrap();
                assert_eq!(err_ca.code, ErrorCode::RelayUnreachable);
                assert_eq!(
                    err_ca.safe_detail.as_deref(),
                    Some("relay tls or websocket handshake failed")
                );
            }
            assert_eq!(tls_ok_count.load(Ordering::SeqCst), 0);

            // 3. Expired certificate (notAfter 2021) -> rejected fail-closed!
            let (expired_tls_addr, expired_task) = spawn_tls_proxy(
                make_server_acceptor(&expired_leaf),
                dummy_addr,
                Arc::new(Mutex::new(Vec::new())),
                Arc::new(AtomicUsize::new(0)),
            )
            .await;
            let err_exp = CommunityRelayClient::connect_and_authenticate_tls_with_connector(
                expired_tls_addr,
                "wss://relay.test.example",
                roots_a.clone(),
                |c, d, ch| vault2.sign_nip42_auth_with_trace(c, d, ch, now, "t-exp"),
                Duration::from_secs(3),
                "t-neg-exp",
            )
            .await
            .err()
            .unwrap();
            assert_eq!(err_exp.code, ErrorCode::RelayUnreachable);
            assert_eq!(
                err_exp.safe_detail.as_deref(),
                Some("relay tls or websocket handshake failed")
            );

            // 4. SEC-P5S3-SPEC-02: Non-101 HTTP 302 Found redirect over TLS fails closed (0 redirects, 0 raw error echo!)
            let redir_accepts = Arc::new(AtomicUsize::new(0));
            let redir_cnt = redir_accepts.clone();
            let redir_acceptor = make_server_acceptor(&valid_leaf);
            let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let redir_addr = redir_listener.local_addr().unwrap();
            let redir_task = tokio::spawn(async move {
                while let Ok((tcp, _)) = redir_listener.accept().await {
                    redir_cnt.fetch_add(1, Ordering::SeqCst);
                    let acc = redir_acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acc.accept(tcp).await {
                            let mut buf = [0u8; 1024];
                            let _ = tls.read(&mut buf).await;
                            let _ = tls
                                .write_all(
                                    b"HTTP/1.1 302 Found\r\nLocation: wss://127.0.0.1/internal-secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = tls.shutdown().await;
                        }
                    });
                }
            });
            let err_302 = CommunityRelayClient::connect_and_authenticate_tls_with_connector(
                redir_addr,
                "wss://relay.test.example",
                roots_a.clone(),
                |c, d, ch| vault2.sign_nip42_auth_with_trace(c, d, ch, now, "t-302"),
                Duration::from_secs(3),
                "t-neg-302",
            )
            .await
            .err()
            .unwrap();
            assert_eq!(err_302.code, ErrorCode::RelayUnreachable);
            assert_eq!(
                err_302.safe_detail.as_deref(),
                Some("relay tls or websocket handshake failed")
            );
            assert!(!err_302
                .safe_detail
                .as_deref()
                .unwrap_or("")
                .contains("internal-secret"));
            assert_eq!(redir_accepts.load(Ordering::SeqCst), 1);

            // 5a. SEC-P5S3-SPEC-02: Slowloris TCP listener (accepts socket, sends 0 bytes) hits bounded deadline!
            let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let slow_addr = slow_listener.local_addr().unwrap();
            let slow_task = tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((tcp, _)) = slow_listener.accept().await {
                    held.push(tcp);
                }
            });
            let started = tokio::time::Instant::now();
            let err_slow = CommunityRelayClient::connect_and_authenticate_tls_with_connector(
                slow_addr,
                "wss://relay.test.example",
                roots_a.clone(),
                |c, d, ch| vault2.sign_nip42_auth_with_trace(c, d, ch, now, "t-slow"),
                Duration::from_millis(120),
                "t-neg-slow",
            )
            .await
            .err()
            .unwrap();
            let elapsed = started.elapsed();
            assert_eq!(err_slow.code, ErrorCode::RelayUnreachable);
            assert_eq!(
                err_slow.safe_detail.as_deref(),
                Some("relay connection or authentication timed out")
            );
            assert!(
                elapsed < Duration::from_secs(2),
                "slowloris connect must abort within single bounded deadline, took {elapsed:?}"
            );

            // 5b. QA-P5S3A-02: Post-TLS + HTTP 101 WebSocket upgrade stall BEFORE NIP-42 AUTH challenge
            //     must ALSO abort within the single end-to-end deadline (no 4x io_timeout amplification).
            let post_upgrade_acceptor = make_server_acceptor(&valid_leaf);
            let post_upgrade_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let post_upgrade_addr = post_upgrade_listener.local_addr().unwrap();
            let post_upgrade_upgraded = Arc::new(AtomicUsize::new(0));
            let post_upgrade_cnt = post_upgrade_upgraded.clone();
            let post_upgrade_task = tokio::spawn(async move {
                let mut held_ws = Vec::new();
                while let Ok((tcp, _)) = post_upgrade_listener.accept().await {
                    let acc = post_upgrade_acceptor.clone();
                    if let Ok(tls) = acc.accept(tcp).await {
                        if let Ok(ws) = tokio_tungstenite::accept_async(tls).await {
                            post_upgrade_cnt.fetch_add(1, Ordering::SeqCst);
                            // Deliberately stall without sending NIP-42 ["AUTH", challenge] frame.
                            held_ws.push(ws);
                        }
                    }
                }
            });
            let started_post = tokio::time::Instant::now();
            let err_post_stall = CommunityRelayClient::connect_and_authenticate_tls_with_connector(
                post_upgrade_addr,
                "wss://relay.test.example",
                roots_a,
                |c, d, ch| vault2.sign_nip42_auth_with_trace(c, d, ch, now, "t-post-stall"),
                Duration::from_millis(150),
                "t-neg-post-stall",
            )
            .await
            .err()
            .unwrap();
            let elapsed_post = started_post.elapsed();
            assert_eq!(post_upgrade_upgraded.load(Ordering::SeqCst), 1);
            assert_eq!(err_post_stall.code, ErrorCode::RelayUnreachable);
            assert_eq!(
                err_post_stall.safe_detail.as_deref(),
                Some("relay connection or authentication timed out")
            );
            assert!(
                elapsed_post < Duration::from_secs(2),
                "post-upgrade AUTH stall must abort within single bounded deadline, took {elapsed_post:?}"
            );

            valid_task.abort();
            expired_task.abort();
            redir_task.abort();
            slow_task.abort();
            post_upgrade_task.abort();
            drop(dummy_backend);
        }
    }
}
