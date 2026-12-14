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

use core_custody::{verify_nostr_event_signature, SeparatedKeyVault};
use core_protocol_engine::{
    nip42::canonicalize_wss_relay_url, scope_firewall::validate_outbound_scope,
};
use core_types::{DomainError, ErrorCode, NostrEventEnvelope, RelayScope};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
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

/// Strictly extracts canonical `(bare_lowercase_host, port)` from a `wss://` relay URL (`SEC-P4S2-07`, `CR-P4S2-03`).
/// Rejects whitespace, control chars, `\`, `@`, non-`wss://` schemes, or non-numeric ports.
fn extract_canonical_wss_host_port(url: &str, trace_id: &str) -> Result<(String, u16), DomainError> {
    let trimmed = url.trim();
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "adapter-relay-sync::url",
            trace_id,
        )
        .with_detail("control chars, whitespace, or backslash forbidden in relay URL"));
    }
    let Some(rest) = trimmed
        .strip_prefix("wss://")
        .or_else(|| trimmed.strip_prefix("WSS://"))
    else {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "adapter-relay-sync::url",
            trace_id,
        )
        .with_detail("relay target must use wss://"));
    };
    let authority = match rest.find(['/', '?', '#']) {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "adapter-relay-sync::url",
            trace_id,
        )
        .with_detail("empty authority or embedded credentials forbidden"));
    }
    let (host_raw, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let parsed_port = p.parse::<u16>().map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "adapter-relay-sync::url",
                trace_id,
            )
            .with_detail("invalid numeric port in relay URL")
        })?;
        (h, parsed_port)
    } else {
        (authority, 443u16)
    };
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "adapter-relay-sync::url",
            trace_id,
        )
        .with_detail("relay host must be a valid FQDN"));
    }
    Ok((host, port))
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
    /// Production connector: accepts a SINGLE `wss://` `canonical_relay_url`, canonicalizes it,
    /// dials that exact origin with bounded frame caps, verifies `NIP-42` `AUTH` challenge,
    /// and confirms matching `OK` (`SEC-P4S2-01` / `NEG-02`).
    pub async fn connect_and_authenticate(
        canonical_relay_url: &str,
        vault: &SeparatedKeyVault,
        now_unix: i64,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        let canonical = canonicalize_wss_relay_url(canonical_relay_url, trace_id)?;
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
                .any(|b| b <= 0x20 || b == 0x7f || b == b'@')
        {
            return Err(DomainError::new(
                ErrorCode::SignerRelayUrlMismatch,
                "adapter-relay-sync::community_client",
                trace_id,
            )
            .with_detail("plaintext ws:// is strictly forbidden outside 127.0.0.1 / [::1] loopback"));
        }
        let canonical = canonicalize_wss_relay_url(canonical_relay_url, trace_id)?;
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
        let canonical = canonicalize_wss_relay_url(canonical_relay_url, trace_id)?;
        Self::connect_internal_with_signer(&canonical, &canonical, sign_nip42, io_timeout, trace_id)
            .await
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
                .any(|b| b <= 0x20 || b == 0x7f || b == b'@')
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
        let canonical = canonicalize_wss_relay_url(canonical_relay_url, trace_id)?;
        Self::connect_internal_with_signer(
            loopback_ws_url,
            &canonical,
            sign_nip42,
            io_timeout,
            trace_id,
        )
        .await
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
        let (ws, _) = tokio::time::timeout(
            io_timeout,
            connect_async_with_config(dial_url, Some(bounded_ws_config()), false),
        )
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
        })?;

        let mut client = Self {
            canonical_relay_url: canonical_relay_url.to_string(),
            ws,
        };

        let challenge = match client.next_frame(io_timeout, trace_id).await? {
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
        client.send_text(auth_frame, io_timeout, trace_id).await?;

        match client.next_frame(io_timeout, trace_id).await? {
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
        loop {
            let now_inst = tokio::time::Instant::now();
            if now_inst >= deadline {
                return Err(DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "adapter-relay-sync::community_client",
                    trace_id,
                ));
            }
            let raw = tokio::time::timeout_at(deadline, self.ws.next())
                .await
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::RelayUnreachable,
                        "adapter-relay-sync::community_client",
                        trace_id,
                    )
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
                    let _ = self.ws.send(WsMessage::Pong(payload)).await;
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

    /// Sends a custom NIP-01 `REQ` filter JSON object and drains all BIP-340-verified backfill
    /// `EVENT` frames until `EOSE` (failing closed with `RelayChannelAclDenied` on `CLOSED`).
    pub async fn fetch_events_until_eose(
        &mut self,
        sub_id: &str,
        filter: Value,
        io_timeout: Duration,
        trace_id: &str,
    ) -> Result<Vec<NostrEventEnvelope>, DomainError> {
        let deadline = tokio::time::Instant::now() + io_timeout;
        let req_frame = serde_json::json!(["REQ", sub_id, filter]).to_string();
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
                } if ev_sub == sub_id => events.push(*event),
                RelayInboundFrame::Eose { sub_id: eose_sub } if eose_sub == sub_id => {
                    let _ = self.close_subscription(sub_id, remaining, trace_id).await;
                    return Ok(events);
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
