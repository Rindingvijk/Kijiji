//! Canonical `NIP-42` Authentication & Replay Defense (`PHASE_2_INTEGRATION_CONTRACTS.md` §0.2.2, `NEG-02`).
//!
//! Strictly evaluates timestamps via injected `ClockPort` (`clock_now_unix`) — NEVER `last_verified_relay_time_unix`
//! (`SEC-P3-05`), uses overflow-proof `abs_diff` (`SEC-P4S0-02`), and constant-time challenge compare (`SEC-P4S0-11`).

use core_types::{DomainError, ErrorCode, NostrEventEnvelope, NIP42_MAX_SKEW_SECONDS};
use subtle::ConstantTimeEq;

pub const KIND_NIP42_AUTH: u16 = 22242;

/// Canonicalize a relay `wss://` URL for exact comparison (rejects plaintext `ws://`).
pub fn canonicalize_wss_relay_url(raw: &str, trace_id: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !trimmed.starts_with("wss://") || trimmed.len() <= 6 {
        return Err(DomainError::new(
            ErrorCode::SignerRelayUrlMismatch,
            "core-protocol-engine::nip42",
            trace_id,
        )
        .with_detail("relay URL must use tls wss://"));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Client-side pre-signing guard: refuses to sign a `NIP-42` auth event if the requested
/// `relay` tag does not match the connected canonical `wss://` URL (`NEG-02`).
pub fn verify_client_nip42_relay_match(
    connected_relay_url: &str,
    declared_relay_url: &str,
    trace_id: &str,
) -> Result<(), DomainError> {
    let conn = canonicalize_wss_relay_url(connected_relay_url, trace_id)?;
    let decl = canonicalize_wss_relay_url(declared_relay_url, trace_id)?;
    if conn != decl {
        return Err(DomainError::new(
            ErrorCode::SignerRelayUrlMismatch,
            "core-protocol-engine::nip42",
            trace_id,
        )
        .with_detail("NIP-42 declared relay URL does not match active connection"));
    }
    Ok(())
}

/// Relay-side `NIP-42` `kind:22242` verification (`NIP42_MAX_SKEW_SECONDS = 300`, single-use challenge,
/// exact canonical `wss://` match, overflow-proof `abs_diff`, constant-time challenge comparison).
pub fn verify_nip42_auth_event(
    auth_event: &NostrEventEnvelope,
    expected_relay_url: &str,
    expected_challenge: &str,
    challenge_already_used: bool,
    clock_now_unix: i64,
    trace_id: &str,
) -> Result<(), DomainError> {
    if auth_event.kind != KIND_NIP42_AUTH || challenge_already_used {
        return Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            "core-protocol-engine::nip42",
            trace_id,
        )
        .with_detail("invalid NIP-42 kind or replayed session challenge"));
    }

    // SEC-P4S0-02: overflow-proof unsigned distance (immune to i64::MIN panic or release wrap!)
    let skew_u64 = auth_event.created_at.abs_diff(clock_now_unix);
    if skew_u64 > NIP42_MAX_SKEW_SECONDS as u64 {
        return Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            "core-protocol-engine::nip42",
            trace_id,
        )
        .with_detail("NIP-42 created_at exceeded ±300s skew window"));
    }

    let Some(event_challenge) = auth_event.first_tag_value("challenge") else {
        return Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            "core-protocol-engine::nip42",
            trace_id,
        )
        .with_detail("missing NIP-42 challenge tag"));
    };
    let challenge_matches = expected_challenge.len() >= 16
        && event_challenge.len() == expected_challenge.len()
        && bool::from(
            event_challenge
                .as_bytes()
                .ct_eq(expected_challenge.as_bytes()),
        );
    if !challenge_matches {
        return Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            "core-protocol-engine::nip42",
            trace_id,
        )
        .with_detail("NIP-42 challenge mismatch"));
    }

    let Some(event_relay) = auth_event.first_tag_value("relay") else {
        return Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            "core-protocol-engine::nip42",
            trace_id,
        )
        .with_detail("missing NIP-42 relay tag"));
    };

    let expected_norm = canonicalize_wss_relay_url(expected_relay_url, trace_id)?;
    let event_norm = canonicalize_wss_relay_url(event_relay, trace_id).map_err(|_| {
        DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            "core-protocol-engine::nip42",
            trace_id,
        )
    })?;
    if event_norm != expected_norm {
        return Err(DomainError::new(
            ErrorCode::RelayAuthChallengeFailed,
            "core-protocol-engine::nip42",
            trace_id,
        )
        .with_detail("NIP-42 relay URL mismatch"));
    }

    Ok(())
}

/// 7-Point Fail-Closed Relay Boot Preflight configuration (`ADR-0004` §4.1 & `NEG-02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayBootConfig {
    pub require_relay_membership: bool,
    pub nip42_enforce_read: bool,
    pub nip42_enforce_write: bool,
    pub reject_legacy_nip04: bool,
    pub canonical_wss_url: String,
    pub rate_limiter_enabled: bool,
    pub owner_pubkey_hex64: String,
}

/// Validates all 7 mandatory fail-closed boot invariants before the relay may bind a port.
pub fn validate_relay_boot_preflight(
    cfg: &RelayBootConfig,
    trace_id: &str,
) -> Result<(), DomainError> {
    let valid_owner = cfg.owner_pubkey_hex64.len() == 64
        && cfg
            .owner_pubkey_hex64
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let valid_url = canonicalize_wss_relay_url(&cfg.canonical_wss_url, trace_id).is_ok();

    if !(cfg.require_relay_membership
        && cfg.nip42_enforce_read
        && cfg.nip42_enforce_write
        && cfg.reject_legacy_nip04
        && cfg.rate_limiter_enabled
        && valid_url
        && valid_owner)
    {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "core-protocol-engine::nip42",
            trace_id,
        )
        .with_detail("7-point fail-closed boot preflight failed"));
    }

    Ok(())
}
