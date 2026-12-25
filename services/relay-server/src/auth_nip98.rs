//! Tier-1 Shared `NIP-98` (`kind:27235`) / `BUD-11` Auth Verifier & Bounded Replay Cache
//! (`services/relay-server/src/auth_nip98.rs`, `ADR-0006` §4.3 #2, `CR-ADR6-04`).
//!
//! Extracted to Tier-1 so BOTH Tier-1 `admin_api` and Tier-2 `ws_transport` / `map_merchants`
//! share one audited `kind:27235` envelope + BIP-340 Schnorr signature verifier and bounded
//! `120 s` replay cache with zero Tier-1 -> Tier-2 dependency inversion!

use axum::{
    http::{header, HeaderMap, StatusCode},
    Json,
};
use core_custody::verify_nostr_event_signature;
use core_types::{ErrorCode, NostrEventEnvelope};
use serde_json::Value;
use std::collections::{HashSet, VecDeque};

/// Single-use `NIP-98`/`BUD-11` auth event replay TTL (`120 s`, covers `±60 s` clock skew window).
pub const NIP98_AUTH_REPLAY_TTL_SECONDS: i64 = 120;
/// Hard pre-parse byte ceiling on `X-Nostr-Auth` / decoded `Authorization: Nostr` header (`4 KiB`).
pub const NIP98_MAX_AUTH_HEADER_BYTES: usize = 4 * 1024;
/// Maximum allowed clock skew (`±60 s`) on `kind:27235` `created_at`.
pub const NIP98_MAX_SKEW_SECONDS: u64 = 60;

/// Canonical JSON error tuple matching `ws_transport` and `admin_api` auth error format.
pub fn nip98_auth_err(status: StatusCode, code: ErrorCode) -> (StatusCode, Json<Value>) {
    (status, Json(serde_json::json!({ "error": code.as_str() })))
}

/// O(1)-amortized bounded FIFO replay cache (`SEC-P4S1-01`, `SEC-P4S2-08`).
/// Prunes ONLY expired (`> 120 s`) entries from the front and fails CLOSED at `max_entries`
/// (never evicting unexpired single-use auth event IDs).
#[derive(Debug)]
pub struct Nip98ReplayCache {
    order: VecDeque<(i64, String)>,
    seen: HashSet<String>,
    max_entries: usize,
    ttl_seconds: i64,
}

impl Nip98ReplayCache {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            order: VecDeque::new(),
            seen: HashSet::new(),
            max_entries: max_entries.max(1),
            ttl_seconds: NIP98_AUTH_REPLAY_TTL_SECONDS,
        }
    }

    /// Prunes expired entries and attempts to record `event_id` atomically.
    /// Returns `false` if `event_id` was already seen OR if the cache is saturated with unexpired entries.
    pub fn try_record(&mut self, event_id: &str, now_unix: i64) -> bool {
        while let Some((seen_at, _)) = self.order.front() {
            if now_unix.saturating_sub(*seen_at) > self.ttl_seconds {
                if let Some((_, expired_id)) = self.order.pop_front() {
                    self.seen.remove(&expired_id);
                }
            } else {
                break;
            }
        }
        if self.seen.contains(event_id) || self.seen.len() >= self.max_entries {
            return false;
        }
        let owned = event_id.to_string();
        self.seen.insert(owned.clone());
        self.order.push_back((now_unix, owned));
        true
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Strict RFC 4648 standard Base64 decoder (`0` external crates) for standard NIP-98
/// `Authorization: Nostr <base64>` headers. Rejects non-canonical padding, whitespace, or invalid chars.
#[must_use]
pub fn decode_base64_standard_strict(input: &str, max_decoded_bytes: usize) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    let max_encoded = max_decoded_bytes.div_ceil(3).saturating_mul(4);
    if bytes.len() > max_encoded {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let total_chunks = bytes.len() / 4;
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == total_chunks;
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (b & 0x0F) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            let c = val(chunk[2])?;
            if (c & 0x03) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
        if out.len() > max_decoded_bytes {
            return None;
        }
    }
    Some(out)
}

/// Extracts bounded NIP-98 raw JSON from either `X-Nostr-Auth: <json>` or standard NIP-98
/// `Authorization: Nostr <base64(json)>`, rejecting duplicate or conflicting auth headers
/// fail-closed (`SEC-D-07`).
#[must_use]
pub fn extract_nip98_raw_json_header(headers: &HeaderMap) -> Option<String> {
    let mut x_iter = headers.get_all("x-nostr-auth").iter();
    let x_hdr = match (x_iter.next(), x_iter.next()) {
        (Some(_), Some(_)) => return None,
        (Some(v), None) => {
            let s = v.to_str().ok()?;
            if s.len() > NIP98_MAX_AUTH_HEADER_BYTES {
                return None;
            }
            Some(s.to_string())
        }
        (None, _) => None,
    };
    let mut auth_iter = headers.get_all(header::AUTHORIZATION).iter();
    let auth_hdr = match (auth_iter.next(), auth_iter.next()) {
        (Some(_), Some(_)) => return None,
        (Some(v), None) => {
            let s = v.to_str().ok()?;
            let b64 = s.strip_prefix("Nostr ")?;
            let decoded = decode_base64_standard_strict(b64, NIP98_MAX_AUTH_HEADER_BYTES)?;
            let utf8 = String::from_utf8(decoded).ok()?;
            Some(utf8)
        }
        (None, _) => None,
    };
    match (x_hdr, auth_hdr) {
        (Some(x), Some(a)) if x == a => Some(x),
        (Some(_), Some(_)) => None,
        (Some(x), None) => Some(x),
        (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

/// Shared NIP-98 (`kind:27235`) / BUD-11 envelope & BIP-340 Schnorr signature verifier
/// (`ARCH-M2S2B-001` §2.1, `SEC-M22B-SPEC-04`, `ADR-0006` §4.3):
/// 1. Pre-parse `raw_hdr.len() <= 4_096` cap before `serde_json::from_str`
///    (accepts `X-Nostr-Auth: <json>` and/or standard NIP-98 `Authorization: Nostr <base64>`)
/// 2. `kind == 27235` AND `content.is_empty()`
/// 3. `±60 s` clock skew via injected `clock_now_unix`
/// 4. Exact single `method` & single canonical `u` (`<expected_origin><expected_path>`)
/// 5. Exact optional body SHA-256 binding (`payload` or `x` tag returning caller `payload_mismatch_code`)
/// 6. Real BIP-340 Schnorr signature verification
pub fn verify_nip98_envelope_and_sig(
    headers: &HeaderMap,
    clock_now_unix: i64,
    expected_origin: &str,
    expected_method: &str,
    expected_path: &str,
    expected_body_sha256: Option<&str>,
    payload_mismatch_code: ErrorCode,
) -> Result<NostrEventEnvelope, (StatusCode, Json<Value>)> {
    let origins = [expected_origin];
    verify_nip98_envelope_for_allowed_origins(
        headers,
        clock_now_unix,
        &origins,
        expected_method,
        expected_path,
        expected_body_sha256,
        payload_mismatch_code,
    )
}

/// Variant of [`verify_nip98_envelope_and_sig`] allowing a small explicit set of pinned canonical
/// origins (e.g. primary `relay_https_origin` plus validated loopback dev or `.local`/`.onion`
/// admin origins per `ADR-0006` §12.1).
pub fn verify_nip98_envelope_for_allowed_origins(
    headers: &HeaderMap,
    clock_now_unix: i64,
    allowed_origins: &[&str],
    expected_method: &str,
    expected_path: &str,
    expected_body_sha256: Option<&str>,
    payload_mismatch_code: ErrorCode,
) -> Result<NostrEventEnvelope, (StatusCode, Json<Value>)> {
    let raw_hdr = extract_nip98_raw_json_header(headers)
        .ok_or_else(|| nip98_auth_err(StatusCode::UNAUTHORIZED, ErrorCode::RelayAuthChallengeFailed))?;
    let auth_ev: NostrEventEnvelope = serde_json::from_str(&raw_hdr)
        .map_err(|_| nip98_auth_err(StatusCode::UNAUTHORIZED, ErrorCode::RelayAuthChallengeFailed))?;

    if auth_ev.kind != 27235 || !auth_ev.content.is_empty() {
        return Err(nip98_auth_err(
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        ));
    }

    if auth_ev.created_at.abs_diff(clock_now_unix) > NIP98_MAX_SKEW_SECONDS {
        return Err(nip98_auth_err(
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        ));
    }

    let method_tags = auth_ev.tag_values("method");
    if method_tags.len() != 1 || method_tags[0] != expected_method {
        return Err(nip98_auth_err(
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        ));
    }

    // SEC-P4S1-01 & CR-P4S1-03: Exact canonical origin + path match (defeats cross-origin & `?` smuggling!)
    let u_tags = auth_ev.tag_values("u");
    if u_tags.len() != 1 {
        return Err(nip98_auth_err(
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        ));
    }
    let actual_u = u_tags[0].to_ascii_lowercase();
    let origin_matched = allowed_origins.iter().any(|origin| {
        let expected_full_url = format!(
            "{}{}",
            origin.trim_end_matches('/').to_ascii_lowercase(),
            expected_path
        );
        actual_u == expected_full_url
    });
    if !origin_matched {
        return Err(nip98_auth_err(
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        ));
    }

    // Bind body SHA-256 via `payload` (NIP-98) or `x` (BUD-11) tag (`SEC-P4S1-01`)
    if let Some(expected_sha) = expected_body_sha256 {
        let payload_tags = auth_ev.tag_values("payload");
        let x_tags = auth_ev.tag_values("x");
        let bound_sha = match (payload_tags.as_slice(), x_tags.as_slice()) {
            ([p], []) => *p,
            ([], [x]) => *x,
            ([p], [x]) if p == x => *p,
            _ => return Err(nip98_auth_err(StatusCode::UNAUTHORIZED, payload_mismatch_code)),
        };
        if bound_sha != expected_sha {
            return Err(nip98_auth_err(StatusCode::UNAUTHORIZED, payload_mismatch_code));
        }
    }

    verify_nostr_event_signature(&auth_ev, "nip98-auth-sig")
        .map_err(|_| nip98_auth_err(StatusCode::UNAUTHORIZED, ErrorCode::RelayAuthChallengeFailed))?;

    Ok(auth_ev)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn replay_cache_prunes_expired_and_fails_closed_when_saturated() {
        let mut cache = Nip98ReplayCache::new(2);
        assert!(cache.try_record("ev1", 1_000));
        assert!(!cache.try_record("ev1", 1_001));
        assert!(cache.try_record("ev2", 1_050));
        // Saturated with unexpired entries -> fails closed!
        assert!(!cache.try_record("ev3", 1_100));
        assert_eq!(cache.len(), 2);
        // Advance > 120s past ev1 -> ev1 expires, ev3 now accepted!
        assert!(cache.try_record("ev3", 1_121));
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn base64_strict_decoder_rejects_malformed_and_decodes_valid_json() {
        let decoded = decode_base64_standard_strict("eyJraW5kIjoyNzIzNX0=", 64).unwrap();
        assert_eq!(decoded, br#"{"kind":27235}"#);
        assert!(decode_base64_standard_strict("not-base64!", 64).is_none());
        assert!(decode_base64_standard_strict("abc", 64).is_none());
        assert!(decode_base64_standard_strict("", 64).is_none());
    }
}
