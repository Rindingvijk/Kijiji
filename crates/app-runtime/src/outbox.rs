//! Tier-1 Encrypted Offline Outbox, Sync Watermarks & Inbound Event Firewall (`ARCH-M2S2-001` §1.2, §1.4).
//!
//! Persists strictly inside the M2.1 encrypted SQLite `"app_state"` namespace (`0` new migrations,
//! `0` plaintext on disk) under keys:
//! - `"outbox_queue_v1"` (`<= 128` signed publishable events partitioned by `(origin_scope, origin_relay_url)`)
//! - `"sync_cursors_v1"` (per-relay clamped `since` watermarks: `min(max_valid_created_at, clock.now_unix())`)
//! - `"public_relays_v1"` (configured International `NIP-65` public relay URLs, validated port-443 public FQDNs)
//!
//! Enforces `SEC-M22-05`, `SEC-M22-SPEC-05`, and `NEG-01`:
//! - Hard cap `MAX_OUTBOX_EVENTS = 128` (`ErrorCode::RelayRateLimited`).
//! - Idempotent dedup by `(event.id, origin_scope, origin_relay_url)`.
//! - Strict publishable kind allowlist (unconditionally bans `22242`, `27235`, `24242`, `4`, and all secret/auth kinds).
//! - Pre-flush re-verification of `origin_scope == target_scope`, `origin_relay_url == target_relay_url`,
//!   `validate_outbound_scope`, `PublicRelayGuard`, Zero-GPS, and BIP-340 signature.
//! - Inbound validation of kind allowlist, `NIP-70` symmetry, Zero-GPS, BIP-340 signature, `<= 256` tags,
//!   and future-skew drop (`created_at > clock.now_unix() + 600`).

use adapter_relay_sync::{
    extract_canonical_wss_host_port, PublicRelayGuard, MAX_INBOUND_EVENT_TAGS,
};
use core_custody::verify_nostr_event_signature;
use core_protocol_engine::{
    directory_and_gps::enforce_zero_gps_on_event, scope_firewall::validate_outbound_scope,
};
use core_types::{DomainError, ErrorCode, NostrEventEnvelope, RelayScope};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroize;

const MODULE_BOUNDARY: &str = "app-runtime::outbox";

/// Encrypted `"app_state"` key storing queued signed outbound Nostr events (`SEC-M22-05`).
pub const APP_STATE_KEY_OUTBOX_QUEUE: &str = "outbox_queue_v1";
/// Encrypted `"app_state"` key storing per-relay clamped sync cursors (`SEC-M22-SPEC-05`).
pub const APP_STATE_KEY_SYNC_CURSORS: &str = "sync_cursors_v1";
/// Encrypted `"app_state"` key storing configured International `NIP-65` public relays.
pub const APP_STATE_KEY_PUBLIC_RELAYS: &str = "public_relays_v1";

/// Maximum queued offline outbox events before fail-closed `RelayRateLimited` (`SEC-M22-05`).
pub const MAX_OUTBOX_EVENTS: usize = 128;
/// Maximum accepted future clock skew for inbound event timestamps & sync watermarks (`600 s`).
pub const MAX_SYNC_WATERMARK_FUTURE_SKEW_SECS: i64 = 600;
/// Hard LRU cap on feed events held in volatile session RAM (`SEC-M22-SPEC-05`).
pub const MAX_FEED_EVENTS_IN_RAM: usize = 500;
/// Maximum configured public International `NIP-65` relays.
pub const MAX_PUBLIC_RELAYS: usize = 8;

/// Strict allowlist of publishable & syncable Nostr event kinds per scope (`SEC-M22-05`, `SEC-M22-SPEC-05`).
/// Explicitly bans ephemeral/auth kinds (`22242`, `27235`, `24242`) and legacy `NIP-04` (`kind:4`) everywhere!
#[must_use]
pub const fn is_allowed_sync_or_outbox_kind(scope: RelayScope, kind: u16) -> bool {
    if matches!(kind, 4 | 22242 | 27235 | 24242) {
        return false;
    }
    match scope {
        RelayScope::LocalCommunity => matches!(
            kind,
            0 | 1
                | 3
                | 5
                | 6
                | 7
                | 9
                | 1059
                | 9735
                | 30004
                | 30023
                | 30078
                | 30402
                | 31922
                | 31923
                | 31925
        ),
        RelayScope::PublicInternational => matches!(kind, 0 | 1 | 3 | 5 | 6 | 7 | 9735),
    }
}

/// Returns `true` iff an inbound `RelayScope::PublicInternational` `kind:1` note contains
/// human-readable content (or an `https://` image post) rather than machine JSON, serialized
/// Nostr event fragments, legacy NIP-04 ciphertext, raw ecash/bolt11/hex/base64 dumps, or
/// replacement/control-character spam.
///
/// Strictly applied ONLY to `RelayScope::PublicInternational` `kind:1` — NEVER weakens or drops
/// `RelayScope::LocalCommunity` posts, and preserves all Unicode human scripts (Swahili, French,
/// Urdu, Arabic, CJK, emoji, etc.).
#[must_use]
pub fn is_readable_public_international_note(ev: &NostrEventEnvelope) -> bool {
    let trimmed = ev.content.trim();
    if trimmed.is_empty() {
        return event_has_https_image_tag(ev);
    }

    let mut total_chars: usize = 0;
    let mut replacement_chars: usize = 0;
    let mut junk_chars: usize = 0;
    for ch in trimmed.chars() {
        total_chars += 1;
        if ch == '\u{FFFD}' {
            replacement_chars += 1;
            if replacement_chars >= 3 {
                return false;
            }
        }
        let cp = ch as u32;
        let is_disallowed_control = ch.is_control() && !matches!(ch, '\n' | '\r' | '\t');
        let is_zero_width_or_bidi = matches!(
            ch,
            '\u{200B}'
                | '\u{200E}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        );
        let is_private_use = matches!(
            cp,
            0xE000..=0xF8FF | 0xF0000..=0xFFFFD | 0x100000..=0x10FFFD
        );
        if is_disallowed_control || is_zero_width_or_bidi || is_private_use {
            junk_chars += 1;
        }
    }
    if total_chars == 0 || junk_chars.saturating_mul(10) > total_chars.saturating_mul(3) {
        return false;
    }

    // Reject raw JSON objects or arrays
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && matches!(
            serde_json::from_str::<serde_json::Value>(trimmed),
            Ok(serde_json::Value::Object(_) | serde_json::Value::Array(_))
        )
    {
        return false;
    }

    // Reject raw serialized Nostr event JSON fragments
    let has_sig = contains_json_key(trimmed, "sig");
    let has_pubkey = contains_json_key(trimmed, "pubkey");
    let has_created_at = contains_json_key(trimmed, "created_at");
    let has_tags = contains_json_key(trimmed, "tags");
    let has_kind = contains_json_key(trimmed, "kind");
    if (has_sig && (has_pubkey || has_created_at))
        || (has_pubkey && has_created_at && has_tags && has_kind)
    {
        return false;
    }

    // Reject raw NIP-04 ciphertext (`<base64>?iv=<base64>`)
    if looks_like_nip04_ciphertext(trimmed) {
        return false;
    }

    let mut has_https_image_url = event_has_https_image_tag(ev);
    let mut saw_machine_dump = false;
    let mut readable_human_chars: usize = 0;

    for raw_token in trimmed.split_whitespace() {
        let token = raw_token.trim_matches(|c: char| {
            matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | ',' | ';')
        });
        if token.is_empty() {
            continue;
        }

        if starts_with_ascii_ci(token, "https://") || starts_with_ascii_ci(token, "http://") {
            if is_https_image_url(token) {
                has_https_image_url = true;
            }
            continue;
        }

        if starts_with_ascii_ci(token, "nostr:") {
            continue;
        }

        if is_machine_dump_token(token) {
            saw_machine_dump = true;
            continue;
        }

        for ch in token.chars() {
            if ch.is_alphanumeric() || is_emoji_pictograph(ch) {
                readable_human_chars += 1;
            }
        }
    }

    readable_human_chars > 0 || (has_https_image_url && !saw_machine_dump)
}

#[must_use]
fn starts_with_ascii_ci(s: &str, prefix_ascii: &str) -> bool {
    s.len() >= prefix_ascii.len()
        && s.is_char_boundary(prefix_ascii.len())
        && s[..prefix_ascii.len()].eq_ignore_ascii_case(prefix_ascii)
}

#[must_use]
fn contains_json_key(haystack: &str, key: &str) -> bool {
    let needle = format!("\"{key}\"");
    let mut offset = 0;
    while let Some(pos) = haystack[offset..].find(&needle) {
        let after = &haystack[offset + pos + needle.len()..];
        if after.trim_start_matches([' ', '\t', '\r', '\n']).starts_with(':') {
            return true;
        }
        offset += pos + needle.len();
    }
    false
}

#[must_use]
fn is_base64_blob(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

#[must_use]
fn looks_like_nip04_ciphertext(text: &str) -> bool {
    for raw_token in text.split_whitespace() {
        let token = raw_token.trim_matches(|c: char| {
            matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '(' | '[')
        });
        if let Some((ct, iv)) = token.split_once("?iv=") {
            if starts_with_ascii_ci(ct, "http://") || starts_with_ascii_ci(ct, "https://") {
                continue;
            }
            if ct.len() >= 12 && iv.len() >= 16 && is_base64_blob(ct) && is_base64_blob(iv) {
                return true;
            }
        }
    }
    false
}

#[must_use]
fn is_https_image_url(token: &str) -> bool {
    if !starts_with_ascii_ci(token, "https://") {
        return false;
    }
    let path_part = token
        .split(['?', '#'])
        .next()
        .unwrap_or(token)
        .trim_end_matches('.');
    let lower = path_part.to_ascii_lowercase();
    matches!(
        lower.rsplit_once('.').map(|(_, ext)| ext),
        Some("jpg" | "jpeg" | "png" | "webp" | "gif" | "avif" | "bmp" | "heic")
    )
}

#[must_use]
fn event_has_https_image_tag(ev: &NostrEventEnvelope) -> bool {
    for tag in &ev.tags {
        if tag.len() >= 2 && tag[0] == "image" && starts_with_ascii_ci(tag[1].trim(), "https://") {
            return true;
        }
        if tag.len() >= 2 && tag[0] == "imeta" {
            let mut has_https_url = false;
            let mut has_image_mime = false;
            for entry in tag.iter().skip(1) {
                let e = entry.trim();
                if starts_with_ascii_ci(e, "url https://") {
                    has_https_url = true;
                } else if starts_with_ascii_ci(e, "m image/") {
                    has_image_mime = true;
                }
            }
            if has_https_url && has_image_mime {
                return true;
            }
        }
    }
    false
}

#[must_use]
fn is_machine_dump_token(token: &str) -> bool {
    if !token.is_ascii() {
        return false;
    }
    if (starts_with_ascii_ci(token, "cashua") || starts_with_ascii_ci(token, "cashub"))
        && token.len() >= 20
        && is_base64_blob(token)
    {
        return true;
    }
    if (starts_with_ascii_ci(token, "lnbc1")
        || starts_with_ascii_ci(token, "lntb1")
        || starts_with_ascii_ci(token, "lnbcrt1")
        || starts_with_ascii_ci(token, "lnurl1"))
        && token.len() >= 30
        && token.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return true;
    }
    token.len() >= 80 && is_base64_blob(token)
}

#[must_use]
fn is_emoji_pictograph(ch: char) -> bool {
    matches!(ch as u32, 0x1F300..=0x1FAFF | 0x2600..=0x27BF)
}

/// Validates an inbound event pulled from a live relay before admitting it into RAM feed or advancing cursors
/// (`SEC-M22-SPEC-05`):
/// 1. Hard-bans `kind:4` (`RelayNip04Forbidden`) and non-allowlisted kinds (`RelayKindUnsupported`).
/// 2. Enforces `<= 256` tags (`RelayRateLimited`).
/// 3. Enforces `NIP-70` / scope symmetry (`PublicInternational` forbids `["-"]`; `LocalCommunity` requires `["-"]` on non-`9735`).
/// 4. Enforces Zero-GPS (`ZeroGpsViolation`).
/// 5. Verifies real BIP-340 Schnorr signature (`verify_nostr_event_signature`).
/// 6. Drops future-skewed events with `created_at > now_unix + 600` (`RelayRateLimited`).
/// 7. Filters machine JSON / ciphertext / base64 dumps on `PublicInternational` `kind:1` only.
pub fn validate_inbound_synced_event(
    scope: RelayScope,
    event: &NostrEventEnvelope,
    now_unix: i64,
    trace_id: &str,
) -> Result<(), DomainError> {
    if event.kind == 4 {
        return Err(
            DomainError::new(ErrorCode::RelayNip04Forbidden, MODULE_BOUNDARY, trace_id)
                .with_detail("inbound legacy NIP-04 kind:4 is unconditionally forbidden"),
        );
    }
    if !is_allowed_sync_or_outbox_kind(scope, event.kind) {
        return Err(
            DomainError::new(ErrorCode::RelayKindUnsupported, MODULE_BOUNDARY, trace_id)
                .with_detail("inbound event kind is not allowlisted for target scope"),
        );
    }
    if event.tags.len() > MAX_INBOUND_EVENT_TAGS {
        return Err(
            DomainError::new(ErrorCode::RelayRateLimited, MODULE_BOUNDARY, trace_id)
                .with_detail("inbound event exceeded 256-tag cap"),
        );
    }

    let has_any_dash_tag = event
        .tags
        .iter()
        .any(|t| t.first().map(String::as_str) == Some("-"));
    match scope {
        RelayScope::PublicInternational => {
            if has_any_dash_tag || event.first_tag_value("h").is_some() {
                return Err(DomainError::new(
                    ErrorCode::RelayScopeLeakBlocked,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("NIP-70 or community channel tag forbidden on PublicInternational"));
            }
            if event.kind == 1 && !is_readable_public_international_note(event) {
                return Err(DomainError::new(
                    ErrorCode::RelayKindUnsupported,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("unreadable or machine-JSON PublicInternational kind:1 note filtered"));
            }
        }
        RelayScope::LocalCommunity => {
            if event.kind != 9735 && !event.has_nip70_protected_tag() {
                return Err(DomainError::new(
                    ErrorCode::RelayScopeLeakBlocked,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("LocalCommunity non-zap event missing mandatory NIP-70 ['-'] tag"));
            }
        }
    }

    enforce_zero_gps_on_event(event, trace_id)?;
    verify_nostr_event_signature(event, trace_id)?;

    if event.created_at > now_unix.saturating_add(MAX_SYNC_WATERMARK_FUTURE_SKEW_SECS) {
        return Err(
            DomainError::new(ErrorCode::RelayRateLimited, MODULE_BOUNDARY, trace_id)
                .with_detail("inbound event created_at exceeded now + 600s future-skew bound"),
        );
    }

    Ok(())
}

/// Partitioned signed outbound event persisted inside encrypted `"app_state"/"outbox_queue_v1"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxEntry {
    pub origin_scope: RelayScope,
    pub origin_relay_url: String,
    pub event: NostrEventEnvelope,
    pub enqueued_at_unix: i64,
}

impl OutboxEntry {
    pub fn zeroize_fields(&mut self) {
        self.origin_relay_url.zeroize();
        self.enqueued_at_unix = 0;
        self.event.id.zeroize();
        self.event.pubkey.zeroize();
        self.event.created_at = 0;
        self.event.kind = 0;
        for tag in &mut self.event.tags {
            for item in tag.iter_mut() {
                item.zeroize();
            }
        }
        self.event.tags.clear();
        self.event.content.zeroize();
        self.event.sig.zeroize();
    }
}

/// Durable encrypted `"outbox_queue_v1"` container.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedOutboxQueue {
    pub entries: Vec<OutboxEntry>,
}

/// Durable encrypted `"sync_cursors_v1"` container (`canonical_relay_url -> clamped since unix`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedSyncCursors {
    pub cursors_by_relay: BTreeMap<String, i64>,
}

/// Durable encrypted `"public_relays_v1"` container (`NIP-65` International relay URLs).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedPublicRelays {
    pub relay_urls: Vec<String>,
    #[serde(default)]
    pub configured: bool,
}

/// In-memory synchronized view of the encrypted offline outbox queue (`SEC-M22-05`).
#[derive(Debug, Default)]
pub struct OutboxStore {
    entries: Vec<OutboxEntry>,
}

impl OutboxStore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn count_by_scope(&self) -> (usize, usize) {
        let mut local = 0usize;
        let mut public = 0usize;
        for entry in &self.entries {
            match entry.origin_scope {
                RelayScope::LocalCommunity => local += 1,
                RelayScope::PublicInternational => public += 1,
            }
        }
        (local, public)
    }

    /// Removes ALL queued entries matching `event_id` (across local or public fan-out),
    /// unconditionally zeroizing each removed entry's envelope before drop (`SEC-SJ-09`).
    pub fn remove_all_by_event_id_zeroizing(&mut self, event_id: &str) -> usize {
        let mut removed = 0usize;
        let mut idx = 0usize;
        while idx < self.entries.len() {
            if self.entries[idx].event.id == event_id {
                let mut entry = self.entries.remove(idx);
                entry.zeroize_fields();
                removed += 1;
            } else {
                idx += 1;
            }
        }
        removed
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn snapshot(&self) -> PersistedOutboxQueue {
        PersistedOutboxQueue {
            entries: self.entries.clone(),
        }
    }

    /// Hydrates an encrypted `"outbox_queue_v1"` payload validating bounded size (`<= 128`).
    pub fn hydrate(
        &mut self,
        persisted: PersistedOutboxQueue,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if persisted.entries.len() > MAX_OUTBOX_EVENTS {
            return Err(
                DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                    .with_detail("persisted outbox_queue_v1 exceeded 128-event ceiling"),
            );
        }
        self.zeroize_and_clear();
        self.entries = persisted.entries;
        Ok(())
    }

    /// Enqueues a signed publishable event partitioned by `(origin_scope, origin_relay_url)`:
    /// - Rejects `kind:4` (`RelayNip04Forbidden`), auth kinds `22242`/`27235`/`24242` and non-allowlisted kinds (`RelayKindUnsupported`).
    /// - Enforces scope firewall, Zero-GPS, and BIP-340 Schnorr signature.
    /// - Deduplicates idempotently by `(event.id, origin_scope, origin_relay_url)` (`Ok(false)` when already queued).
    /// - Enforces hard cap `MAX_OUTBOX_EVENTS = 128` (`ErrorCode::RelayRateLimited`).
    pub fn enqueue(
        &mut self,
        entry: OutboxEntry,
        known_private_origins: &[&str],
        trace_id: &str,
    ) -> Result<bool, DomainError> {
        Self::verify_entry_before_flush(
            &entry,
            entry.origin_scope,
            &entry.origin_relay_url,
            known_private_origins,
            trace_id,
        )?;

        if self.entries.iter().any(|e| {
            e.event.id == entry.event.id
                && e.origin_scope == entry.origin_scope
                && e.origin_relay_url == entry.origin_relay_url
        }) {
            return Ok(false);
        }
        if self.entries.len() >= MAX_OUTBOX_EVENTS {
            return Err(
                DomainError::new(ErrorCode::RelayRateLimited, MODULE_BOUNDARY, trace_id)
                    .with_detail("offline outbox cap of 128 events reached"),
            );
        }
        self.entries.push(entry);
        Ok(true)
    }

    /// Re-verifies EVERY security invariant immediately before transmitting an outbox item (`SEC-M22-05`, `NEG-01`):
    /// - Exact `origin_scope == target_scope` & `origin_relay_url == target_relay_url`
    /// - Strict kind allowlist (`4`/`22242`/`27235`/`24242` banned)
    /// - `validate_outbound_scope` + `PublicRelayGuard` (for `PublicInternational`)
    /// - Zero-GPS & BIP-340 Schnorr signature verification
    pub fn verify_entry_before_flush(
        entry: &OutboxEntry,
        target_scope: RelayScope,
        target_relay_url: &str,
        known_private_origins: &[&str],
        trace_id: &str,
    ) -> Result<(), DomainError> {
        if entry.event.kind == 4 {
            return Err(
                DomainError::new(ErrorCode::RelayNip04Forbidden, MODULE_BOUNDARY, trace_id)
                    .with_detail("legacy NIP-04 kind:4 forbidden in outbox"),
            );
        }
        if !is_allowed_sync_or_outbox_kind(target_scope, entry.event.kind) {
            return Err(
                DomainError::new(ErrorCode::RelayKindUnsupported, MODULE_BOUNDARY, trace_id)
                    .with_detail("event kind is forbidden in outbox (ephemeral/auth/unsupported)"),
            );
        }
        if entry.origin_scope != target_scope || entry.origin_relay_url != target_relay_url {
            return Err(DomainError::new(
                ErrorCode::RelayScopeLeakBlocked,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("outbox entry origin_scope or origin_relay_url mismatches target relay"));
        }

        let _ = extract_canonical_wss_host_port(target_relay_url, trace_id)?;
        validate_outbound_scope(
            &entry.event,
            entry.origin_scope,
            target_scope,
            known_private_origins,
            trace_id,
        )?;
        if target_scope == RelayScope::PublicInternational {
            PublicRelayGuard::validate_before_public_publish(
                &entry.event,
                entry.origin_scope,
                known_private_origins,
                target_relay_url,
                trace_id,
            )?;
        }
        enforce_zero_gps_on_event(&entry.event, trace_id)?;
        verify_nostr_event_signature(&entry.event, trace_id)?;
        Ok(())
    }

    /// Removes a flushed or rejected event from RAM outbox by `event_id` (zeroizing its memory).
    pub fn remove_by_event_id(&mut self, event_id: &str) -> bool {
        if let Some(pos) = self.entries.iter().position(|e| e.event.id == event_id) {
            let mut removed = self.entries.remove(pos);
            removed.zeroize_fields();
            true
        } else {
            false
        }
    }

    /// Removes a flushed or rejected event from RAM outbox matching BOTH `event_id` and `origin_relay_url`
    /// so multi-relay International fan-out (`M2`) removes only the specific relay entry flushed.
    pub fn remove_by_event_id_and_relay(&mut self, event_id: &str, origin_relay_url: &str) -> bool {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.event.id == event_id && e.origin_relay_url == origin_relay_url)
        {
            let mut removed = self.entries.remove(pos);
            removed.zeroize_fields();
            true
        } else {
            false
        }
    }

    /// Zeroizes and clears volatile RAM outbox entries (used on `LockAndWipeSession` while encrypted
    /// `"app_state"/"outbox_queue_v1"` remains preserved on disk).
    pub fn zeroize_and_clear(&mut self) {
        for entry in &mut self.entries {
            entry.zeroize_fields();
        }
        self.entries.clear();
    }

    /// Removes and zeroizes all queued `LocalCommunity` entries targeting `relay_url`
    /// while preserving entries for other joined communities and `PublicInternational` (`SEC-S11-02`).
    pub fn purge_local_relay(&mut self, relay_url: &str) -> usize {
        let mut removed = 0usize;
        let mut idx = 0usize;
        while idx < self.entries.len() {
            let matches_left = self.entries[idx].origin_scope == RelayScope::LocalCommunity
                && self.entries[idx].origin_relay_url == relay_url;
            if matches_left {
                let mut entry = self.entries.remove(idx);
                entry.zeroize_fields();
                removed = removed.saturating_add(1);
            } else {
                idx += 1;
            }
        }
        removed
    }
}

/// Computes the clamped next `since` watermark for a relay (`SEC-M22-SPEC-05`):
/// - Ignores any timestamp `> now_unix + 600` (future-timestamp cursor-poisoning defense!).
/// - Clamps result strictly to `min(max_valid_created_at, now_unix)` and never regresses backward.
#[must_use]
pub fn compute_clamped_next_cursor(
    current_since: Option<i64>,
    event_timestamps: &[i64],
    now_unix: i64,
) -> Option<i64> {
    let max_allowed = now_unix.saturating_add(MAX_SYNC_WATERMARK_FUTURE_SKEW_SECS);
    let max_valid = event_timestamps
        .iter()
        .copied()
        .filter(|&ts| ts <= max_allowed)
        .max();
    match (current_since, max_valid) {
        (Some(cur), Some(ts)) => Some(cur.max(ts.min(now_unix))),
        (None, Some(ts)) => Some(ts.min(now_unix)),
        (cur, None) => cur,
    }
}

/// Validates a persisted or configured `PersistedPublicRelays` list (`port == 443`, public FQDNs,
/// zero private community relay collisions, `<= MAX_PUBLIC_RELAYS`).
pub fn validate_public_relay_list(
    relays: &[String],
    known_private_origins: &[&str],
    trace_id: &str,
) -> Result<Vec<String>, DomainError> {
    if relays.len() > MAX_PUBLIC_RELAYS {
        return Err(
            DomainError::new(ErrorCode::RelayRateLimited, MODULE_BOUNDARY, trace_id)
                .with_detail("configured public_relays_v1 exceeds maximum of 8 relays"),
        );
    }
    let private_hosts: Vec<String> = known_private_origins
        .iter()
        .filter_map(|u| {
            let lower = u.trim().to_ascii_lowercase();
            if lower.starts_with("wss://") {
                extract_canonical_wss_host_port(&lower, trace_id)
                    .ok()
                    .map(|(h, _)| h)
            } else if let Some(rest) = lower.strip_prefix("https://") {
                rest.split('/')
                    .next()
                    .map(|h| h.split(':').next().unwrap_or(h).to_string())
            } else {
                None
            }
        })
        .collect();

    let mut clean = Vec::with_capacity(relays.len());
    for raw in relays {
        let (canonical, host, _port) = adapter_relay_sync::validate_public_wss_url(raw, trace_id)?;
        if private_hosts.iter().any(|ph| ph == &host) {
            return Err(DomainError::new(
                ErrorCode::RelayScopeLeakBlocked,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("private community host forbidden inside public_relays_v1"));
        }
        if !clean.contains(&canonical) {
            clean.push(canonical);
        }
    }
    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classroom_syllabus_30004_allowed_strictly_on_local_community_only() {
        assert!(is_allowed_sync_or_outbox_kind(
            RelayScope::LocalCommunity,
            30004
        ));
        assert!(!is_allowed_sync_or_outbox_kind(
            RelayScope::PublicInternational,
            30004
        ));
        assert!(is_allowed_sync_or_outbox_kind(RelayScope::LocalCommunity, 9));
        assert!(!is_allowed_sync_or_outbox_kind(
            RelayScope::PublicInternational,
            9
        ));
        assert!(is_allowed_sync_or_outbox_kind(
            RelayScope::LocalCommunity,
            31925
        ));
        assert!(!is_allowed_sync_or_outbox_kind(
            RelayScope::PublicInternational,
            31925
        ));
        assert!(is_allowed_sync_or_outbox_kind(
            RelayScope::PublicInternational,
            5
        ));
        assert!(is_allowed_sync_or_outbox_kind(
            RelayScope::PublicInternational,
            6
        ));
        assert!(is_allowed_sync_or_outbox_kind(
            RelayScope::LocalCommunity,
            30078
        ));
        assert!(!is_allowed_sync_or_outbox_kind(
            RelayScope::PublicInternational,
            30078
        ));
        assert!(is_allowed_sync_or_outbox_kind(RelayScope::LocalCommunity, 3));
        // CR-SG-B3 / ADR-0006 §14.3: PublicInternational `kind:3` contact list is permitted in durable
        // outbox (still strictly gated by `PublicRelayGuard` rejecting `["-"]` / `h` / private origins!).
        assert!(is_allowed_sync_or_outbox_kind(
            RelayScope::PublicInternational,
            3
        ));
    }

    #[test]
    fn sec_s24_delta_02_validate_public_relay_list_handles_mixed_case_private_origins() {
        let priv_origins = [
            "WSS://Relay.Private.Example",
            "HTTPS://Media.Private.Example/path",
        ];
        assert_eq!(
            validate_public_relay_list(
                &["wss://relay.private.example".to_string()],
                &priv_origins,
                "t-case-wss",
            )
            .err()
            .map(|e| e.code),
            Some(ErrorCode::RelayScopeLeakBlocked)
        );
        assert_eq!(
            validate_public_relay_list(
                &["wss://media.private.example".to_string()],
                &priv_origins,
                "t-case-https",
            )
            .err()
            .map(|e| e.code),
            Some(ErrorCode::RelayScopeLeakBlocked)
        );
        assert_eq!(
            validate_public_relay_list(
                &["wss://global.public.example".to_string()],
                &priv_origins,
                "t-case-ok",
            )
            .ok(),
            Some(vec!["wss://global.public.example".to_string()])
        );
    }

    fn note_with_content_and_tags(content: &str, tags: Vec<Vec<String>>) -> NostrEventEnvelope {
        NostrEventEnvelope {
            id: "11".repeat(32),
            pubkey: "22".repeat(32),
            created_at: 1_700_000_000,
            kind: 1,
            tags,
            content: content.to_string(),
            sig: "33".repeat(64),
        }
    }

    #[test]
    fn international_clean_feed_filter_rejects_machine_junk_and_preserves_multilingual_human_notes() {
        // Rejected machine / spam / corrupted payloads
        let rejected = [
            "",
            "   \n\t  ",
            r#"{"kind":1,"pubkey":"abcdef","content":"bot"}"#,
            r#"["EVENT","sub",{"id":"123"}]"#,
            r#"repost {"pubkey":"aaaa","created_at":1700000000,"sig":"bbbb"}"#,
            r#"snippet "sig": "deadbeef" and "pubkey": "cafebabe""#,
            "SGVsbG8gd29ybGQgMTIzNDU2Nzg5MA==?iv=YWJjZGVmZ2hpamtsbW5vcA==",
            "cashuAeyJ0b2tlbiI6W3sicHJvb2ZzIjpbXX1dfQ==",
            "lnbc1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "nostr:nevent1qqsqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            "https://example.com/just-a-link-without-text",
            "Broken\u{FFFD}\u{FFFD}\u{FFFD}encoding",
            "Hi\u{200B}\u{200B}\u{200B}\u{200B}\u{200B}",
            "A\u{E000}\u{E001}\u{E002}",
            "...\n---",
        ];
        for sample in rejected {
            let ev = note_with_content_and_tags(sample, vec![]);
            assert!(
                !is_readable_public_international_note(&ev),
                "expected unreadable International note to be rejected: {sample:?}"
            );
        }

        // Accepted multilingual human notes & photo posts
        let accepted = [
            "Hello international world!",
            "Habari za asubuhi kutoka Nairobi! Karibu sokoni 🇰🇪",
            "Bonjour tout le monde, café chaud ce matin à Lyon !",
            "السلام علیکم! بٹ کوائن کے ذریعے مقامی تجارت بہت آسان ہے\u{200C}",
            "مرحبا بالعالم! بيتكوين للجميع ⚡",
            "こんにちは世界！今日はとても良い天気です。ビットコインで美味しいコーヒーを買って友達と楽しい時間を過ごしました。コミュニティの皆さんありがとうございます！これからもよろしくお願いします！",
            "GM! Check this out: https://example.com/story nostr:npub1qqqqqqqqqq",
            "Here is a coffee tip cashuAeyJ0b2tlbiI6W3sicHJvb2ZzIjpbXX1dfQ==",
            "https://nostr.build/i/kilifi-sunrise.jpg",
            "☀️☕",
            "👨‍👩‍👧‍👦",
            "می\u{200C}خواهم بگویم سلام",
        ];
        for sample in accepted {
            let ev = note_with_content_and_tags(sample, vec![]);
            assert!(
                is_readable_public_international_note(&ev),
                "expected readable International note to pass: {sample:?}"
            );
        }

        // Blossom hash image URL without extension passes when accompanied by https imeta image tag
        let imeta_photo = note_with_content_and_tags(
            "https://blossom.primal.net/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            vec![vec![
                "imeta".to_string(),
                "url https://blossom.primal.net/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                "m image/jpeg".to_string(),
            ]],
        );
        assert!(is_readable_public_international_note(&imeta_photo));

        // CR-R2-02: Empty-content note with valid https:// imeta image tag passes, while empty-content without image tag fails!
        let empty_imeta_photo = note_with_content_and_tags(
            "",
            vec![vec![
                "imeta".to_string(),
                "url https://nostr.build/i/empty-body-photo.png".to_string(),
                "m image/png".to_string(),
            ]],
        );
        assert!(is_readable_public_international_note(&empty_imeta_photo));
        let empty_without_image = note_with_content_and_tags("   ", vec![]);
        assert!(!is_readable_public_international_note(&empty_without_image));
    }
}
