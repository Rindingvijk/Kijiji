//! Dual-Scope `NIP-70` Anti-Leak Firewall & `NIP-04` Ban (`INT-05`, `INT-09`, `SEC-P4S0-10`, `NEG-01`).

use core_types::{DomainError, ErrorCode, NostrEventEnvelope, RelayScope};

/// Nostr event kinds strictly forbidden across all scopes (`NIP-04` ban).
pub const KIND_LEGACY_NIP04_DM: u16 = 4;

/// Public-leakage-sensitive kinds checked for private community relay URLs.
pub const KIND_RELAY_LIST_METADATA: u16 = 10002;
pub const KIND_FOLLOW_LIST: u16 = 3;

/// Community-only governance/auth kinds that MUST NEVER leave onto `PublicInternational`.
fn is_community_only_kind(kind: u16) -> bool {
    matches!(kind, 22242 | 27235 | 13534 | 28934 | 39000..=39003)
}

fn contains_any_private_relay(haystack: &str, known_private_community_relays: &[&str]) -> bool {
    let lower = haystack.to_ascii_lowercase();
    known_private_community_relays.iter().any(|priv_r| {
        let norm = priv_r.trim_end_matches('/').to_ascii_lowercase();
        !norm.is_empty() && lower.contains(&norm)
    })
}

/// Validates an outbound event against the Dual-Scope `NIP-70` Firewall and `NIP-04` hard ban.
pub fn validate_outbound_scope(
    event: &NostrEventEnvelope,
    origin_scope: RelayScope,
    target_pool: RelayScope,
    known_private_community_relays: &[&str],
    trace_id: &str,
) -> Result<(), DomainError> {
    if event.kind == KIND_LEGACY_NIP04_DM {
        return Err(DomainError::new(
            ErrorCode::RelayNip04Forbidden,
            "core-protocol-engine::scope_firewall",
            trace_id,
        )
        .with_detail("legacy NIP-04 kind:4 is unconditionally forbidden; use NIP-17/NIP-59"));
    }

    let has_any_dash_tag = event
        .tags
        .iter()
        .any(|t| t.first().map(String::as_str) == Some("-"));

    match target_pool {
        RelayScope::PublicInternational => {
            if origin_scope == RelayScope::LocalCommunity
                || has_any_dash_tag
                || event.first_tag_value("h").is_some()
                || is_community_only_kind(event.kind)
            {
                return Err(DomainError::new(
                    ErrorCode::RelayScopeLeakBlocked,
                    "core-protocol-engine::scope_firewall",
                    trace_id,
                )
                .with_detail("LOCAL_COMMUNITY, NIP-70 ['-'], or community-only kind blocked from PublicRelayPool"));
            }

            // Block leaking private community relay URLs in public NIP-65 kind:10002 OR kind:3 follow lists
            if matches!(event.kind, KIND_RELAY_LIST_METADATA | KIND_FOLLOW_LIST) {
                for tag in &event.tags {
                    for val in tag.iter().skip(1) {
                        if contains_any_private_relay(val, known_private_community_relays) {
                            return Err(DomainError::new(
                                ErrorCode::RelayScopeLeakBlocked,
                                "core-protocol-engine::scope_firewall",
                                trace_id,
                            )
                            .with_detail("private community relay URL blocked from public kind:10002/kind:3"));
                        }
                    }
                }
                if contains_any_private_relay(&event.content, known_private_community_relays) {
                    return Err(DomainError::new(
                        ErrorCode::RelayScopeLeakBlocked,
                        "core-protocol-engine::scope_firewall",
                        trace_id,
                    )
                    .with_detail("private community relay URL in kind:3 content blocked from PublicRelayPool"));
                }
            }
        }
        RelayScope::LocalCommunity => {
            let is_ephemeral_auth = event.kind == 22242 || event.kind == 27235;
            if !is_ephemeral_auth && !event.has_nip70_protected_tag() {
                return Err(DomainError::new(
                    ErrorCode::RelayScopeLeakBlocked,
                    "core-protocol-engine::scope_firewall",
                    trace_id,
                )
                .with_detail("community events must carry mandatory NIP-70 ['-'] tag"));
            }
        }
    }

    Ok(())
}

/// Validates that `NIP-47` NWC / `NIP-46` remote-signer encryption uses strictly `NIP-44`
/// (`NIP-04` hard-rejected fail-closed with `RELAY_NIP04_FORBIDDEN`, `NEG-01` & `SEC-EXP-04`).
pub fn validate_encrypted_transport_version(
    encryption_scheme: &str,
    trace_id: &str,
) -> Result<(), DomainError> {
    if encryption_scheme.eq_ignore_ascii_case("nip44_v2")
        || encryption_scheme.eq_ignore_ascii_case("nip44")
    {
        return Ok(());
    }
    Err(DomainError::new(
        ErrorCode::RelayNip04Forbidden,
        "core-protocol-engine::scope_firewall",
        trace_id,
    )
    .with_detail("only NIP-44 encryption is permitted; NIP-04 rejected fail-closed"))
}
