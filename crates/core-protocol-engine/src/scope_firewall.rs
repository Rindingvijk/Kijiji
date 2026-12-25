//! Dual-Scope `NIP-70` Anti-Leak Firewall & `NIP-04` Ban (`INT-05`, `INT-09`, `SEC-P4S0-10`, `NEG-01`).

use core_types::{DomainError, ErrorCode, NostrEventEnvelope, RelayScope};

/// Nostr event kinds strictly forbidden across all scopes (`NIP-04` ban).
pub const KIND_LEGACY_NIP04_DM: u16 = 4;

/// Nostr social & `NIP-29` group chat kinds governed by `ADR-0006` §10 scope firewall.
pub const KIND_DELETION: u16 = 5;
pub const KIND_REPOST: u16 = 6;
pub const KIND_REACTION: u16 = 7;
pub const KIND_NIP29_CHAT_MESSAGE: u16 = 9;

/// Public-leakage-sensitive kinds checked for private community relay URLs.
pub const KIND_RELAY_LIST_METADATA: u16 = 10002;
pub const KIND_FOLLOW_LIST: u16 = 3;
pub const KIND_PROFILE_METADATA: u16 = 0;
pub const KIND_ZAP_REQUEST: u16 = 9734;
pub const KIND_ZAP_RECEIPT: u16 = 9735;

/// Community-only governance/auth/chat kinds that MUST NEVER leave onto `PublicInternational`.
fn is_community_only_kind(kind: u16) -> bool {
    matches!(
        kind,
        KIND_NIP29_CHAT_MESSAGE | 22242 | 27235 | 13534 | 28934 | 39000..=39003
    )
}

fn is_host_label_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn is_loopback_host(host_lower: &str) -> bool {
    host_lower == "localhost"
        || host_lower == "127.0.0.1"
        || host_lower == "::1"
        || host_lower == "[::1]"
}

/// Extracts canonical lowercased hostname (stripping `ws://`, `wss://`, `http://`, `https://`,
/// userinfo, port, path, and trailing dot) from a private community origin (`SEC-D-01`).
/// For loopback hosts with an explicit port, retains `host:port` so multi-port loopback test
/// servers do not collide across scopes while still blocking cross-scheme leaks on that server.
fn extract_private_origin_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed
        .strip_prefix("wss://")
        .or_else(|| trimmed.strip_prefix("ws://"))
        .or_else(|| trimmed.strip_prefix("https://"))
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty() {
        return None;
    }
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hp)| hp)
        .trim();
    if host_port.is_empty() {
        return None;
    }
    let (host, port) = if host_port.starts_with('[') {
        if let Some(end_bracket) = host_port.find(']') {
            let h = &host_port[..=end_bracket];
            let rest = &host_port[end_bracket + 1..];
            let p = rest.strip_prefix(':').filter(|s| !s.is_empty());
            (h, p)
        } else {
            (host_port, None)
        }
    } else if let Some((h, p)) = host_port.split_once(':') {
        (h, (!p.is_empty()).then_some(p))
    } else {
        (host_port, None)
    };
    let clean_host = host.trim_end_matches('.');
    if clean_host.is_empty() {
        return None;
    }
    if is_loopback_host(clean_host) {
        if let Some(p) = port {
            return Some(format!("{clean_host}:{p}"));
        }
    }
    Some(clean_host.to_string())
}

fn contains_token_at_host_boundary(haystack_lower: &str, token_lower: &str) -> bool {
    if token_lower.is_empty() || haystack_lower.len() < token_lower.len() {
        return false;
    }
    let bytes = haystack_lower.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = haystack_lower[offset..].find(token_lower) {
        let start = offset + rel;
        let end = start + token_lower.len();
        let left_ok = start == 0 || !is_host_label_char(bytes[start - 1]);
        let right_ok = if end == bytes.len() {
            true
        } else if bytes[end] == b'.' {
            end + 1 == bytes.len() || !is_host_label_char(bytes[end + 1])
        } else {
            !is_host_label_char(bytes[end])
        };
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn contains_any_private_relay(haystack: &str, known_private_community_relays: &[&str]) -> bool {
    let lower = haystack.to_ascii_lowercase();
    known_private_community_relays.iter().any(|priv_r| {
        let norm = priv_r.trim().trim_end_matches('/').to_ascii_lowercase();
        if !norm.is_empty() && lower.contains(&norm) {
            return true;
        }
        if let Some(token) = extract_private_origin_token(priv_r) {
            if contains_token_at_host_boundary(&lower, &token) {
                return true;
            }
        }
        false
    })
}

fn is_forbidden_public_kind0_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "neighborhood_label"
            | "linked_shop_pubkey"
            | "linked_owner_pubkey"
            | "kijiji_slot"
            | "is_shop_profile"
            | "role_badge"
    )
}

fn json_value_violates_public_scope(
    val: &serde_json::Value,
    known_private_community_relays: &[&str],
    check_forbidden_kind0_keys: bool,
) -> Option<&'static str> {
    match val {
        serde_json::Value::String(s) => {
            if contains_any_private_relay(s, known_private_community_relays) {
                return Some("private community origin in decoded JSON value blocked from PublicRelayPool");
            }
            None
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(reason) = json_value_violates_public_scope(
                    item,
                    known_private_community_relays,
                    check_forbidden_kind0_keys,
                ) {
                    return Some(reason);
                }
            }
            None
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if check_forbidden_kind0_keys && is_forbidden_public_kind0_key(k) && !v.is_null() {
                    return Some("community-only kind:0 field blocked from PublicInternational");
                }
                if contains_any_private_relay(k, known_private_community_relays) {
                    return Some("private community origin in JSON key blocked from PublicRelayPool");
                }
                if let Some(reason) = json_value_violates_public_scope(
                    v,
                    known_private_community_relays,
                    check_forbidden_kind0_keys,
                ) {
                    return Some(reason);
                }
            }
            None
        }
        _ => None,
    }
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

            // Block leaking private community relay/Blossom hosts across ALL PublicInternational events
            // regardless of scheme (`ws://`, `wss://`, `http://`, `https://`, `@<host>`, bare host) (`SEC-D-01`, `NEG-01`).
            for tag in &event.tags {
                for val in tag {
                    if contains_any_private_relay(val, known_private_community_relays) {
                        return Err(DomainError::new(
                            ErrorCode::RelayScopeLeakBlocked,
                            "core-protocol-engine::scope_firewall",
                            trace_id,
                        )
                        .with_detail(
                            "private community relay or Blossom origin blocked from PublicRelayPool",
                        ));
                    }
                }
            }
            if contains_any_private_relay(&event.content, known_private_community_relays) {
                return Err(DomainError::new(
                    ErrorCode::RelayScopeLeakBlocked,
                    "core-protocol-engine::scope_firewall",
                    trace_id,
                )
                .with_detail(
                    "private community relay or Blossom origin in event content blocked from PublicRelayPool",
                ));
            }

            // Strict fail-closed validation on PublicInternational kind:0 (`SEC-D-01`, `NEG-01`):
            // - Reject any `["kijiji_slot", ...]` tag
            // - Require valid JSON object content
            // - Reject any present non-null community-only key (case-insensitive)
            // - Inspect decoded JSON strings/keys to defeat `\/` and `\u002f` escape bypasses
            if event.kind == KIND_PROFILE_METADATA {
                if event.tags.iter().any(|t| {
                    t.first()
                        .is_some_and(|k| k.eq_ignore_ascii_case("kijiji_slot"))
                }) {
                    return Err(DomainError::new(
                        ErrorCode::RelayScopeLeakBlocked,
                        "core-protocol-engine::scope_firewall",
                        trace_id,
                    )
                    .with_detail("kijiji_slot tag blocked from PublicInternational kind:0"));
                }
                let parsed = serde_json::from_str::<serde_json::Value>(&event.content).map_err(
                    |_| {
                        DomainError::new(
                            ErrorCode::RelayScopeLeakBlocked,
                            "core-protocol-engine::scope_firewall",
                            trace_id,
                        )
                        .with_detail(
                            "PublicInternational kind:0 content must be a valid JSON object",
                        )
                    },
                )?;
                if !parsed.is_object() {
                    return Err(DomainError::new(
                        ErrorCode::RelayScopeLeakBlocked,
                        "core-protocol-engine::scope_firewall",
                        trace_id,
                    )
                    .with_detail("PublicInternational kind:0 content must be a JSON object"));
                }
                if let Some(reason) =
                    json_value_violates_public_scope(&parsed, known_private_community_relays, true)
                {
                    return Err(DomainError::new(
                        ErrorCode::RelayScopeLeakBlocked,
                        "core-protocol-engine::scope_firewall",
                        trace_id,
                    )
                    .with_detail(reason));
                }
            } else if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&event.content) {
                // Also inspect decoded JSON content on other PublicInternational kinds (e.g., kind:3)
                // so JSON escapes (`\/`, `\u002f`, `\u0065`) cannot bypass private-origin checks.
                if let Some(reason) =
                    json_value_violates_public_scope(&parsed, known_private_community_relays, false)
                {
                    return Err(DomainError::new(
                        ErrorCode::RelayScopeLeakBlocked,
                        "core-protocol-engine::scope_firewall",
                        trace_id,
                    )
                    .with_detail(reason));
                }
            }

            // Block kind:9735 wrapping a NIP-70 ['-'] or private-relay kind:9734 from PublicRelayPool
            if event.kind == KIND_ZAP_RECEIPT {
                if let Some(desc_raw) = event.first_tag_value("description") {
                    if let Ok(inner) = serde_json::from_str::<NostrEventEnvelope>(desc_raw) {
                        let inner_has_dash = inner
                            .tags
                            .iter()
                            .any(|t| t.first().map(String::as_str) == Some("-"));
                        let inner_has_priv_relay = inner.tags.iter().any(|t| {
                            t.iter()
                                .any(|v| contains_any_private_relay(v, known_private_community_relays))
                        }) || contains_any_private_relay(
                            &inner.content,
                            known_private_community_relays,
                        );
                        if inner_has_dash
                            || inner.first_tag_value("h").is_some()
                            || inner_has_priv_relay
                        {
                            return Err(DomainError::new(
                                ErrorCode::RelayScopeLeakBlocked,
                                "core-protocol-engine::scope_firewall",
                                trace_id,
                            )
                            .with_detail("kind:9735 wrapping private/NIP-70 kind:9734 blocked from PublicRelayPool"));
                        }
                    }
                }
            }
        }
        RelayScope::LocalCommunity => {
            let is_ephemeral_auth = event.kind == 22242 || event.kind == 27235;
            let is_valid_local_9735 = event.kind == KIND_ZAP_RECEIPT
                && crate::nip57::is_valid_local_zap_receipt_wrapper(event);
            if !is_ephemeral_auth && !event.has_nip70_protected_tag() && !is_valid_local_9735 {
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

/// Validates a `NIP-18` `kind:6` 1-tap repost against strict same-scope isolation (`ADR-0006` §10.1 #2).
/// Fails closed with `ErrorCode::RelayScopeLeakBlocked` if `original_scope != target_scope`
/// (especially `LocalCommunity -> PublicInternational`) or if `repost_event.kind != KIND_REPOST`,
/// and delegates to [`validate_outbound_scope`].
pub fn validate_repost_scope(
    original_scope: RelayScope,
    target_scope: RelayScope,
    repost_event: &NostrEventEnvelope,
    known_private_community_relays: &[&str],
    trace_id: &str,
) -> Result<(), DomainError> {
    if repost_event.kind != KIND_REPOST {
        return Err(DomainError::new(
            ErrorCode::RelayScopeLeakBlocked,
            "core-protocol-engine::scope_firewall",
            trace_id,
        )
        .with_detail("repost event must be NIP-18 kind:6"));
    }
    if original_scope != target_scope {
        return Err(DomainError::new(
            ErrorCode::RelayScopeLeakBlocked,
            "core-protocol-engine::scope_firewall",
            trace_id,
        )
        .with_detail("cross-scope repost is strictly blocked fail-closed"));
    }
    validate_outbound_scope(
        repost_event,
        original_scope,
        target_scope,
        known_private_community_relays,
        trace_id,
    )
}

/// Validates a `NIP-25` `kind:7` reaction/like against strict same-scope isolation (`ADR-0006` §10.6 #1).
/// Fails closed with `ErrorCode::RelayScopeLeakBlocked` if `original_scope != target_scope`
/// (especially `LocalCommunity -> PublicInternational`) or if `reaction_event.kind != KIND_REACTION`,
/// and delegates to [`validate_outbound_scope`].
pub fn validate_reaction_scope(
    original_scope: RelayScope,
    target_scope: RelayScope,
    reaction_event: &NostrEventEnvelope,
    known_private_community_relays: &[&str],
    trace_id: &str,
) -> Result<(), DomainError> {
    if reaction_event.kind != KIND_REACTION {
        return Err(DomainError::new(
            ErrorCode::RelayScopeLeakBlocked,
            "core-protocol-engine::scope_firewall",
            trace_id,
        )
        .with_detail("reaction event must be NIP-25 kind:7"));
    }
    if original_scope != target_scope {
        return Err(DomainError::new(
            ErrorCode::RelayScopeLeakBlocked,
            "core-protocol-engine::scope_firewall",
            trace_id,
        )
        .with_detail("cross-scope reaction is strictly blocked fail-closed"));
    }
    validate_outbound_scope(
        reaction_event,
        original_scope,
        target_scope,
        known_private_community_relays,
        trace_id,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn mk_event(kind: u16, tags: Vec<Vec<&str>>, content: &str) -> NostrEventEnvelope {
        NostrEventEnvelope {
            id: "1".repeat(64),
            pubkey: "2".repeat(64),
            created_at: 1_700_000_000,
            kind,
            tags: tags
                .into_iter()
                .map(|row| row.into_iter().map(ToString::to_string).collect())
                .collect(),
            content: content.to_string(),
            sig: "3".repeat(128),
        }
    }

    #[test]
    fn nip29_kind9_chat_message_never_leaks_to_public_international() {
        let priv_relays = ["wss://relay.community.example", "https://media.community.example"];

        // Even without ["-"] or ["h", ...], kind:9 MUST fail closed on PublicInternational!
        let bare_kind9 = mk_event(KIND_NIP29_CHAT_MESSAGE, vec![], "Private group chat");
        assert_eq!(
            validate_outbound_scope(
                &bare_kind9,
                RelayScope::PublicInternational,
                RelayScope::PublicInternational,
                &priv_relays,
                "t-k9-pub"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        // On LocalCommunity, kind:9 requires NIP-70 ["-"]
        let local_kind9_missing_dash = mk_event(
            KIND_NIP29_CHAT_MESSAGE,
            vec![vec!["h", "group-bakers"]],
            "Missing dash",
        );
        assert_eq!(
            validate_outbound_scope(
                &local_kind9_missing_dash,
                RelayScope::LocalCommunity,
                RelayScope::LocalCommunity,
                &priv_relays,
                "t-k9-nodash"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        let valid_local_kind9 = mk_event(
            KIND_NIP29_CHAT_MESSAGE,
            vec![vec!["-"], vec!["h", "group-bakers"]],
            "Hello bakers!",
        );
        assert!(validate_outbound_scope(
            &valid_local_kind9,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &priv_relays,
            "t-k9-ok"
        )
        .is_ok());
    }

    #[test]
    fn validate_repost_scope_blocks_cross_scope_and_allows_matching_scopes() {
        let priv_relays = ["wss://relay.community.example", "https://media.community.example"];
        let post_id = "a".repeat(64);
        let author_pk = "b".repeat(64);

        let local_repost = mk_event(
            KIND_REPOST,
            vec![
                vec!["-"],
                vec!["h", "general"],
                vec!["e", &post_id],
                vec!["p", &author_pk],
            ],
            "",
        );
        assert!(validate_repost_scope(
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &local_repost,
            &priv_relays,
            "t-rep-local-ok"
        )
        .is_ok());

        // LocalCommunity -> PublicInternational MUST fail closed even if caller strips ["-"]
        let public_shaped_repost = mk_event(
            KIND_REPOST,
            vec![vec!["e", &post_id], vec!["p", &author_pk]],
            "",
        );
        assert_eq!(
            validate_repost_scope(
                RelayScope::LocalCommunity,
                RelayScope::PublicInternational,
                &public_shaped_repost,
                &priv_relays,
                "t-rep-leak"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        // PublicInternational -> LocalCommunity also blocked fail-closed
        assert_eq!(
            validate_repost_scope(
                RelayScope::PublicInternational,
                RelayScope::LocalCommunity,
                &local_repost,
                &priv_relays,
                "t-rep-rev-leak"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        // PublicInternational -> PublicInternational without ["-"] or private relay URL allowed
        assert!(validate_repost_scope(
            RelayScope::PublicInternational,
            RelayScope::PublicInternational,
            &public_shaped_repost,
            &priv_relays,
            "t-rep-pub-ok"
        )
        .is_ok());

        // PublicInternational -> PublicInternational carrying private relay hint blocked
        let leaky_pub_repost = mk_event(
            KIND_REPOST,
            vec![
                vec!["e", &post_id, "wss://relay.community.example"],
                vec!["p", &author_pk],
            ],
            "",
        );
        assert_eq!(
            validate_repost_scope(
                RelayScope::PublicInternational,
                RelayScope::PublicInternational,
                &leaky_pub_repost,
                &priv_relays,
                "t-rep-priv-url"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        // Non-kind:6 rejected fail-closed
        let wrong_kind = mk_event(1, vec![vec!["-"], vec!["e", &post_id]], "Not a repost");
        assert_eq!(
            validate_repost_scope(
                RelayScope::LocalCommunity,
                RelayScope::LocalCommunity,
                &wrong_kind,
                &priv_relays,
                "t-rep-wrong-kind"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayScopeLeakBlocked
        );
    }

    #[test]
    fn validate_reaction_scope_blocks_cross_scope_private_urls_and_allows_matching_scopes() {
        let priv_relays = ["wss://relay.community.example", "https://media.community.example"];
        let post_id = "c".repeat(64);
        let author_pk = "d".repeat(64);

        let local_like = mk_event(
            KIND_REACTION,
            vec![
                vec!["-"],
                vec!["h", "general"],
                vec!["e", &post_id],
                vec!["p", &author_pk],
            ],
            "+",
        );
        assert!(validate_reaction_scope(
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &local_like,
            &priv_relays,
            "t-like-local-ok"
        )
        .is_ok());

        let public_like = mk_event(
            KIND_REACTION,
            vec![vec!["e", &post_id], vec!["p", &author_pk]],
            "+",
        );
        // LocalCommunity -> PublicInternational MUST fail closed even without ["-"]
        assert_eq!(
            validate_reaction_scope(
                RelayScope::LocalCommunity,
                RelayScope::PublicInternational,
                &public_like,
                &priv_relays,
                "t-like-cross-leak"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        // PublicInternational -> LocalCommunity blocked fail-closed
        assert_eq!(
            validate_reaction_scope(
                RelayScope::PublicInternational,
                RelayScope::LocalCommunity,
                &local_like,
                &priv_relays,
                "t-like-rev-leak"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        // PublicInternational -> PublicInternational clean kind:7 allowed
        assert!(validate_reaction_scope(
            RelayScope::PublicInternational,
            RelayScope::PublicInternational,
            &public_like,
            &priv_relays,
            "t-like-pub-ok"
        )
        .is_ok());

        // PublicInternational kind:7 leaking private relay/Blossom URL in tag or content blocked
        let leaky_pub_like = mk_event(
            KIND_REACTION,
            vec![
                vec!["e", &post_id, "wss://relay.community.example"],
                vec!["p", &author_pk],
            ],
            "+",
        );
        assert_eq!(
            validate_reaction_scope(
                RelayScope::PublicInternational,
                RelayScope::PublicInternational,
                &leaky_pub_like,
                &priv_relays,
                "t-like-priv-url"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        // Non-kind:7 rejected fail-closed
        let wrong_kind = mk_event(KIND_REPOST, vec![vec!["-"], vec!["e", &post_id]], "+");
        assert_eq!(
            validate_reaction_scope(
                RelayScope::LocalCommunity,
                RelayScope::LocalCommunity,
                &wrong_kind,
                &priv_relays,
                "t-like-wrong-kind"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayScopeLeakBlocked
        );
    }

    #[test]
    fn sec_d_01_public_kind0_blocks_forbidden_keys_invalid_json_escapes_and_cross_scheme_hosts() {
        let priv_origins = [
            "wss://relay.kijiji.example",
            "https://media.kijiji.example",
        ];

        // 1. Clean PublicInternational kind:0 passes
        let clean_k0 = mk_event(
            KIND_PROFILE_METADATA,
            vec![],
            r#"{"name":"alice","display_name":"Alice","picture":"https://blossom.primal.net/a.jpg","lud16":"alice@getalby.com"}"#,
        );
        assert!(validate_outbound_scope(
            &clean_k0,
            RelayScope::PublicInternational,
            RelayScope::PublicInternational,
            &priv_origins,
            "t-secd01-ok"
        )
        .is_ok());

        // 2. Non-JSON and non-object kind:0 fail closed
        for bad_content in ["not-json", "[1,2,3]", "\"string\"", "123", "null"] {
            let ev = mk_event(KIND_PROFILE_METADATA, vec![], bad_content);
            assert_eq!(
                validate_outbound_scope(
                    &ev,
                    RelayScope::PublicInternational,
                    RelayScope::PublicInternational,
                    &priv_origins,
                    "t-secd01-bad-json"
                )
                .unwrap_err()
                .code,
                ErrorCode::RelayScopeLeakBlocked,
                "expected fail-closed on non-object kind:0 content: {bad_content}"
            );
        }

        // 3. Every forbidden community-only key (including mixed-case variants) rejected when non-null
        for forbidden_payload in [
            r#"{"name":"alice","neighborhood_label":"Westside"}"#,
            r#"{"name":"alice","Neighborhood_Label":""}"#,
            r#"{"name":"alice","linked_shop_pubkey":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
            r#"{"name":"alice","LINKED_OWNER_PUBKEY":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#,
            r#"{"name":"alice","kijiji_slot":"shop"}"#,
            r#"{"name":"alice","is_shop_profile":false}"#,
            r#"{"name":"alice","role_badge":"VerifiedMerchant"}"#,
        ] {
            let ev = mk_event(KIND_PROFILE_METADATA, vec![], forbidden_payload);
            assert_eq!(
                validate_outbound_scope(
                    &ev,
                    RelayScope::PublicInternational,
                    RelayScope::PublicInternational,
                    &priv_origins,
                    "t-secd01-forbidden-key"
                )
                .unwrap_err()
                .code,
                ErrorCode::RelayScopeLeakBlocked,
                "expected forbidden kind:0 key blocked: {forbidden_payload}"
            );
        }

        // 4. ["kijiji_slot", ...] tag blocked on PublicInternational kind:0
        let tagged_k0 = mk_event(
            KIND_PROFILE_METADATA,
            vec![vec!["kijiji_slot", "shop"]],
            r#"{"name":"alice"}"#,
        );
        assert_eq!(
            validate_outbound_scope(
                &tagged_k0,
                RelayScope::PublicInternational,
                RelayScope::PublicInternational,
                &priv_origins,
                "t-secd01-slot-tag"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        // 5. JSON-escaped private media/relay URLs (`\/`, `\u002f`, unicode-escaped host char) blocked
        for escaped_payload in [
            r#"{"name":"alice","picture":"https:\/\/media.kijiji.example\/avatar.png"}"#,
            r#"{"name":"alice","picture":"https:\u002f\u002fmedia.kijiji.example\u002favatar.png"}"#,
            r#"{"name":"alice","picture":"https://media.kijiji.\u0065xample/avatar.png"}"#,
        ] {
            let ev = mk_event(KIND_PROFILE_METADATA, vec![], escaped_payload);
            assert_eq!(
                validate_outbound_scope(
                    &ev,
                    RelayScope::PublicInternational,
                    RelayScope::PublicInternational,
                    &priv_origins,
                    "t-secd01-escaped"
                )
                .unwrap_err()
                .code,
                ErrorCode::RelayScopeLeakBlocked,
                "expected JSON-escaped private origin blocked: {escaped_payload}"
            );
        }

        // 6. Cross-scheme private relay host (`https://`, `http://`, `ws://`, `@<host>`, bare host) blocked
        for cross_scheme_payload in [
            r#"{"name":"alice","website":"https://relay.kijiji.example/about"}"#,
            r#"{"name":"alice","website":"http://relay.kijiji.example:8080/x"}"#,
            r#"{"name":"alice","about":"find me at ws://relay.kijiji.example"}"#,
            r#"{"name":"alice","lud16":"alice@relay.kijiji.example"}"#,
            r#"{"name":"alice","nip05":"alice@relay.kijiji.example"}"#,
            r#"{"name":"alice","about":"join relay.kijiji.example today"}"#,
        ] {
            let ev = mk_event(KIND_PROFILE_METADATA, vec![], cross_scheme_payload);
            assert_eq!(
                validate_outbound_scope(
                    &ev,
                    RelayScope::PublicInternational,
                    RelayScope::PublicInternational,
                    &priv_origins,
                    "t-secd01-cross-scheme"
                )
                .unwrap_err()
                .code,
                ErrorCode::RelayScopeLeakBlocked,
                "expected cross-scheme private host blocked: {cross_scheme_payload}"
            );
        }

        // 7. Unrelated superstring / different domain must NOT false-positive
        let unrelated_k0 = mk_event(
            KIND_PROFILE_METADATA,
            vec![],
            r#"{"name":"alice","website":"https://notrelay.kijiji.example/bio","about":"also relay.kijiji.example.org"}"#,
        );
        assert!(validate_outbound_scope(
            &unrelated_k0,
            RelayScope::PublicInternational,
            RelayScope::PublicInternational,
            &priv_origins,
            "t-secd01-no-false-positive"
        )
        .is_ok());
    }
}
