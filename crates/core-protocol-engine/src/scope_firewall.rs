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

            // Block leaking private community relay/Blossom URLs across kind:0, 1, 3, 5, 6, 7, 10002, 9734, 9735 (`SEC-P4S5-02`, `ADR-0006` §10.3 & §10.6)
            if matches!(
                event.kind,
                KIND_PROFILE_METADATA
                    | 1
                    | KIND_FOLLOW_LIST
                    | KIND_DELETION
                    | KIND_REPOST
                    | KIND_REACTION
                    | KIND_RELAY_LIST_METADATA
                    | KIND_ZAP_REQUEST
                    | KIND_ZAP_RECEIPT
            ) {
                for tag in &event.tags {
                    for val in tag.iter().skip(1) {
                        if contains_any_private_relay(val, known_private_community_relays) {
                            return Err(DomainError::new(
                                ErrorCode::RelayScopeLeakBlocked,
                                "core-protocol-engine::scope_firewall",
                                trace_id,
                            )
                            .with_detail("private community relay or Blossom URL blocked from PublicRelayPool"));
                        }
                    }
                }
                if contains_any_private_relay(&event.content, known_private_community_relays) {
                    return Err(DomainError::new(
                        ErrorCode::RelayScopeLeakBlocked,
                        "core-protocol-engine::scope_firewall",
                        trace_id,
                    )
                    .with_detail("private community relay or Blossom URL in event content blocked from PublicRelayPool"));
                }
            }

            // Block LocalCommunity neighborhood_label leakage in PublicInternational kind:0 (`NEG-01`)
            if event.kind == KIND_PROFILE_METADATA {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&event.content) {
                    if val
                        .get("neighborhood_label")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty())
                    {
                        return Err(DomainError::new(
                            ErrorCode::RelayScopeLeakBlocked,
                            "core-protocol-engine::scope_firewall",
                            trace_id,
                        )
                        .with_detail("neighborhood_label blocked from PublicInternational kind:0"));
                    }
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
                                .skip(1)
                                .any(|v| contains_any_private_relay(v, known_private_community_relays))
                        });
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
}
