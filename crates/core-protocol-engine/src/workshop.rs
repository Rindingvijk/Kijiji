//! Tier-1 Zero-I/O Workshop Toolbox & Settings Policy Engine
//! (`crates/core-protocol-engine/src/workshop.rs`, `ADR-0006` §11, `DAG-01`, `DAG-02`, `SEC-EXP-03`, `SEC-EXP-05`).
//!
//! Shared identically across Client (`app-runtime`) and Community Relay (`services/relay-server`):
//! - Role-gated Workshop tool intersection (`can_role_access_workshop_tool`) & `90 s` Physical QR issuance (`can_role_issue_physical_qr`).
//! - Board-signed `kind:30078` (`d = "kijiji-workshop-tools"`, `NIP-70` `["-"]`) manifest write ACL (`Owner` / `BoardAdmin` only).
//! - Strict external tool URL sandbox (`https://`, `is_valid_public_fqdn`, port `443`, `<= 1024` chars,
//!   zero userinfo/control/BiDi/raw-HTML, zero private community relay/Blossom hosts -> `RelayScopeLeakBlocked`).
//! - `SEC-EXP-03` plain-text AI response sanitizer (strips HTML tags, URI schemes, control/BiDi chars, and applies Pillar R3.3 redaction).
//! - Strict `auto_lock_seconds` allowlist `{60, 300, 900}`.

use crate::handles_and_profiles::has_forbidden_control_or_bidi;
use crate::ssrf::{is_valid_public_fqdn, REQUIRED_HTTPS_PORT};
use core_redaction::scrub_text_value;
use core_types::{CommunityRole, DomainError, ErrorCode, NostrEventEnvelope};

const MODULE_BOUNDARY: &str = "core-protocol-engine::workshop";

/// `NIP-78` application-specific data event kind used for Board-signed Workshop tool manifests (`ADR-0006` §11.1 #3).
pub const KIND_WORKSHOP_MANIFEST: u16 = 30078;

/// Canonical `d`-tag identifying the active community's Workshop manifest.
pub const WORKSHOP_MANIFEST_D_TAG: &str = "kijiji-workshop-tools";

/// Hard upper cap on Board-signed external tool links per community manifest.
pub const MAX_WORKSHOP_EXTERNAL_TOOLS: usize = 24;

/// Physical in-person QR invite nonce lifetime in seconds (`ADR-0006` §11.1 #2).
pub const PHYSICAL_QR_TTL_SECONDS: i64 = 90;

/// Maximum UTF-8 byte length for a `Local AI Assistant` prompt (`ADR-0006` §11.1 #2).
pub const MAX_AI_PROMPT_BYTES: usize = 500;

/// Maximum URL byte length accepted for a Board-signed external Workshop tool link.
const MAX_EXTERNAL_TOOL_URL_BYTES: usize = 1_024;

/// Maximum sanitized plain-text AI answer length in Unicode scalar values.
const MAX_AI_RESPONSE_CHARS: usize = 2_000;

/// URI schemes unconditionally scrubbed from AI plain-text responses (`SEC-EXP-03`).
const FORBIDDEN_AI_URI_SCHEMES: &[&str] = &[
    "https://",
    "http://",
    "nostr:",
    "lightning:",
    "javascript:",
    "data:",
    "mailto:",
    "tel:",
    "ftp://",
    "wss://",
    "ws://",
    "kijiji://",
];

/// Returns `true` ONLY when `roles` contains at least one established member role
/// (`Neighbor | ProgramMember | VerifiedMerchant | Educator | Moderator | BoardAdmin | Owner`).
/// Strictly returns `false` for empty slices, `Tourist`, `ProbationMember`, `ShopManager`,
/// and `CashierPos` (`ADR-0006` §19.1 #1, `SEC-SJ-04`).
#[must_use]
pub fn can_role_issue_physical_qr(roles: &[CommunityRole]) -> bool {
    roles.iter().any(|r| {
        matches!(
            r,
            CommunityRole::Neighbor
                | CommunityRole::ProgramMember
                | CommunityRole::VerifiedMerchant
                | CommunityRole::Educator
                | CommunityRole::Moderator
                | CommunityRole::BoardAdmin
                | CommunityRole::Owner
        )
    })
}

/// Fail-closed Workshop tool role visibility check (`ADR-0006` §11.1 #1):
/// returns `false` if either `allowed_roles` or `caller_roles` is empty, and `true` ONLY on intersection.
#[must_use]
pub fn can_role_access_workshop_tool(
    allowed_roles: &[CommunityRole],
    caller_roles: &[CommunityRole],
) -> bool {
    if allowed_roles.is_empty() || caller_roles.is_empty() {
        return false;
    }
    caller_roles.iter().any(|r| allowed_roles.contains(r))
}

fn extract_host_lower(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
    } else {
        host_port.split_once(':').map(|(h, _)| h).unwrap_or(host_port)
    };
    let lower = host.trim().to_ascii_lowercase();
    (!lower.is_empty()).then_some(lower)
}

/// Validates a Board-signed external Workshop tool URL (`ADR-0006` §11.1 #3, `SEC-EXP-05`):
/// - Enforces `https://` scheme, `is_valid_public_fqdn` host, port `443` only, `<= 1024` bytes.
/// - Rejects whitespace, userinfo (`@`), IPv6 brackets, backslashes, control/BiDi chars, raw HTML angle brackets,
///   and non-`https://` schemes (`http://`, `javascript:`, `data:`, etc.) with `ErrorCode::WalletLnurlSsrfBlocked`.
/// - Rejects any host matching `blocked_private_hosts` (accepting bare hostnames or full `wss://`/`https://` URLs)
///   with `ErrorCode::RelayScopeLeakBlocked`.
pub fn validate_external_tool_url(
    raw_url: &str,
    blocked_private_hosts: &[String],
    trace_id: &str,
) -> Result<String, DomainError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_EXTERNAL_TOOL_URL_BYTES
        || has_forbidden_control_or_bidi(trimmed, false)
        || trimmed.bytes().any(|b| {
            !(0x21..=0x7E).contains(&b) || matches!(b, b'\\' | b'<' | b'>' | b'"' | b'\'')
        })
    {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("external workshop tool URL failed length or character hygiene"),
        );
    }

    let Some(rest) = trimmed
        .get(8..)
        .filter(|_| trimmed.len() > 8 && trimmed[..8].eq_ignore_ascii_case("https://"))
    else {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("external workshop tool URL must use https:// scheme"),
        );
    };

    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
    {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("external workshop tool URL forbids empty authority, userinfo, or IPv6 literals"),
        );
    }

    let (host_raw, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(
                DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                    .with_detail("malformed host:port in external workshop tool URL"),
            );
        }
        let parsed_port = p_str.parse::<u16>().map_err(|_| {
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid port in external workshop tool URL")
        })?;
        (h, parsed_port)
    } else {
        (authority, REQUIRED_HTTPS_PORT)
    };

    if port != REQUIRED_HTTPS_PORT {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("external workshop tool URL must use HTTPS port 443 only"),
        );
    }

    let host_lower = host_raw.to_ascii_lowercase();
    if !is_valid_public_fqdn(&host_lower) {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("external workshop tool host must be a valid public FQDN"),
        );
    }

    if blocked_private_hosts
        .iter()
        .any(|entry| extract_host_lower(entry).as_deref() == Some(host_lower.as_str()))
    {
        return Err(
            DomainError::new(ErrorCode::RelayScopeLeakBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("private community relay or Blossom host is forbidden as an external workshop tool"),
        );
    }

    Ok(format!("https://{host_lower}{tail}"))
}

/// Authorizes a Board-signed `kind:30078` Workshop manifest write (`ADR-0006` §11.1 #3):
/// strictly requires `event.kind == 30078`, `d == "kijiji-workshop-tools"`, `NIP-70` `["-"]`,
/// and `Owner` or `BoardAdmin` role (fails closed with `ErrorCode::RelayChannelAclDenied` otherwise).
pub fn check_workshop_manifest_write(
    event: &NostrEventEnvelope,
    author_roles: &[CommunityRole],
    trace_id: &str,
) -> Result<(), DomainError> {
    if event.kind != KIND_WORKSHOP_MANIFEST {
        return Err(
            DomainError::new(ErrorCode::RelayChannelAclDenied, MODULE_BOUNDARY, trace_id)
                .with_detail("workshop manifest must be NIP-78 kind:30078"),
        );
    }
    if event.first_tag_value("d") != Some(WORKSHOP_MANIFEST_D_TAG) {
        return Err(
            DomainError::new(ErrorCode::RelayChannelAclDenied, MODULE_BOUNDARY, trace_id)
                .with_detail("workshop manifest requires exact d-tag 'kijiji-workshop-tools'"),
        );
    }
    if !event.has_nip70_protected_tag() {
        return Err(
            DomainError::new(ErrorCode::RelayChannelAclDenied, MODULE_BOUNDARY, trace_id)
                .with_detail("workshop manifest requires mandatory NIP-70 ['-'] tag"),
        );
    }
    let is_board_or_owner = author_roles
        .iter()
        .any(|r| matches!(r, CommunityRole::Owner | CommunityRole::BoardAdmin));
    if !is_board_or_owner {
        return Err(
            DomainError::new(ErrorCode::RelayChannelAclDenied, MODULE_BOUNDARY, trace_id)
                .with_detail("only Owner or BoardAdmin may publish kijiji-workshop-tools manifest"),
        );
    }
    Ok(())
}

fn is_forbidden_bidi_or_control(ch: char) -> bool {
    if ch == '\n' {
        return false;
    }
    let cp = ch as u32;
    ch.is_control()
        || matches!(
            cp,
            0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x2069
                | 0x061C
                | 0xFEFF
        )
}

fn strip_html_tags(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => {
                in_tag = true;
            }
            '>' => {
                if in_tag {
                    in_tag = false;
                    out.push(' ');
                }
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

fn strip_uri_schemes_from_token(token: &str) -> &str {
    let lower = token.to_ascii_lowercase();
    if FORBIDDEN_AI_URI_SCHEMES
        .iter()
        .any(|scheme| lower.contains(scheme))
    {
        "[link-removed]"
    } else {
        token
    }
}

/// Sanitizes Local AI Assistant output into strictly non-clickable, PII-free plain text (`SEC-EXP-03`):
/// 1. Strips all `<...>` HTML tags.
/// 2. Strips control characters and Unicode BiDi overrides (preserving standard `\n`).
/// 3. Scrubs `http://`, `https://`, `nostr:`, `lightning:`, `javascript:`, `data:`, and other URI schemes.
/// 4. Runs the entire output through Tier-1 Pillar R3.3 `core_redaction::scrub_text_value`.
#[must_use]
pub fn sanitize_ai_plain_text_response(raw: &str) -> String {
    let without_html = strip_html_tags(raw);
    let cleaned_chars: String = without_html
        .chars()
        .map(|c| if c == '\r' || c == '\t' { ' ' } else { c })
        .filter(|&c| !is_forbidden_bidi_or_control(c))
        .collect();

    let mut lines_out = Vec::new();
    for line in cleaned_chars.split('\n') {
        let mut tokens_out = Vec::new();
        for tok in line.split_whitespace() {
            tokens_out.push(strip_uri_schemes_from_token(tok));
        }
        let joined = tokens_out.join(" ");
        if !joined.is_empty() {
            lines_out.push(joined);
        }
    }

    let joined_all = lines_out.join("\n");
    let redacted = scrub_text_value(&joined_all).scrubbed;
    let trimmed = redacted.trim();
    if trimmed.chars().count() <= MAX_AI_RESPONSE_CHARS {
        trimmed.to_string()
    } else {
        trimmed.chars().take(MAX_AI_RESPONSE_CHARS).collect()
    }
}

/// Validates configurable Spend PIN auto-lock timeout (`ADR-0006` §11.2 #1):
/// strictly allows `{60, 300, 900}` seconds (`ErrorCode::WalletInvoiceMalformed` otherwise).
pub fn validate_auto_lock_seconds(seconds: u64, trace_id: &str) -> Result<u64, DomainError> {
    match seconds {
        60 | 300 | 900 => Ok(seconds),
        _ => Err(
            DomainError::new(ErrorCode::WalletInvoiceMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("auto_lock_seconds must be strictly 60, 300, or 900"),
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn mk_manifest_event(kind: u16, tags: Vec<Vec<&str>>) -> NostrEventEnvelope {
        NostrEventEnvelope {
            id: "1".repeat(64),
            pubkey: "2".repeat(64),
            created_at: 1_700_000_000,
            kind,
            tags: tags
                .into_iter()
                .map(|row| row.into_iter().map(ToString::to_string).collect())
                .collect(),
            content: "{}".to_string(),
            sig: "3".repeat(128),
        }
    }

    #[test]
    fn physical_qr_role_gate_denies_tourist_probation_staff_and_empty() {
        assert!(!can_role_issue_physical_qr(&[]));
        assert!(!can_role_issue_physical_qr(&[CommunityRole::Tourist]));
        assert!(!can_role_issue_physical_qr(&[CommunityRole::ProbationMember]));
        assert!(!can_role_issue_physical_qr(&[CommunityRole::ShopManager]));
        assert!(!can_role_issue_physical_qr(&[CommunityRole::CashierPos]));
        assert!(!can_role_issue_physical_qr(&[
            CommunityRole::Tourist,
            CommunityRole::ProbationMember,
            CommunityRole::ShopManager,
            CommunityRole::CashierPos,
        ]));

        for allowed in [
            CommunityRole::Neighbor,
            CommunityRole::ProgramMember,
            CommunityRole::VerifiedMerchant,
            CommunityRole::Educator,
            CommunityRole::Moderator,
            CommunityRole::BoardAdmin,
            CommunityRole::Owner,
        ] {
            assert!(
                can_role_issue_physical_qr(&[allowed]),
                "role {allowed:?} should be permitted to issue physical QR invites"
            );
        }
    }

    #[test]
    fn workshop_tool_access_fails_closed_on_empty_or_disjoint_roles() {
        assert!(!can_role_access_workshop_tool(&[], &[CommunityRole::Owner]));
        assert!(!can_role_access_workshop_tool(
            &[CommunityRole::Neighbor],
            &[]
        ));
        assert!(!can_role_access_workshop_tool(
            &[CommunityRole::VerifiedMerchant, CommunityRole::ShopManager],
            &[CommunityRole::Tourist, CommunityRole::Neighbor]
        ));
        assert!(can_role_access_workshop_tool(
            &[CommunityRole::VerifiedMerchant, CommunityRole::ShopManager],
            &[CommunityRole::Neighbor, CommunityRole::VerifiedMerchant]
        ));
    }

    #[test]
    fn external_tool_url_enforces_https_public_fqdn_port_443_and_blocks_private_hosts() {
        let blocked = vec![
            "wss://relay.community.example".to_string(),
            "https://media.community.example/".to_string(),
            "internal-hub.example".to_string(),
        ];

        assert_eq!(
            validate_external_tool_url("https://Docs.Example.ORG/handbook?lang=en", &blocked, "t-1")
                .unwrap(),
            "https://docs.example.org/handbook?lang=en"
        );
        assert_eq!(
            validate_external_tool_url("https://docs.example.org:443/guide", &blocked, "t-2")
                .unwrap(),
            "https://docs.example.org/guide"
        );

        // Private community relay or Blossom host collision -> RelayScopeLeakBlocked
        for priv_url in [
            "https://relay.community.example/admin",
            "https://media.community.example/blob",
            "https://INTERNAL-HUB.example/tools",
        ] {
            assert_eq!(
                validate_external_tool_url(priv_url, &blocked, "t-priv")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayScopeLeakBlocked
            );
        }

        // Invalid schemes, non-443 ports, userinfo, IP literals, localhost, BiDi, HTML -> WalletLnurlSsrfBlocked
        for bad in [
            "",
            "http://docs.example.org/guide",
            "javascript:alert(1)",
            "data:text/html,<h1>x</h1>",
            "https://127.0.0.1/tool",
            "https://localhost/tool",
            "https://docs.local/tool",
            "https://docs.example.org:8443/tool",
            "https://user@docs.example.org/tool",
            "https://docs.example.org/a\u{202E}b",
            "https://docs.example.org/<script>",
            "https://docs.example.org/a\\b",
        ] {
            assert_eq!(
                validate_external_tool_url(bad, &blocked, "t-bad")
                    .unwrap_err()
                    .code,
                ErrorCode::WalletLnurlSsrfBlocked,
                "expected WalletLnurlSsrfBlocked for {bad:?}"
            );
        }
    }

    #[test]
    fn workshop_manifest_write_requires_owner_or_board_admin_kind30078_d_tag_and_nip70() {
        let valid = mk_manifest_event(
            KIND_WORKSHOP_MANIFEST,
            vec![vec!["-"], vec!["d", WORKSHOP_MANIFEST_D_TAG]],
        );
        assert!(check_workshop_manifest_write(&valid, &[CommunityRole::Owner], "t-ow").is_ok());
        assert!(
            check_workshop_manifest_write(&valid, &[CommunityRole::BoardAdmin], "t-ba").is_ok()
        );

        for denied in [
            CommunityRole::Moderator,
            CommunityRole::Educator,
            CommunityRole::VerifiedMerchant,
            CommunityRole::Neighbor,
            CommunityRole::ProbationMember,
            CommunityRole::Tourist,
        ] {
            assert_eq!(
                check_workshop_manifest_write(&valid, &[denied], "t-den")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayChannelAclDenied
            );
        }

        // Missing NIP-70 ["-"]
        let no_nip70 = mk_manifest_event(
            KIND_WORKSHOP_MANIFEST,
            vec![vec!["d", WORKSHOP_MANIFEST_D_TAG]],
        );
        assert_eq!(
            check_workshop_manifest_write(&no_nip70, &[CommunityRole::Owner], "t-no70")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );

        // Wrong d-tag
        let wrong_d = mk_manifest_event(
            KIND_WORKSHOP_MANIFEST,
            vec![vec!["-"], vec!["d", "other-app"]],
        );
        assert_eq!(
            check_workshop_manifest_write(&wrong_d, &[CommunityRole::Owner], "t-wd")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );

        // Wrong kind
        let wrong_kind = mk_manifest_event(
            1,
            vec![vec!["-"], vec!["d", WORKSHOP_MANIFEST_D_TAG]],
        );
        assert_eq!(
            check_workshop_manifest_write(&wrong_kind, &[CommunityRole::Owner], "t-wk")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );
    }

    #[test]
    fn ai_plain_text_sanitizer_strips_html_uris_bidi_and_redacts_r33_secrets() {
        let raw = "<b>Hello</b> visit https://evil.example/x and http://a.example or lightning:lnbc1234567890123456789012 and nostr:npub1abc and javascript:alert(1) and data:text/html,hi\u{202E}!";
        let out = sanitize_ai_plain_text_response(raw);
        assert!(!out.contains("<b>"));
        assert!(!out.contains("https://"));
        assert!(!out.contains("http://"));
        assert!(!out.contains("lightning:"));
        assert!(!out.contains("nostr:"));
        assert!(!out.contains("javascript:"));
        assert!(!out.contains("data:"));
        assert!(!out.contains('\u{202E}'));

        let secret = "My secret is nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
        let scrubbed = sanitize_ai_plain_text_response(secret);
        assert!(!scrubbed.contains("nsec1"));
    }

    #[test]
    fn auto_lock_seconds_strictly_allows_60_300_900() {
        assert_eq!(validate_auto_lock_seconds(60, "t-60").unwrap(), 60);
        assert_eq!(validate_auto_lock_seconds(300, "t-300").unwrap(), 300);
        assert_eq!(validate_auto_lock_seconds(900, "t-900").unwrap(), 900);
        for bad in [0, 1, 59, 61, 120, 600, 901, 3600] {
            assert_eq!(
                validate_auto_lock_seconds(bad, "t-bad").unwrap_err().code,
                ErrorCode::WalletInvoiceMalformed
            );
        }
    }
}
