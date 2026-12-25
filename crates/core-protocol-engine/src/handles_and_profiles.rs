//! Tier-1 Zero-I/O Handle Normalization, Anti-Squatting Confusables & Unified `kind: 0` Profile Hygiene
//! (`crates/core-protocol-engine/src/handles_and_profiles.rs`, `SEC-P4S5-03`, `SEC-P4S5-05`, `SEC-P4S5-08`).

use crate::classroom::reject_raw_html_or_script;
use core_redaction::contains_gps_pattern;
use core_types::{
    CircularEconomyNip11V1, CommunityLnurlMode, DomainError, ErrorCode, NostrEventEnvelope,
    NostrProfileMetadata, RelayScope, DEFAULT_PLATFORM_LNURL_DOMAIN, HANDLE_MAX_LEN,
    HANDLE_MIN_LEN,
};

const MODULE_BOUNDARY: &str = "core-protocol-engine::handles_and_profiles";

/// Canonical reserved handles blocked fail-closed (including `handle_skeleton` & `confusable_skeleton`
/// matches — `LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md` §2.4 #2, `SEC-P4S5-08`).
pub const RESERVED_HANDLES: &[&str] = &[
    // Governance & Safety
    "admin",
    "administrator",
    "root",
    "system",
    "sysadmin",
    "owner",
    "board",
    "steward",
    "stewards",
    "moderator",
    "mod",
    "mods",
    "staff",
    "official",
    "verified",
    "security",
    "trust",
    "safety",
    "compliance",
    "abuse",
    "support",
    "help",
    "helpdesk",
    "postmaster",
    "webmaster",
    "hostmaster",
    "noreply",
    "info",
    "contact",
    "billing",
    // Protocol & Infrastructure
    "api",
    "www",
    "mail",
    "relay",
    "blossom",
    "media",
    "pay",
    "zap",
    "zaps",
    "wallet",
    "spark",
    "breez",
    "nostr",
    "lnurl",
    "pos",
    "cashier",
    "merchant",
    "merchants",
    "shop",
    "shops",
    "store",
    "market",
    "marketplace",
    "classroom",
    "educator",
    "educators",
    "school",
    "treasury",
    "vault",
    "escrow",
    "donate",
    "donations",
    "grant",
    "grants",
    "fund",
    "funds",
    "community",
    "townsquare",
    "announcements",
    "news",
    "events",
    "bot",
    "ai",
    "assistant",
    // Brand & Mockup Default Fallback
    "bitcoin",
    "bitcoinbabies",
    "kijiji",
];

const FORBIDDEN_HANDLE_PREFIXES: &[&str] = &[
    "npub1",
    "nsec1",
    "ncryptsec1",
    "lnbc",
    "lntb",
    "lnbcrt",
    "lnurl1",
    "bc1",
    "spark1",
];

const MAX_DISPLAY_NAME_CHARS: usize = 64;
const MAX_ABOUT_CHARS: usize = 500;
const MAX_NEIGHBORHOOD_CHARS: usize = 64;
const MAX_WEBSITE_LEN: usize = 256;

/// Strips `.`, `_`, and `-` from a lowercase ASCII handle into its canonical uniqueness skeleton.
#[must_use]
pub fn handle_skeleton(normalized: &str) -> String {
    normalized
        .chars()
        .filter(|c| !matches!(c, '.' | '_' | '-'))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Deterministic ASCII visual-lookalike skeleton defeating `adm1n`, `5teward`, `m4magrace` (`SEC-P4S5-08`).
/// Applies [`handle_skeleton`] then folds: `0 -> o`, `1 -> l`, `i -> l`, `3 -> e`, `5 -> s`, `4 -> a`.
#[must_use]
pub fn confusable_skeleton(normalized: &str) -> String {
    handle_skeleton(normalized)
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' | 'i' => 'l',
            '3' => 'e',
            '5' => 's',
            '4' => 'a',
            other => other,
        })
        .collect()
}

/// Normalizes and strictly validates a candidate community handle (`3..=32` ASCII `a-z0-9._-`,
/// no non-ASCII homoglyphs, no leading/trailing/consecutive punctuation, no pure digits,
/// no key/invoice prefixes, and zero `RESERVED_HANDLES` / `confusable_skeleton` collisions).
pub fn normalize_and_validate_handle(raw: &str, trace_id: &str) -> Result<String, DomainError> {
    normalize_and_validate_handle_for_community(raw, None, trace_id)
}

/// Same as [`normalize_and_validate_handle`], also reserving the active community slug (and its
/// leading slug label when hyphenated, e.g., `kimbo-ruiru` -> `kimboruiru` & `kimbo`).
pub fn normalize_and_validate_handle_for_community(
    raw: &str,
    community_slug: Option<&str>,
    trace_id: &str,
) -> Result<String, DomainError> {
    if !raw.is_ascii() {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("non-ASCII handle characters forbidden (anti-homoglyph)"),
        );
    }

    let trimmed = raw.trim();
    if trimmed.len() < HANDLE_MIN_LEN || trimmed.len() > HANDLE_MAX_LEN {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("handle length must be 3..=32 ASCII characters"),
        );
    }

    let norm = trimmed.to_ascii_lowercase();
    let bytes = norm.as_bytes();

    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("handle must contain only ASCII a-z, 0-9, '.', '_', or '-'"),
        );
    }

    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit())
        || !(last.is_ascii_lowercase() || last.is_ascii_digit())
    {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("handle must start and end with ASCII alphanumeric character"),
        );
    }

    for pair in bytes.windows(2) {
        let a_punct = matches!(pair[0], b'.' | b'_' | b'-');
        let b_punct = matches!(pair[1], b'.' | b'_' | b'-');
        if a_punct && b_punct {
            return Err(
                DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                    .with_detail("consecutive punctuation forbidden in handle"),
            );
        }
    }

    if bytes.iter().all(u8::is_ascii_digit) {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("purely numeric handles are forbidden"),
        );
    }

    if FORBIDDEN_HANDLE_PREFIXES
        .iter()
        .any(|prefix| norm.starts_with(prefix))
    {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("cryptographic key or payment prefix forbidden as handle"),
        );
    }

    let skel = handle_skeleton(&norm);
    let conf = confusable_skeleton(&norm);

    for &reserved in RESERVED_HANDLES {
        if norm == reserved
            || skel == handle_skeleton(reserved)
            || conf == confusable_skeleton(reserved)
        {
            return Err(DomainError::new(
                ErrorCode::HandleReservedOrImpersonation,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("handle collides with reserved governance/infrastructure/brand term"));
        }
    }

    if let Some(slug) = community_slug {
        let slug_norm = slug.trim().to_ascii_lowercase();
        if !slug_norm.is_empty() {
            if skel == handle_skeleton(&slug_norm) || conf == confusable_skeleton(&slug_norm) {
                return Err(DomainError::new(
                    ErrorCode::HandleReservedOrImpersonation,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("handle collides with active community slug"));
            }
            if let Some((lead, _)) = slug_norm.split_once('-') {
                if lead.len() >= HANDLE_MIN_LEN
                    && (skel == handle_skeleton(lead) || conf == confusable_skeleton(lead))
                {
                    return Err(DomainError::new(
                        ErrorCode::HandleReservedOrImpersonation,
                        MODULE_BOUNDARY,
                        trace_id,
                    )
                    .with_detail("handle collides with active community short name"));
                }
            }
        }
    }

    Ok(norm)
}

/// Checks canonical 64-character lowercase hexadecimal encoding.
#[must_use]
pub fn is_canonical_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a strict public lowercase FQDN (`SEC-P4S5-03`, `SEC-P4S6-SPEC-09`):
/// delegates directly to canonical [`crate::ssrf::is_valid_public_fqdn`].
#[must_use]
pub fn is_valid_public_fqdn(domain: &str) -> bool {
    crate::ssrf::is_valid_public_fqdn(domain)
}

/// Resolves the canonical default `(CommunityLnurlMode, domain)` for permanent Kijiji identity
/// provisioning (`ADR-0006` §8 Amendment 1, `ARCH-M2S3-001` §1.4).
/// ALWAYS returns `(CommunityLnurlMode::SharedFallbackDomain, DEFAULT_PLATFORM_LNURL_DOMAIN)` so
/// every member and merchant receives a permanent portable Kijiji address first, regardless of
/// whether the active community also advertises an optional Mode A/B alias domain.
#[must_use]
pub fn resolve_effective_lnurl_domain(
    _nip11: &CircularEconomyNip11V1,
) -> (CommunityLnurlMode, String) {
    (
        CommunityLnurlMode::SharedFallbackDomain,
        DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
    )
}

/// Resolves an optional community-branded LNURL alias `(CommunityLnurlMode, domain)` from a
/// Community Relay's `NIP-11` document (`ADR-0006` §8 Amendment 1, `ARCH-M2S3-001` §1.4).
/// Returns `Some((mode, domain_lower))` strictly when `mode != SharedFallbackDomain`,
/// `lnurl_domain` is a valid public FQDN, and it differs from `DEFAULT_PLATFORM_LNURL_DOMAIN`.
#[must_use]
pub fn resolve_optional_community_alias_domain(
    nip11: &CircularEconomyNip11V1,
) -> Option<(CommunityLnurlMode, String)> {
    let lp = nip11.circular_economy_profile.lnurl_profile.as_ref()?;
    let domain_lower = lp.lnurl_domain.trim().to_ascii_lowercase();
    if lp.mode != CommunityLnurlMode::SharedFallbackDomain
        && is_valid_public_fqdn(&domain_lower)
        && !domain_lower.eq_ignore_ascii_case(DEFAULT_PLATFORM_LNURL_DOMAIN)
    {
        Some((lp.mode, domain_lower))
    } else {
        None
    }
}

/// Returns `true` if `s` contains disallowed ASCII control characters or Unicode BiDi override,
/// BiDi isolate, or zero-width characters (`SEC-P4S5-08`).
#[must_use]
pub fn has_forbidden_control_or_bidi(s: &str, allow_newline: bool) -> bool {
    for ch in s.chars() {
        let cp = ch as u32;
        if cp <= 0x1F {
            if !(allow_newline && ch == '\n') {
                return true;
            }
        } else if cp == 0x7F
            || matches!(
                ch,
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{FEFF}'
            )
        {
            return true;
        }
    }
    false
}

/// Validates a strict public-FQDN `https://` URL on port 443 with zero `@`, `\`, `#`, control/BiDi
/// characters, private/internal domains, Punycode, or GPS coordinates (`SEC-P4S5-03`, `SEC-P4S5-08`).
/// Returns the canonical lowercase `(host, full_trimmed_url)`.
pub fn validate_public_https_url(
    raw: &str,
    trace_id: &str,
) -> Result<(String, String), DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_WEBSITE_LEN
        || has_forbidden_control_or_bidi(trimmed, false)
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#')
    {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("URL contains forbidden characters, fragment '#', or exceeds length"),
        );
    }

    if contains_gps_pattern(&trimmed.to_ascii_lowercase()) {
        return Err(
            DomainError::new(ErrorCode::ZeroGpsViolation, MODULE_BOUNDARY, trace_id)
                .with_detail("GPS pattern forbidden in profile URL"),
        );
    }

    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("only lowercase https:// URLs are permitted"),
        );
    };

    let authority = match rest.find(['/', '?']) {
        Some(idx) => &rest[..idx],
        None => rest,
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("empty host or embedded credentials '@' forbidden in URL"),
        );
    }

    let (host_raw, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(DomainError::new(
                ErrorCode::ProfileMetadataInvalid,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("IPv6 literals or malformed authority forbidden"));
        }
        let parsed_port = p_str.parse::<u16>().map_err(|_| {
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid port in URL")
        })?;
        (h, parsed_port)
    } else {
        (authority, 443u16)
    };

    if port != 443 {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("only HTTPS port 443 is permitted"),
        );
    }

    let host_lower = host_raw.to_ascii_lowercase();
    if !is_valid_public_fqdn(&host_lower) {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("URL host must be a valid public FQDN (no local/internal/IP/xn--)"),
        );
    }

    Ok((host_lower, trimmed.to_string()))
}

/// Validates a `lud16` or `nip05` Lightning/Nostr identifier (`user@public.fqdn`).
pub fn validate_lud16_format(raw: &str, trace_id: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.is_ascii()
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('\\')
    {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("malformed lud16 / nip05 identifier"),
        );
    }

    let lower = trimmed.to_ascii_lowercase();
    let Some((user, domain)) = lower.split_once('@') else {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("lud16 / nip05 must contain '@'"),
        );
    };

    if domain.contains('@')
        || user.is_empty()
        || user.len() > 64
        || user.starts_with('.')
        || user.ends_with('.')
        || user.contains("..")
        || !user
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
        || !is_valid_public_fqdn(domain)
    {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid lud16 / nip05 username or public FQDN domain"),
        );
    }

    Ok(lower)
}

/// Validates unified `kind: 0` [`NostrProfileMetadata`] against HTML/script injection, ASCII control
/// & Unicode BiDi overrides, Zero-GPS invariants, community Blossom origin pinning, `NEG-01` scope
/// separation, strict `https://` port 443 `website` hygiene, and `lud16`/`nip05` grammar (`SEC-P4S5-08`).
pub fn validate_profile_metadata(
    profile: &NostrProfileMetadata,
    scope: RelayScope,
    community_blossom_origin: Option<&str>,
    trace_id: &str,
) -> Result<(), DomainError> {
    if !profile.name.is_empty() {
        normalize_and_validate_handle(&profile.name, trace_id)?;
    } else {
        return Err(
            DomainError::new(ErrorCode::HandleFormatInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("profile name/handle must not be empty"),
        );
    }

    let disp = profile.display_name.trim();
    if disp.is_empty() || disp.chars().count() > MAX_DISPLAY_NAME_CHARS {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("display_name must be 1..=64 characters"),
        );
    }
    if has_forbidden_control_or_bidi(&profile.display_name, false) {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("display_name contains forbidden control or Unicode BiDi characters"),
        );
    }
    reject_raw_html_or_script(&profile.display_name, trace_id).map_err(|_| {
        DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
            .with_detail("HTML/script rejected in display_name")
    })?;
    if contains_gps_pattern(&profile.display_name.to_ascii_lowercase()) {
        return Err(
            DomainError::new(ErrorCode::ZeroGpsViolation, MODULE_BOUNDARY, trace_id)
                .with_detail("GPS pattern forbidden in display_name"),
        );
    }

    if profile.about.chars().count() > MAX_ABOUT_CHARS {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("about bio exceeds 500 characters"),
        );
    }
    if has_forbidden_control_or_bidi(&profile.about, true) {
        return Err(
            DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                .with_detail("about contains forbidden control or Unicode BiDi characters"),
        );
    }
    reject_raw_html_or_script(&profile.about, trace_id).map_err(|_| {
        DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
            .with_detail("HTML/script rejected in about")
    })?;
    if contains_gps_pattern(&profile.about.to_ascii_lowercase()) {
        return Err(
            DomainError::new(ErrorCode::ZeroGpsViolation, MODULE_BOUNDARY, trace_id)
                .with_detail("GPS pattern forbidden in about"),
        );
    }

    if let Some(ref lbl) = profile.neighborhood_label {
        if !lbl.is_empty() {
            if scope == RelayScope::PublicInternational {
                return Err(DomainError::new(
                    ErrorCode::RelayScopeLeakBlocked,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("neighborhood_label must be omitted on PublicInternational profiles"));
            }
            if lbl.chars().count() > MAX_NEIGHBORHOOD_CHARS
                || has_forbidden_control_or_bidi(lbl, false)
            {
                return Err(DomainError::new(
                    ErrorCode::ProfileMetadataInvalid,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("neighborhood_label exceeds 64 chars or contains control/BiDi chars"));
            }
            reject_raw_html_or_script(lbl, trace_id).map_err(|_| {
                DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                    .with_detail("HTML/script rejected in neighborhood_label")
            })?;
            if contains_gps_pattern(&lbl.to_ascii_lowercase()) {
                return Err(
                    DomainError::new(ErrorCode::ZeroGpsViolation, MODULE_BOUNDARY, trace_id)
                        .with_detail("GPS pattern forbidden in neighborhood_label"),
                );
            }
        }
    }

    let pinned_blossom_host = match community_blossom_origin {
        Some(origin) => Some(validate_public_https_url(origin, trace_id)?.0),
        None => None,
    };

    for media_url in [profile.picture.as_deref(), profile.banner.as_deref()]
        .into_iter()
        .flatten()
    {
        if media_url.is_empty() {
            continue;
        }
        let (media_host, _) = validate_public_https_url(media_url, trace_id)?;
        if let Some(ref blossom_host) = pinned_blossom_host {
            match scope {
                RelayScope::LocalCommunity => {
                    if &media_host != blossom_host {
                        return Err(DomainError::new(
                            ErrorCode::ProfileMetadataInvalid,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail(
                            "LocalCommunity picture/banner URL must match community Blossom origin",
                        ));
                    }
                }
                RelayScope::PublicInternational => {
                    if &media_host == blossom_host {
                        return Err(DomainError::new(
                            ErrorCode::RelayScopeLeakBlocked,
                            MODULE_BOUNDARY,
                            trace_id,
                        )
                        .with_detail(
                            "private community Blossom URL forbidden on PublicInternational profile",
                        ));
                    }
                }
            }
        }
    }

    if let Some(ref site) = profile.website {
        if !site.is_empty() {
            let _ = validate_public_https_url(site, trace_id)?;
        }
    }

    if let Some(ref lud16) = profile.lud16 {
        if !lud16.is_empty() {
            let _ = validate_lud16_format(lud16, trace_id)?;
        }
    }

    if let Some(ref nip05) = profile.nip05 {
        if !nip05.is_empty() {
            let _ = validate_lud16_format(nip05, trace_id)?;
        }
    }

    if scope == RelayScope::PublicInternational
        && (profile.linked_shop_pubkey.is_some() || profile.linked_owner_pubkey.is_some())
    {
        return Err(
            DomainError::new(ErrorCode::RelayScopeLeakBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail(
                    "linked_shop_pubkey and linked_owner_pubkey are forbidden on PublicInternational kind:0",
                ),
        );
    }

    if let Some(ref shop_pk) = profile.linked_shop_pubkey {
        if !is_canonical_hex64(shop_pk) {
            return Err(
                DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                    .with_detail("linked_shop_pubkey must be canonical 64-char lowercase hex"),
            );
        }
    }

    if let Some(ref owner_pk) = profile.linked_owner_pubkey {
        if !is_canonical_hex64(owner_pk) {
            return Err(
                DomainError::new(ErrorCode::ProfileMetadataInvalid, MODULE_BOUNDARY, trace_id)
                    .with_detail("linked_owner_pubkey must be canonical 64-char lowercase hex"),
            );
        }
    }

    Ok(())
}

/// Strict bidirectional reciprocity verifier for Personal <-> Verified Shop links (`SEC-P4S5-05`).
/// Blocks BOTH forward spoofing (`EvilUser -> Shop`) AND reverse spoofing (`EvilShop -> Steward`).
#[must_use]
pub fn is_mutual_shop_link_verified(
    personal_ev: &NostrEventEnvelope,
    shop_ev: &NostrEventEnvelope,
    shop_is_verified_merchant: bool,
    personal_is_active_member: bool,
) -> bool {
    if !shop_is_verified_merchant
        || !personal_is_active_member
        || personal_ev.kind != 0
        || shop_ev.kind != 0
        || !personal_ev.has_nip70_protected_tag()
        || !shop_ev.has_nip70_protected_tag()
        || personal_ev.pubkey.is_empty()
        || shop_ev.pubkey.is_empty()
        || personal_ev.pubkey == shop_ev.pubkey
    {
        return false;
    }

    let Ok(personal_meta) = serde_json::from_str::<NostrProfileMetadata>(&personal_ev.content)
    else {
        return false;
    };
    let Ok(shop_meta) = serde_json::from_str::<NostrProfileMetadata>(&shop_ev.content) else {
        return false;
    };

    personal_meta.linked_shop_pubkey.as_deref() == Some(shop_ev.pubkey.as_str())
        && shop_meta.linked_owner_pubkey.as_deref() == Some(personal_ev.pubkey.as_str())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn handle_normalization_blocks_reserved_confusables_homoglyphs_and_prefixes() {
        assert_eq!(normalize_and_validate_handle("Grace_W.1", "t1").unwrap(), "grace_w.1");
        assert_eq!(handle_skeleton("mama.grace_2"), "mamagrace2");
        assert_eq!(confusable_skeleton("m4m4.grac3_1"), "mamagracel");

        // Reserved & confusable lookalikes fail closed
        for bad in ["admin", "adm1n", "5teward", "tr3asury", "b1tc0in", "k1j1j1", "owner"] {
            assert_eq!(
                normalize_and_validate_handle(bad, "t-res").unwrap_err().code,
                ErrorCode::HandleReservedOrImpersonation,
                "expected reserved rejection for {bad}"
            );
        }

        // Community slug collision
        assert_eq!(
            normalize_and_validate_handle_for_community("k1mbo", Some("kimbo-ruiru"), "t-slug")
                .unwrap_err()
                .code,
            ErrorCode::HandleReservedOrImpersonation
        );

        // Homoglyphs, bad punctuation, pure digits, key prefixes fail format check
        for bad in [
            "ab",
            "m\u{0430}magrace", // Cyrillic 'а'
            ".grace",
            "grace-",
            "grace..w",
            "grace._w",
            "123456",
            "npub1abcdefg",
            "lnbc100n1p1234",
            "spark1abcdef",
        ] {
            assert_eq!(
                normalize_and_validate_handle(bad, "t-fmt").unwrap_err().code,
                ErrorCode::HandleFormatInvalid,
                "expected format rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn profile_validation_enforces_bidi_html_gps_blossom_pin_and_mutual_link() {
        let blossom = "https://media.kimbo.example";
        let mut p = NostrProfileMetadata {
            name: "grace".to_string(),
            display_name: "Grace Wanjiku".to_string(),
            about: "Fresh produce at Kimbo market".to_string(),
            picture: Some(format!("{blossom}/blossom/{}", "a".repeat(64))),
            banner: None,
            lud16: Some("grace@kijiji.app".to_string()),
            nip05: Some("grace@kimbo.example".to_string()),
            website: Some("https://kimbo.example/grace".to_string()),
            neighborhood_label: Some("Kimbo Center, Ruiru".to_string()),
            linked_shop_pubkey: Some("b".repeat(64)),
            linked_owner_pubkey: None,
        };
        assert!(validate_profile_metadata(&p, RelayScope::LocalCommunity, Some(blossom), "t-ok").is_ok());

        // External tracking pixel rejected on LocalCommunity
        p.picture = Some("https://tracker.evil.com/pixel.png".to_string());
        assert_eq!(
            validate_profile_metadata(&p, RelayScope::LocalCommunity, Some(blossom), "t-pix")
                .unwrap_err()
                .code,
            ErrorCode::ProfileMetadataInvalid
        );
        p.picture = None;

        // Unicode BiDi override rejected
        p.display_name = "Grace \u{202E}nimda".to_string();
        assert_eq!(
            validate_profile_metadata(&p, RelayScope::LocalCommunity, Some(blossom), "t-bidi")
                .unwrap_err()
                .code,
            ErrorCode::ProfileMetadataInvalid
        );
        p.display_name = "Grace Wanjiku".to_string();

        // Private .lan / xn-- website rejected
        p.website = Some("https://router.lan/admin".to_string());
        assert_eq!(
            validate_profile_metadata(&p, RelayScope::LocalCommunity, Some(blossom), "t-lan")
                .unwrap_err()
                .code,
            ErrorCode::ProfileMetadataInvalid
        );
        p.website = Some("https://xn--bcher-kva.example".to_string());
        assert_eq!(
            validate_profile_metadata(&p, RelayScope::LocalCommunity, Some(blossom), "t-idn")
                .unwrap_err()
                .code,
            ErrorCode::ProfileMetadataInvalid
        );
        p.website = None;

        // Zero-GPS in about rejected
        p.about = "Find me at -1.1483, 36.9605".to_string();
        assert_eq!(
            validate_profile_metadata(&p, RelayScope::LocalCommunity, Some(blossom), "t-gps")
                .unwrap_err()
                .code,
            ErrorCode::ZeroGpsViolation
        );
        p.about = "Fresh produce".to_string();

        // PublicInternational rejects neighborhood_label
        assert_eq!(
            validate_profile_metadata(&p, RelayScope::PublicInternational, Some(blossom), "t-pub")
                .unwrap_err()
                .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        // Bidirectional shop link verification
        let personal_pk = "a".repeat(64);
        let shop_pk = "b".repeat(64);
        let personal_ev = NostrEventEnvelope {
            id: "1".repeat(64),
            pubkey: personal_pk.clone(),
            created_at: 100,
            kind: 0,
            tags: vec![vec!["-".to_string()]],
            content: serde_json::to_string(&NostrProfileMetadata {
                name: "grace".to_string(),
                display_name: "Grace".to_string(),
                linked_shop_pubkey: Some(shop_pk.clone()),
                ..NostrProfileMetadata::default()
            })
            .unwrap(),
            sig: "0".repeat(128),
        };
        let shop_ev = NostrEventEnvelope {
            id: "2".repeat(64),
            pubkey: shop_pk.clone(),
            created_at: 100,
            kind: 0,
            tags: vec![vec!["-".to_string()]],
            content: serde_json::to_string(&NostrProfileMetadata {
                name: "mamagrace".to_string(),
                display_name: "Mama Grace Shop".to_string(),
                linked_owner_pubkey: Some(personal_pk.clone()),
                ..NostrProfileMetadata::default()
            })
            .unwrap(),
            sig: "0".repeat(128),
        };
        assert!(is_mutual_shop_link_verified(&personal_ev, &shop_ev, true, true));
        assert!(!is_mutual_shop_link_verified(&personal_ev, &shop_ev, false, true));
        assert!(!is_mutual_shop_link_verified(&personal_ev, &personal_ev, true, true));
    }

    #[test]
    fn resolve_effective_always_defaults_to_platform_domain_and_optional_alias_detects_mode_a_b() {
        use core_types::{
            BoardPolicySummary, CircularEconomyProfileV1, CommunityLnurlProfileV1,
            DirectoryCard7Fields, Nip11Limitation,
        };

        let make_nip11 = |lp: Option<CommunityLnurlProfileV1>| CircularEconomyNip11V1 {
            supported_nips: vec![1, 42, 57],
            limitation: Nip11Limitation {
                auth_required: true,
                restricted_writes: true,
            },
            circular_economy_profile: CircularEconomyProfileV1 {
                version: "1.0".to_string(),
                relay_auth_mode: "closed_nip42_req_event".to_string(),
                nip42_max_skew_seconds: 300,
                admission_modes: vec!["invite_qr".to_string()],
                blossom_url: "https://media.kilifi.example".to_string(),
                blossom_private_class: "hybrid_b1_b2".to_string(),
                steward_report_delivery: "multi_steward_fanout_nip59".to_string(),
                directory_card: DirectoryCard7Fields {
                    name: "Kilifi".to_string(),
                    welcome_summary: "Closed community".to_string(),
                    approx_member_count: 50,
                    verified_merchant_count: 5,
                    supported_languages: vec!["en".to_string()],
                    local_currency: "KES".to_string(),
                    public_classroom_preview_refs: vec![],
                },
                board_policy_summary: BoardPolicySummary {
                    merchant_max_active_discounts: 3,
                    merchant_broadcast_max_per_24h: 1,
                    merchant_discount_max_expiry_seconds: 2_592_000,
                },
                lnurl_profile: lp,
            },
        };

        let mode_a = make_nip11(Some(CommunityLnurlProfileV1 {
            mode: CommunityLnurlMode::SelfHostedCommunityLnurl,
            lnurl_domain: "kilifi.circular.example".to_string(),
            nip05_domain: None,
            authoritative_lnurl_nostr_pubkey: "a".repeat(64),
            zap_receipt_publisher_pubkey: Some("b".repeat(64)),
            expose_public_nip05: false,
            allow_custom_byo_lud16: true,
        }));
        assert_eq!(
            resolve_effective_lnurl_domain(&mode_a),
            (
                CommunityLnurlMode::SharedFallbackDomain,
                DEFAULT_PLATFORM_LNURL_DOMAIN.to_string()
            )
        );
        assert_eq!(
            resolve_optional_community_alias_domain(&mode_a),
            Some((
                CommunityLnurlMode::SelfHostedCommunityLnurl,
                "kilifi.circular.example".to_string()
            ))
        );

        let mode_b = make_nip11(Some(CommunityLnurlProfileV1 {
            mode: CommunityLnurlMode::BreezManagedCustomDomain,
            lnurl_domain: "pay.coastal.org".to_string(),
            nip05_domain: None,
            authoritative_lnurl_nostr_pubkey: "a".repeat(64),
            zap_receipt_publisher_pubkey: None,
            expose_public_nip05: false,
            allow_custom_byo_lud16: true,
        }));
        assert_eq!(
            resolve_effective_lnurl_domain(&mode_b),
            (
                CommunityLnurlMode::SharedFallbackDomain,
                DEFAULT_PLATFORM_LNURL_DOMAIN.to_string()
            )
        );
        assert_eq!(
            resolve_optional_community_alias_domain(&mode_b),
            Some((
                CommunityLnurlMode::BreezManagedCustomDomain,
                "pay.coastal.org".to_string()
            ))
        );

        // Mode C or matching platform domain or non-public FQDN yields None for optional alias
        let mode_c = make_nip11(Some(CommunityLnurlProfileV1 {
            mode: CommunityLnurlMode::SharedFallbackDomain,
            lnurl_domain: DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
            nip05_domain: None,
            authoritative_lnurl_nostr_pubkey: "a".repeat(64),
            zap_receipt_publisher_pubkey: None,
            expose_public_nip05: false,
            allow_custom_byo_lud16: true,
        }));
        assert_eq!(resolve_optional_community_alias_domain(&mode_c), None);

        let mode_b_same_as_platform = make_nip11(Some(CommunityLnurlProfileV1 {
            mode: CommunityLnurlMode::BreezManagedCustomDomain,
            lnurl_domain: DEFAULT_PLATFORM_LNURL_DOMAIN.to_string(),
            nip05_domain: None,
            authoritative_lnurl_nostr_pubkey: "a".repeat(64),
            zap_receipt_publisher_pubkey: None,
            expose_public_nip05: false,
            allow_custom_byo_lud16: true,
        }));
        assert_eq!(
            resolve_optional_community_alias_domain(&mode_b_same_as_platform),
            None
        );

        let mode_b_private_lan = make_nip11(Some(CommunityLnurlProfileV1 {
            mode: CommunityLnurlMode::BreezManagedCustomDomain,
            lnurl_domain: "relay.local".to_string(),
            nip05_domain: None,
            authoritative_lnurl_nostr_pubkey: "a".repeat(64),
            zap_receipt_publisher_pubkey: None,
            expose_public_nip05: false,
            allow_custom_byo_lud16: true,
        }));
        assert_eq!(
            resolve_optional_community_alias_domain(&mode_b_private_lan),
            None
        );
        assert_eq!(resolve_optional_community_alias_domain(&make_nip11(None)), None);
    }

    #[test]
    fn sec_d_01_public_profile_metadata_rejects_linked_shop_and_owner_pubkeys() {
        let base = NostrProfileMetadata {
            name: "alice".to_string(),
            display_name: "Alice".to_string(),
            about: "Builder".to_string(),
            ..NostrProfileMetadata::default()
        };
        assert!(validate_profile_metadata(
            &base,
            RelayScope::PublicInternational,
            None,
            "t-secd01-prof-ok"
        )
        .is_ok());

        let mut with_shop = base.clone();
        with_shop.linked_shop_pubkey = Some("a".repeat(64));
        assert_eq!(
            validate_profile_metadata(
                &with_shop,
                RelayScope::PublicInternational,
                None,
                "t-secd01-prof-shop"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayScopeLeakBlocked
        );
        // Same profile allowed on LocalCommunity
        assert!(validate_profile_metadata(
            &with_shop,
            RelayScope::LocalCommunity,
            Some("https://media.kijiji.example"),
            "t-secd01-prof-shop-local"
        )
        .is_ok());

        let mut with_owner = base;
        with_owner.linked_owner_pubkey = Some("b".repeat(64));
        assert_eq!(
            validate_profile_metadata(
                &with_owner,
                RelayScope::PublicInternational,
                None,
                "t-secd01-prof-owner"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayScopeLeakBlocked
        );
    }
}
