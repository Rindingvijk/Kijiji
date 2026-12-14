//! Tier-1 7-Point Fail-Closed Relay Boot Preflight Gate (`ADR-0004` §4.1, `NEG-02`, `SEC-P4S1-12`).
//!
//! Process MUST refuse to bind any listening socket (exiting non-zero with
//! `RELAY_FAIL_CLOSED_MISCONFIGURED`) if any mandatory closed-community security invariant
//! is unset, weakened, or misconfigured — including distinct isolated media origin (`blossom_host != wss_host`).

use core_protocol_engine::{
    directory_and_gps::{validate_directory_card, validate_nip11_compliance},
    handles_and_profiles::is_canonical_hex64,
    nip42::{validate_relay_boot_preflight, RelayBootConfig},
    ssrf::is_valid_public_fqdn,
};
use core_types::{
    BoardPolicySummary, CircularEconomyNip11V1, CircularEconomyProfileV1, CommunityLnurlMode,
    CommunityLnurlProfileV1, DirectoryCard7Fields, DomainError, ErrorCode, Nip11Limitation,
    CIRCULAR_ECONOMY_PROFILE_VERSION, MERCHANT_BROADCAST_MAX_PER_24H,
    MERCHANT_DISCOUNT_MAX_EXPIRY_SECONDS, MERCHANT_MAX_ACTIVE_DISCOUNTS, NIP42_MAX_SKEW_SECONDS,
    REQUIRED_SUPPORTED_NIPS,
};

/// Default minimum LNURL-pay sendable amount (`1_000` msat = 1 sat, `SEC-P4S6-SPEC-06`).
pub const DEFAULT_LNURL_MIN_SENDABLE_MSATS: u64 = 1_000;
/// Default maximum LNURL-pay sendable amount (`10_000_000_000` msat = 10M sats, `SEC-P4S6-SPEC-06`).
pub const DEFAULT_LNURL_MAX_SENDABLE_MSATS: u64 = 10_000_000_000;
/// Hard lower ceiling on LNURL-pay sendable amount (`1_000` msat = 1 sat).
pub const MIN_ALLOWED_LNURL_SENDABLE_MSATS: u64 = 1_000;
/// Hard upper ceiling on LNURL-pay sendable amount (`100_000_000_000` msat = 100M sats = 1 BTC).
pub const MAX_ALLOWED_LNURL_SENDABLE_MSATS: u64 = 100_000_000_000;

/// Complete validated runtime configuration for a Community Relay + Embedded Blossom node.
#[derive(Debug, Clone)]
pub struct RelayServerConfig {
    pub community_slug: String,
    pub boot: RelayBootConfig,
    pub blossom_url: String,
    pub max_connections_per_pubkey: usize,
    pub events_per_minute_per_pubkey: usize,
    pub pre_auth_timeout_secs: u64,
    pub enforce_blossom_host_header: bool,
    pub allow_shop_manager_in_merchants: bool,
    pub directory_card: DirectoryCard7Fields,
    pub lnurl_profile: Option<CommunityLnurlProfileV1>,
    pub lnurl_min_sendable_msats: u64,
    pub lnurl_max_sendable_msats: u64,
}

/// Output of [`parse_lnurl_env_config`] separating optional NIP-11 `lnurl_profile` from
/// server-side `minSendable`/`maxSendable` bounds (preserving strict `#[serde(deny_unknown_fields)]`
/// compatibility on `CommunityLnurlProfileV1` — `SEC-P4S6-SPEC-06`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLnurlEnv {
    pub profile: Option<CommunityLnurlProfileV1>,
    pub min_sendable_msats: u64,
    pub max_sendable_msats: u64,
}

/// Validates whole-satoshi LNURL-pay sendable bounds (`1_000 <= min <= max <= 100_000_000_000`
/// and both whole multiples of `1_000` msat). Never echoes raw values in `safe_detail`.
pub fn validate_lnurl_sendable_bounds(
    min_sendable_msats: u64,
    max_sendable_msats: u64,
    trace_id: &str,
) -> Result<(), DomainError> {
    if min_sendable_msats < MIN_ALLOWED_LNURL_SENDABLE_MSATS
        || max_sendable_msats > MAX_ALLOWED_LNURL_SENDABLE_MSATS
        || min_sendable_msats > max_sendable_msats
        || min_sendable_msats % 1_000 != 0
        || max_sendable_msats % 1_000 != 0
    {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail(
            "LNURL min/max sendable msats must be whole-sat multiples within 1_000..=100_000_000_000 with min <= max",
        ));
    }
    Ok(())
}

fn parse_strict_public_fqdn(
    raw: &str,
    detail: &'static str,
    trace_id: &str,
) -> Result<String, DomainError> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail(detail));
    }
    let lower = raw.to_ascii_lowercase();
    if !is_valid_public_fqdn(&lower) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail(detail));
    }
    Ok(lower)
}

fn parse_strict_bool(
    raw: &str,
    detail: &'static str,
    trace_id: &str,
) -> Result<bool, DomainError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail(detail)),
    }
}

fn parse_strict_u64(
    raw: &str,
    detail: &'static str,
    trace_id: &str,
) -> Result<u64, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail(detail));
    }
    trimmed.parse::<u64>().map_err(|_| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail(detail)
    })
}

/// Pure, fail-closed `PCA_LNURL_*` boot environment parser (`SEC-P4S5-CODE-06 (d)`, `SEC-P4S6-SPEC-06`):
/// - Returns `Ok(ParsedLnurlEnv { profile: None, min_sendable_msats: 1_000, max_sendable_msats: 10_000_000_000 })`
///   STRICTLY when ALL 9 `PCA_LNURL_*` variables are unset (`None`).
/// - If ANY `PCA_LNURL_*` variable is set (even empty string `""` or whitespace!), activates strict
///   mode and fails closed (`RelayFailClosedMisconfigured`, ZERO raw env value echo) on any missing,
///   empty, malformed, or mode-incompatible field.
pub fn parse_lnurl_env_config<F: Fn(&str) -> Option<String>>(
    get_env: F,
    trace_id: &str,
) -> Result<ParsedLnurlEnv, DomainError> {
    let raw_mode = get_env("PCA_LNURL_MODE");
    let raw_domain = get_env("PCA_LNURL_DOMAIN");
    let raw_nip05_domain = get_env("PCA_LNURL_NIP05_DOMAIN");
    let raw_nostr_pubkey = get_env("PCA_LNURL_NOSTR_PUBKEY");
    let raw_zap_publisher_pubkey = get_env("PCA_LNURL_ZAP_PUBLISHER_PUBKEY");
    let raw_expose_nip05 = get_env("PCA_LNURL_EXPOSE_PUBLIC_NIP05");
    let raw_allow_byo = get_env("PCA_LNURL_ALLOW_CUSTOM_BYO");
    let raw_min_msats = get_env("PCA_LNURL_MIN_SENDABLE_MSATS");
    let raw_max_msats = get_env("PCA_LNURL_MAX_SENDABLE_MSATS");

    let any_set = raw_mode.is_some()
        || raw_domain.is_some()
        || raw_nip05_domain.is_some()
        || raw_nostr_pubkey.is_some()
        || raw_zap_publisher_pubkey.is_some()
        || raw_expose_nip05.is_some()
        || raw_allow_byo.is_some()
        || raw_min_msats.is_some()
        || raw_max_msats.is_some();

    if !any_set {
        return Ok(ParsedLnurlEnv {
            profile: None,
            min_sendable_msats: DEFAULT_LNURL_MIN_SENDABLE_MSATS,
            max_sendable_msats: DEFAULT_LNURL_MAX_SENDABLE_MSATS,
        });
    }

    let mode_str = raw_mode.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    let mode = match mode_str.as_str() {
        "mode_a" | "self_hosted_community_lnurl" => CommunityLnurlMode::SelfHostedCommunityLnurl,
        "mode_b" | "breez_managed_custom_domain" => CommunityLnurlMode::BreezManagedCustomDomain,
        "mode_c" | "shared_fallback_domain" => CommunityLnurlMode::SharedFallbackDomain,
        _ => {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::startup_preflight",
                trace_id,
            )
            .with_detail(
                "PCA_LNURL_MODE is required and must be mode_a|mode_b|mode_c or canonical enum name",
            ));
        }
    };

    let domain_raw = raw_domain.ok_or_else(|| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_LNURL_DOMAIN is required when PCA_LNURL_* is configured")
    })?;
    let lnurl_domain = parse_strict_public_fqdn(
        &domain_raw,
        "PCA_LNURL_DOMAIN must be a valid public lowercase FQDN without whitespace, port, or path",
        trace_id,
    )?;

    let nip05_domain = match raw_nip05_domain {
        None => None,
        Some(raw) => Some(parse_strict_public_fqdn(
            &raw,
            "PCA_LNURL_NIP05_DOMAIN must be a valid public lowercase FQDN when set",
            trace_id,
        )?),
    };

    let authoritative_lnurl_nostr_pubkey = raw_nostr_pubkey.ok_or_else(|| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_LNURL_NOSTR_PUBKEY is required when PCA_LNURL_* is configured")
    })?;
    if !is_canonical_hex64(&authoritative_lnurl_nostr_pubkey) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_LNURL_NOSTR_PUBKEY must be canonical 64-char lowercase hex"));
    }

    let zap_receipt_publisher_pubkey = match mode {
        CommunityLnurlMode::SelfHostedCommunityLnurl => {
            let pub_pk = raw_zap_publisher_pubkey.ok_or_else(|| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::startup_preflight",
                    trace_id,
                )
                .with_detail("PCA_LNURL_ZAP_PUBLISHER_PUBKEY is required in Mode A")
            })?;
            if !is_canonical_hex64(&pub_pk) {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::startup_preflight",
                    trace_id,
                )
                .with_detail(
                    "PCA_LNURL_ZAP_PUBLISHER_PUBKEY must be canonical 64-char lowercase hex",
                ));
            }
            Some(pub_pk)
        }
        CommunityLnurlMode::BreezManagedCustomDomain | CommunityLnurlMode::SharedFallbackDomain => {
            if raw_zap_publisher_pubkey.is_some() {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::startup_preflight",
                    trace_id,
                )
                .with_detail("PCA_LNURL_ZAP_PUBLISHER_PUBKEY is forbidden in Mode B and Mode C"));
            }
            None
        }
    };

    let expose_public_nip05 = match raw_expose_nip05 {
        None => false,
        Some(raw) => parse_strict_bool(
            &raw,
            "PCA_LNURL_EXPOSE_PUBLIC_NIP05 must be strictly 'true' or 'false'",
            trace_id,
        )?,
    };

    let allow_custom_byo_lud16 = match raw_allow_byo {
        None => true,
        Some(raw) => parse_strict_bool(
            &raw,
            "PCA_LNURL_ALLOW_CUSTOM_BYO must be strictly 'true' or 'false'",
            trace_id,
        )?,
    };

    let min_sendable_msats = match raw_min_msats {
        None => DEFAULT_LNURL_MIN_SENDABLE_MSATS,
        Some(raw) => parse_strict_u64(
            &raw,
            "PCA_LNURL_MIN_SENDABLE_MSATS must be a valid base-10 u64",
            trace_id,
        )?,
    };
    let max_sendable_msats = match raw_max_msats {
        None => DEFAULT_LNURL_MAX_SENDABLE_MSATS,
        Some(raw) => parse_strict_u64(
            &raw,
            "PCA_LNURL_MAX_SENDABLE_MSATS must be a valid base-10 u64",
            trace_id,
        )?,
    };

    validate_lnurl_sendable_bounds(min_sendable_msats, max_sendable_msats, trace_id)?;

    Ok(ParsedLnurlEnv {
        profile: Some(CommunityLnurlProfileV1 {
            mode,
            lnurl_domain,
            nip05_domain,
            authoritative_lnurl_nostr_pubkey,
            zap_receipt_publisher_pubkey,
            expose_public_nip05,
            allow_custom_byo_lud16,
        }),
        min_sendable_msats,
        max_sendable_msats,
    })
}

impl RelayServerConfig {
    /// Builds the compliant `NIP-11` Circular Economy v1.0 JSON document for `GET /`.
    #[must_use]
    pub fn build_nip11_document(&self) -> CircularEconomyNip11V1 {
        CircularEconomyNip11V1 {
            supported_nips: REQUIRED_SUPPORTED_NIPS.to_vec(),
            limitation: Nip11Limitation {
                auth_required: self.boot.nip42_enforce_read,
                restricted_writes: self.boot.nip42_enforce_write,
            },
            circular_economy_profile: CircularEconomyProfileV1 {
                version: CIRCULAR_ECONOMY_PROFILE_VERSION.to_string(),
                relay_auth_mode: "closed_nip42_req_event".to_string(),
                nip42_max_skew_seconds: NIP42_MAX_SKEW_SECONDS,
                admission_modes: vec![
                    "invite_qr".to_string(),
                    "wot_vouch".to_string(),
                    "probation_lobby".to_string(),
                ],
                blossom_url: self.blossom_url.clone(),
                blossom_private_class: "hybrid_b1_b2".to_string(),
                steward_report_delivery: "multi_steward_fanout_nip59".to_string(),
                directory_card: self.directory_card.clone(),
                board_policy_summary: BoardPolicySummary {
                    merchant_max_active_discounts: MERCHANT_MAX_ACTIVE_DISCOUNTS as u32,
                    merchant_broadcast_max_per_24h: MERCHANT_BROADCAST_MAX_PER_24H as u32,
                    merchant_discount_max_expiry_seconds: MERCHANT_DISCOUNT_MAX_EXPIRY_SECONDS,
                },
                lnurl_profile: self.lnurl_profile.clone(),
            },
        }
    }
}

/// Strictly extracts lowercase bare host from an `https://` or `wss://` URL (rejecting whitespace,
/// control chars, `@`, query/fragment smuggling, or empty hosts — `SEC-P4S1-12`).
pub fn extract_strict_origin_host(
    url: &str,
    expected_scheme: &str,
    trace_id: &str,
) -> Result<String, DomainError> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("whitespace, control chars, or backslash forbidden in relay/blossom URL"));
    }
    let Some(rest) = url.strip_prefix(expected_scheme) else {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("unexpected URL scheme"));
    };
    let authority = match rest.find(['/', '?', '#']) {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("empty authority or embedded credentials forbidden"));
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("origin host must be a valid FQDN"));
    }
    Ok(host)
}

/// Validates all 7 mandatory fail-closed boot checks PLUS slug, CGNAT socket cap (`1..=5`),
/// strict distinct isolated Blossom HTTPS origin (`blossom_host != wss_host`), and Zero-GPS 7-field directory card.
pub fn run_startup_preflight(
    cfg: &RelayServerConfig,
    trace_id: &str,
) -> Result<CircularEconomyNip11V1, DomainError> {
    // 1. Core 7-point fail-closed boot gate
    validate_relay_boot_preflight(&cfg.boot, trace_id)?;

    // 2. Valid community tenant slug (`a-z0-9-`, 3..=48 chars, no leading/trailing hyphen)
    let slug = cfg.community_slug.as_str();
    let slug_ok = (3..=48).contains(&slug.len())
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !slug_ok {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("community_slug must be 3..=48 lowercase alphanumeric/hyphen chars"));
    }

    // 3. CGNAT-safe per-pubkey concurrency ceiling (`1..=5` sockets per pubkey per ADR-0004 §7 #4) & pre-AUTH timeout (`1..=60s`, `SEC-P4S1-FU2`)
    if !(1..=5).contains(&cfg.max_connections_per_pubkey)
        || cfg.events_per_minute_per_pubkey == 0
        || !(1..=60).contains(&cfg.pre_auth_timeout_secs)
    {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("rate-limiter, pre-AUTH timeout (1..=60s), or per-pubkey socket cap out of safe bounds (1..=5)"));
    }

    // 4. Isolated Blossom HTTPS origin (`ADR-0004` §4.2 #5 & `SEC-P4S1-12`: distinct host from relay WSS host!)
    let wss_host = extract_strict_origin_host(&cfg.boot.canonical_wss_url, "wss://", trace_id)?;
    let blossom_host = extract_strict_origin_host(&cfg.blossom_url, "https://", trace_id)?;
    if blossom_host == wss_host {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("blossom_url must use a distinct isolated media host (e.g. media.<community>)"));
    }

    // 5. Mandatory LNURL sendable bounds (`1_000..=100_000_000_000`, whole-sat multiples)
    //    AND optional Community LNURL & NIP-57 publisher pinning (`SEC-P4S5-01`, `SEC-P4S5-02`, `SEC-P4S6-SPEC-06`)
    validate_lnurl_sendable_bounds(
        cfg.lnurl_min_sendable_msats,
        cfg.lnurl_max_sendable_msats,
        trace_id,
    )?;

    if let Some(ref lp) = cfg.lnurl_profile {
        if !is_valid_public_fqdn(&lp.lnurl_domain) {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::startup_preflight",
                trace_id,
            )
            .with_detail("lnurl_profile.lnurl_domain must be a valid public lowercase FQDN"));
        }
        if lp.authoritative_lnurl_nostr_pubkey == cfg.boot.owner_pubkey_hex64 {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::startup_preflight",
                trace_id,
            )
            .with_detail(
                "authoritative_lnurl_nostr_pubkey must not collide with owner_pubkey_hex64",
            ));
        }
        match lp.mode {
            CommunityLnurlMode::SelfHostedCommunityLnurl => {
                if lp.lnurl_domain.eq_ignore_ascii_case(&blossom_host) {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        "relay-server::startup_preflight",
                        trace_id,
                    )
                    .with_detail(
                        "Mode A lnurl_domain must not collide with isolated blossom_url host",
                    ));
                }
                let Some(ref pub_pk) = lp.zap_receipt_publisher_pubkey else {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        "relay-server::startup_preflight",
                        trace_id,
                    )
                    .with_detail(
                        "Mode A requires non-empty zap_receipt_publisher_pubkey",
                    ));
                };
                if !is_canonical_hex64(pub_pk) || pub_pk == &cfg.boot.owner_pubkey_hex64 {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        "relay-server::startup_preflight",
                        trace_id,
                    )
                    .with_detail(
                        "Mode A zap_receipt_publisher_pubkey must be canonical 64-hex and distinct from owner_pubkey_hex64",
                    ));
                }
            }
            CommunityLnurlMode::BreezManagedCustomDomain
            | CommunityLnurlMode::SharedFallbackDomain => {
                if lp.zap_receipt_publisher_pubkey.is_some() {
                    return Err(DomainError::new(
                        ErrorCode::RelayFailClosedMisconfigured,
                        "relay-server::startup_preflight",
                        trace_id,
                    )
                    .with_detail(
                        "zap_receipt_publisher_pubkey is forbidden outside Mode A",
                    ));
                }
            }
        }
    }

    // 6. Zero-GPS 7-field directory card + full NIP-11 self-check
    validate_directory_card(&cfg.directory_card, trace_id).map_err(|_| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("boot directory_card failed Zero-GPS or 7-field schema validation")
    })?;

    let nip11 = cfg.build_nip11_document();
    validate_nip11_compliance(&nip11, trace_id).map_err(|_| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("generated NIP-11 document failed circular-economy profile v1.0 compliance")
    })?;

    Ok(nip11)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn env_from_pairs(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|&(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn base_relay_config(
        owner_pk: &str,
        parsed: ParsedLnurlEnv,
    ) -> RelayServerConfig {
        RelayServerConfig {
            community_slug: "kimbo-ruiru".to_string(),
            boot: RelayBootConfig {
                require_relay_membership: true,
                nip42_enforce_read: true,
                nip42_enforce_write: true,
                reject_legacy_nip04: true,
                canonical_wss_url: "wss://kimbo.bitcoinbabies.org".to_string(),
                rate_limiter_enabled: true,
                owner_pubkey_hex64: owner_pk.to_string(),
            },
            blossom_url: "https://media.kimbo.bitcoinbabies.org".to_string(),
            max_connections_per_pubkey: 5,
            events_per_minute_per_pubkey: 60,
            pre_auth_timeout_secs: 15,
            enforce_blossom_host_header: true,
            allow_shop_manager_in_merchants: true,
            directory_card: DirectoryCard7Fields {
                name: "Bitcoin Babies Kimbo".to_string(),
                welcome_summary: "Closed Bitcoin circular economy community.".to_string(),
                approx_member_count: 150,
                verified_merchant_count: 18,
                supported_languages: vec!["en".to_string()],
                local_currency: "KES".to_string(),
                public_classroom_preview_refs: vec![],
            },
            lnurl_profile: parsed.profile,
            lnurl_min_sendable_msats: parsed.min_sendable_msats,
            lnurl_max_sendable_msats: parsed.max_sendable_msats,
        }
    }

    #[test]
    fn all_unset_lnurl_env_vars_yield_none_profile_and_default_bounds() {
        let map: BTreeMap<&str, String> = BTreeMap::new();
        let parsed = parse_lnurl_env_config(|k| map.get(k).cloned(), "t-unset").unwrap();
        assert_eq!(parsed.profile, None);
        assert_eq!(parsed.min_sendable_msats, DEFAULT_LNURL_MIN_SENDABLE_MSATS);
        assert_eq!(parsed.max_sendable_msats, DEFAULT_LNURL_MAX_SENDABLE_MSATS);

        let cfg = base_relay_config(&"a".repeat(64), parsed);
        let nip11 = run_startup_preflight(&cfg, "t-unset-boot").unwrap();
        assert_eq!(nip11.circular_economy_profile.lnurl_profile, None);
    }

    #[test]
    fn mode_a_b_c_clean_env_configs_pass_preflight_with_defaults() {
        let owner_pk = "a".repeat(64);
        let signer_pk = "b".repeat(64);
        let distinct_pub_pk = "c".repeat(64);

        // Mode A: publisher == signer_pk (allowed per LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md:200)
        for mode_alias in ["mode_a", "self_hosted_community_lnurl", " MODE_A "] {
            let env = env_from_pairs(&[
                ("PCA_LNURL_MODE", mode_alias),
                ("PCA_LNURL_DOMAIN", "Kimbo.BitcoinBabies.org"),
                ("PCA_LNURL_NIP05_DOMAIN", "kimbo.bitcoinbabies.org"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
                ("PCA_LNURL_ZAP_PUBLISHER_PUBKEY", &signer_pk),
                ("PCA_LNURL_MIN_SENDABLE_MSATS", "2000"),
                ("PCA_LNURL_MAX_SENDABLE_MSATS", "50000000000"),
            ]);
            let parsed = parse_lnurl_env_config(|k| env.get(k).cloned(), "t-mode-a").unwrap();
            let lp = parsed.profile.as_ref().unwrap();
            assert_eq!(lp.mode, CommunityLnurlMode::SelfHostedCommunityLnurl);
            assert_eq!(lp.lnurl_domain, "kimbo.bitcoinbabies.org");
            assert_eq!(lp.nip05_domain.as_deref(), Some("kimbo.bitcoinbabies.org"));
            assert_eq!(lp.authoritative_lnurl_nostr_pubkey, signer_pk);
            assert_eq!(lp.zap_receipt_publisher_pubkey.as_deref(), Some(signer_pk.as_str()));
            assert!(!lp.expose_public_nip05);
            assert!(lp.allow_custom_byo_lud16);
            assert_eq!(parsed.min_sendable_msats, 2_000);
            assert_eq!(parsed.max_sendable_msats, 50_000_000_000);

            let cfg = base_relay_config(&owner_pk, parsed);
            let nip11 = run_startup_preflight(&cfg, "t-mode-a-boot").unwrap();
            // NIP-11 round-trip strictly preserves deny_unknown_fields compatibility!
            let json = serde_json::to_string(&nip11).unwrap();
            let decoded: CircularEconomyNip11V1 = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, nip11);
        }

        // Mode A: distinct publisher pubkey also passes
        let env_distinct = env_from_pairs(&[
            ("PCA_LNURL_MODE", "mode_a"),
            ("PCA_LNURL_DOMAIN", "pay.kimbo.bitcoinbabies.org"),
            ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
            ("PCA_LNURL_ZAP_PUBLISHER_PUBKEY", &distinct_pub_pk),
            ("PCA_LNURL_EXPOSE_PUBLIC_NIP05", "true"),
            ("PCA_LNURL_ALLOW_CUSTOM_BYO", "false"),
        ]);
        let parsed_d = parse_lnurl_env_config(|k| env_distinct.get(k).cloned(), "t-mode-a2").unwrap();
        let lp_d = parsed_d.profile.as_ref().unwrap();
        assert!(lp_d.expose_public_nip05);
        assert!(!lp_d.allow_custom_byo_lud16);
        assert_eq!(
            lp_d.zap_receipt_publisher_pubkey.as_deref(),
            Some(distinct_pub_pk.as_str())
        );
        run_startup_preflight(&base_relay_config(&owner_pk, parsed_d), "t-mode-a2-boot").unwrap();

        // Mode B & Mode C: allow_custom_byo defaults to true, zap_publisher must be absent
        for (alias, expected_mode) in [
            ("mode_b", CommunityLnurlMode::BreezManagedCustomDomain),
            ("breez_managed_custom_domain", CommunityLnurlMode::BreezManagedCustomDomain),
            ("mode_c", CommunityLnurlMode::SharedFallbackDomain),
            ("shared_fallback_domain", CommunityLnurlMode::SharedFallbackDomain),
        ] {
            let env = env_from_pairs(&[
                ("PCA_LNURL_MODE", alias),
                ("PCA_LNURL_DOMAIN", "kijiji.app"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
            ]);
            let parsed = parse_lnurl_env_config(|k| env.get(k).cloned(), "t-mode-bc").unwrap();
            let lp = parsed.profile.as_ref().unwrap();
            assert_eq!(lp.mode, expected_mode);
            assert!(lp.allow_custom_byo_lud16);
            assert!(!lp.expose_public_nip05);
            assert_eq!(lp.zap_receipt_publisher_pubkey, None);
            run_startup_preflight(&base_relay_config(&owner_pk, parsed), "t-mode-bc-boot").unwrap();
        }
    }

    #[test]
    fn partial_empty_or_malformed_lnurl_env_vars_fail_closed_without_echoing_raw_values() {
        let signer_pk = "b".repeat(64);
        let secret_canary = "SUPER_SECRET_RAW_ENV_CANARY_987654321";

        // 1. Any single var set (even empty string!) activates strict mode and fails closed
        for key in [
            "PCA_LNURL_MODE",
            "PCA_LNURL_DOMAIN",
            "PCA_LNURL_NIP05_DOMAIN",
            "PCA_LNURL_NOSTR_PUBKEY",
            "PCA_LNURL_ZAP_PUBLISHER_PUBKEY",
            "PCA_LNURL_EXPOSE_PUBLIC_NIP05",
            "PCA_LNURL_ALLOW_CUSTOM_BYO",
            "PCA_LNURL_MIN_SENDABLE_MSATS",
            "PCA_LNURL_MAX_SENDABLE_MSATS",
        ] {
            let env = env_from_pairs(&[(key, "")]);
            let err = parse_lnurl_env_config(|k| env.get(k).cloned(), "t-partial").unwrap_err();
            assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured, "key={key}");
        }

        // 2. Unknown mode / invalid domains (.onion, .local, .corp, IP, xn--, whitespace, port)
        let bad_cases: Vec<Vec<(&str, &str)>> = vec![
            vec![
                ("PCA_LNURL_MODE", secret_canary),
                ("PCA_LNURL_DOMAIN", "kijiji.app"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
            ],
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "hidden.onion"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
            ],
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "relay.local"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
            ],
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "127.0.0.1"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
            ],
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "xn--bcher-kva.example"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
            ],
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "kijiji.app:443"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
            ],
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "kijiji.app "),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
            ],
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "kijiji.app"),
                ("PCA_LNURL_NIP05_DOMAIN", ""),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
            ],
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "kijiji.app"),
                ("PCA_LNURL_NOSTR_PUBKEY", secret_canary),
            ],
            // Mode A missing zap publisher
            vec![
                ("PCA_LNURL_MODE", "mode_a"),
                ("PCA_LNURL_DOMAIN", "kimbo.bitcoinbabies.org"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
            ],
            // Mode B / C with zap publisher (even empty!)
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "kijiji.app"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
                ("PCA_LNURL_ZAP_PUBLISHER_PUBKEY", ""),
            ],
            vec![
                ("PCA_LNURL_MODE", "mode_c"),
                ("PCA_LNURL_DOMAIN", "kijiji.app"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
                ("PCA_LNURL_ZAP_PUBLISHER_PUBKEY", &signer_pk),
            ],
            // Non-strict booleans ("1", "yes", "")
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "kijiji.app"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
                ("PCA_LNURL_EXPOSE_PUBLIC_NIP05", "1"),
            ],
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "kijiji.app"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
                ("PCA_LNURL_ALLOW_CUSTOM_BYO", "yes"),
            ],
            // Non-whole-sat, out-of-range, or inverted sendable bounds
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "kijiji.app"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
                ("PCA_LNURL_MIN_SENDABLE_MSATS", "1500"),
            ],
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "kijiji.app"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
                ("PCA_LNURL_MAX_SENDABLE_MSATS", "100000001000"),
            ],
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "kijiji.app"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
                ("PCA_LNURL_MIN_SENDABLE_MSATS", "50000"),
                ("PCA_LNURL_MAX_SENDABLE_MSATS", "10000"),
            ],
            vec![
                ("PCA_LNURL_MODE", "mode_b"),
                ("PCA_LNURL_DOMAIN", "kijiji.app"),
                ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
                ("PCA_LNURL_MIN_SENDABLE_MSATS", "0"),
            ],
        ];

        for pairs in bad_cases {
            let env = env_from_pairs(&pairs);
            let err = parse_lnurl_env_config(|k| env.get(k).cloned(), "t-bad").unwrap_err();
            assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured, "pairs={pairs:?}");
            assert!(
                !err.safe_detail
                    .as_deref()
                    .unwrap_or("")
                    .contains(secret_canary),
                "safe_detail MUST NEVER echo raw env value"
            );
        }
    }

    #[test]
    fn startup_preflight_enforces_mode_a_blossom_isolation_owner_non_collision_and_bounds() {
        let owner_pk = "a".repeat(64);
        let signer_pk = "b".repeat(64);

        // 1. Mode A lnurl_domain == blossom_host -> FAIL CLOSED
        let env_blossom = env_from_pairs(&[
            ("PCA_LNURL_MODE", "mode_a"),
            ("PCA_LNURL_DOMAIN", "media.kimbo.bitcoinbabies.org"),
            ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
            ("PCA_LNURL_ZAP_PUBLISHER_PUBKEY", &signer_pk),
        ]);
        let parsed_b = parse_lnurl_env_config(|k| env_blossom.get(k).cloned(), "t-blos").unwrap();
        let err_b = run_startup_preflight(&base_relay_config(&owner_pk, parsed_b), "t-blos-pf")
            .unwrap_err();
        assert_eq!(err_b.code, ErrorCode::RelayFailClosedMisconfigured);

        // 2. authoritative_lnurl_nostr_pubkey == OWNER_PUBKEY -> FAIL CLOSED
        let env_own1 = env_from_pairs(&[
            ("PCA_LNURL_MODE", "mode_a"),
            ("PCA_LNURL_DOMAIN", "kimbo.bitcoinbabies.org"),
            ("PCA_LNURL_NOSTR_PUBKEY", &owner_pk),
            ("PCA_LNURL_ZAP_PUBLISHER_PUBKEY", &signer_pk),
        ]);
        let parsed_o1 = parse_lnurl_env_config(|k| env_own1.get(k).cloned(), "t-own1").unwrap();
        assert_eq!(
            run_startup_preflight(&base_relay_config(&owner_pk, parsed_o1), "t-own1-pf")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // 3. zap_receipt_publisher_pubkey == OWNER_PUBKEY -> FAIL CLOSED
        let env_own2 = env_from_pairs(&[
            ("PCA_LNURL_MODE", "mode_a"),
            ("PCA_LNURL_DOMAIN", "kimbo.bitcoinbabies.org"),
            ("PCA_LNURL_NOSTR_PUBKEY", &signer_pk),
            ("PCA_LNURL_ZAP_PUBLISHER_PUBKEY", &owner_pk),
        ]);
        let parsed_o2 = parse_lnurl_env_config(|k| env_own2.get(k).cloned(), "t-own2").unwrap();
        assert_eq!(
            run_startup_preflight(&base_relay_config(&owner_pk, parsed_o2), "t-own2-pf")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // 4. Programmatically constructed non-whole-sat bounds rejected even when lnurl_profile == None
        let mut cfg_bad_bounds = base_relay_config(
            &owner_pk,
            ParsedLnurlEnv {
                profile: None,
                min_sendable_msats: 1_500,
                max_sendable_msats: 10_000_000_000,
            },
        );
        assert_eq!(
            run_startup_preflight(&cfg_bad_bounds, "t-bounds-1")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        cfg_bad_bounds.lnurl_min_sendable_msats = 1_000;
        cfg_bad_bounds.lnurl_max_sendable_msats = 100_000_001_000;
        assert_eq!(
            run_startup_preflight(&cfg_bad_bounds, "t-bounds-2")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
    }
}
