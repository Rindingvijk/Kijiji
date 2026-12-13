//! Tier-1 7-Point Fail-Closed Relay Boot Preflight Gate (`ADR-0004` §4.1, `NEG-02`, `SEC-P4S1-12`).
//!
//! Process MUST refuse to bind any listening socket (exiting non-zero with
//! `RELAY_FAIL_CLOSED_MISCONFIGURED`) if any mandatory closed-community security invariant
//! is unset, weakened, or misconfigured — including distinct isolated media origin (`blossom_host != wss_host`).

use core_protocol_engine::{
    directory_and_gps::{validate_directory_card, validate_nip11_compliance},
    nip42::{validate_relay_boot_preflight, RelayBootConfig},
};
use core_types::{
    BoardPolicySummary, CircularEconomyNip11V1, CircularEconomyProfileV1, CommunityLnurlMode,
    CommunityLnurlProfileV1, DirectoryCard7Fields, DomainError, ErrorCode, Nip11Limitation,
    CIRCULAR_ECONOMY_PROFILE_VERSION, MERCHANT_BROADCAST_MAX_PER_24H,
    MERCHANT_DISCOUNT_MAX_EXPIRY_SECONDS, MERCHANT_MAX_ACTIVE_DISCOUNTS, NIP42_MAX_SKEW_SECONDS,
    REQUIRED_SUPPORTED_NIPS,
};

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

    // 5. Optional Community LNURL & NIP-57 publisher pinning (`SEC-P4S5-01`, `SEC-P4S5-02`)
    if let Some(ref lp) = cfg.lnurl_profile {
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
        if let Some(ref pub_pk) = lp.zap_receipt_publisher_pubkey {
            if pub_pk == &cfg.boot.owner_pubkey_hex64
                || lp.mode != CommunityLnurlMode::SelfHostedCommunityLnurl
            {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::startup_preflight",
                    trace_id,
                )
                .with_detail(
                    "zap_receipt_publisher_pubkey must be Mode A only and distinct from owner_pubkey_hex64",
                ));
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
