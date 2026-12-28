//! Tier-1 7-Point Fail-Closed Relay Boot Preflight Gate (`ADR-0004` §4.1, `NEG-02`, `SEC-P4S1-12`).
//!
//! Process MUST refuse to bind any listening socket (exiting non-zero with
//! `RELAY_FAIL_CLOSED_MISCONFIGURED`) if any mandatory closed-community security invariant
//! is unset, weakened, or misconfigured — including distinct isolated media origin (`blossom_host != wss_host`).

pub use crate::db::{validate_database_url_policy, DatabaseBackendKind, ValidatedDatabaseUrl};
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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Default minimum LNURL-pay sendable amount (`1_000` msat = 1 sat, `SEC-P4S6-SPEC-06`).
pub const DEFAULT_LNURL_MIN_SENDABLE_MSATS: u64 = 1_000;
/// Default maximum LNURL-pay sendable amount (`10_000_000_000` msat = 10M sats, `SEC-P4S6-SPEC-06`).
pub const DEFAULT_LNURL_MAX_SENDABLE_MSATS: u64 = 10_000_000_000;
/// Hard lower ceiling on LNURL-pay sendable amount (`1_000` msat = 1 sat).
pub const MIN_ALLOWED_LNURL_SENDABLE_MSATS: u64 = 1_000;
/// Hard upper ceiling on LNURL-pay sendable amount (`100_000_000_000` msat = 100M sats = 1 BTC).
pub const MAX_ALLOWED_LNURL_SENDABLE_MSATS: u64 = 100_000_000_000;
/// Default global handle cap in `PCA_SERVER_MODE=platform_nip05` (`ADR-0006` §18.4, `SEC-FC-11`).
pub const DEFAULT_PLATFORM_MAX_HANDLES: u64 = 100_000;
/// Lower bound on `PCA_PLATFORM_MAX_HANDLES`.
pub const MIN_PLATFORM_MAX_HANDLES: u64 = 1;
/// Upper bound on `PCA_PLATFORM_MAX_HANDLES`.
pub const MAX_PLATFORM_MAX_HANDLES: u64 = 1_000_000;
/// Default container listen address in `PCA_SERVER_MODE=platform_nip05` (`0.0.0.0:8080`).
pub const DEFAULT_PLATFORM_BIND_PORT: u16 = 8080;

/// Explicit operating mode selected via `PCA_SERVER_MODE` (`ADR-0006` §18.4, `SEC-FC-11`).
/// Defaults to [`ServerMode::Relay`] when unset for 100% backward compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerMode {
    Relay,
    PlatformNip05,
}

/// Fail-closed parser for `PCA_SERVER_MODE` (`relay` default when unset, or `platform_nip05`).
/// Any unrecognized, empty, whitespace, or non-UTF-8 value fails closed with
/// [`ErrorCode::RelayFailClosedMisconfigured`] and ZERO raw environment echo (`SEC-FC-11`).
pub fn parse_server_mode<F: Fn(&str) -> Option<String>>(
    get_env: F,
    trace_id: &str,
) -> Result<ServerMode, DomainError> {
    let Some(raw) = get_env("PCA_SERVER_MODE") else {
        return Ok(ServerMode::Relay);
    };
    if !raw.is_ascii() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_SERVER_MODE must be strictly 'relay' or 'platform_nip05'"));
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "relay" => Ok(ServerMode::Relay),
        "platform_nip05" => Ok(ServerMode::PlatformNip05),
        _ => Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_SERVER_MODE must be strictly 'relay' or 'platform_nip05'")),
    }
}

/// Validated fail-closed boot configuration for `PCA_SERVER_MODE=platform_nip05` (`ADR-0006` §18.4).
/// Deliberately excludes raw `PCA_DATABASE_URL` so `Debug` can never expose database credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformNip05BootConfig {
    pub platform_domain: String,
    pub trusted_proxy_ip: IpAddr,
    pub bind_addr: SocketAddr,
    pub max_handles: u64,
}

/// Validates `PCA_PLATFORM_DOMAIN` as a strict public lowercase FQDN while banning
/// `breez.tips`, `*.breez.tips`, `.example`, `.test`, `.invalid`, and `example.{com,net,org}`
/// (`ADR-0003` §4.1 #2 Rev-2, `ADR-0006` §18.4, `SEC-FC-11`). Never echoes raw input.
pub fn validate_platform_domain(raw: &str, trace_id: &str) -> Result<String, DomainError> {
    let fail = || {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail(
            "PCA_PLATFORM_DOMAIN must be a valid public lowercase FQDN (forbids breez.tips and reserved test/example domains)",
        )
    };
    if raw.is_empty()
        || !raw.is_ascii()
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
        || raw.ends_with('.')
    {
        return Err(fail());
    }
    let lower = raw.to_ascii_lowercase();
    if !is_valid_public_fqdn(&lower) {
        return Err(fail());
    }
    let forbidden_domain = lower == "breez.tips"
        || lower.ends_with(".breez.tips")
        || lower.ends_with(".example")
        || lower.ends_with(".test")
        || lower.ends_with(".invalid")
        || matches!(lower.as_str(), "example.com" | "example.net" | "example.org")
        || lower.ends_with(".example.com")
        || lower.ends_with(".example.net")
        || lower.ends_with(".example.org");
    if forbidden_domain {
        return Err(fail());
    }
    Ok(lower)
}

/// Fail-closed preflight parser for `PCA_SERVER_MODE=platform_nip05` (`SEC-FC-11`):
/// - Enforces [`validate_database_url_policy`] on mandatory `PCA_DATABASE_URL` (forbids `:memory:` SQLite!)
/// - Validates mandatory `PCA_PLATFORM_DOMAIN` via [`validate_platform_domain`]
/// - Validates mandatory `PCA_TRUSTED_PROXY_IP` via [`parse_trusted_proxy_ip`]
/// - Validates optional `PCA_BIND_ADDR` (default `0.0.0.0:8080`, port `0` forbidden)
/// - Validates optional `PCA_PLATFORM_MAX_HANDLES` (default `100_000`, bounded `1..=1_000_000`)
/// - ZERO raw environment echo in any `DomainError::safe_detail`.
pub fn parse_platform_nip05_boot_config<F: Fn(&str) -> Option<String>>(
    get_env: F,
    trace_id: &str,
) -> Result<PlatformNip05BootConfig, DomainError> {
    let db_url = get_env("PCA_DATABASE_URL").ok_or_else(|| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_DATABASE_URL is required in platform_nip05 mode")
    })?;
    validate_database_url_policy(&db_url, trace_id)?;

    let raw_domain = get_env("PCA_PLATFORM_DOMAIN").ok_or_else(|| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_PLATFORM_DOMAIN is required in platform_nip05 mode")
    })?;
    let platform_domain = validate_platform_domain(&raw_domain, trace_id)?;

    let trusted_proxy_ip = parse_trusted_proxy_ip(&get_env, trace_id)?.ok_or_else(|| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_TRUSTED_PROXY_IP is required in platform_nip05 mode")
    })?;

    let bind_addr = match get_env("PCA_BIND_ADDR") {
        None => SocketAddr::from((Ipv4Addr::UNSPECIFIED, DEFAULT_PLATFORM_BIND_PORT)),
        Some(raw) => {
            if raw.is_empty()
                || !raw.is_ascii()
                || raw != raw.trim()
                || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
            {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::startup_preflight",
                    trace_id,
                )
                .with_detail("PCA_BIND_ADDR must be a valid IP:port socket address without whitespace"));
            }
            let parsed = raw.parse::<SocketAddr>().map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::startup_preflight",
                    trace_id,
                )
                .with_detail("PCA_BIND_ADDR must be a valid IP:port socket address")
            })?;
            if parsed.port() == 0 {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::startup_preflight",
                    trace_id,
                )
                .with_detail("PCA_BIND_ADDR port must be non-zero"));
            }
            parsed
        }
    };

    let max_handles = match get_env("PCA_PLATFORM_MAX_HANDLES") {
        None => DEFAULT_PLATFORM_MAX_HANDLES,
        Some(raw) => {
            let val = parse_strict_u64(
                &raw,
                "PCA_PLATFORM_MAX_HANDLES must be an integer within 1..=1_000_000",
                trace_id,
            )?;
            if !(MIN_PLATFORM_MAX_HANDLES..=MAX_PLATFORM_MAX_HANDLES).contains(&val) {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::startup_preflight",
                    trace_id,
                )
                .with_detail("PCA_PLATFORM_MAX_HANDLES must be an integer within 1..=1_000_000"));
            }
            val
        }
    };

    Ok(PlatformNip05BootConfig {
        platform_domain,
        trusted_proxy_ip,
        bind_addr,
        max_handles,
    })
}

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
    /// Server-pinned Kijiji permanent platform LNURL `nostrPubkey` (`SEC-P4S5-02`, `ARCH-M2S3-001` §1.5).
    /// Always enforces `is_external_lnurl = true` in `handle_zap_receipt_9735` (restricted-channel comments empty).
    pub platform_lnurl_nostr_pubkey: Option<String>,
}

/// Output of [`parse_lnurl_env_config`] separating optional NIP-11 `lnurl_profile` from
/// server-side `minSendable`/`maxSendable` bounds and optional `PCA_PLATFORM_LNURL_NOSTR_PUBKEY`
/// (preserving strict `#[serde(deny_unknown_fields)]` compatibility on `CommunityLnurlProfileV1` — `SEC-P4S6-SPEC-06`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLnurlEnv {
    pub profile: Option<CommunityLnurlProfileV1>,
    pub min_sendable_msats: u64,
    pub max_sendable_msats: u64,
    pub platform_lnurl_nostr_pubkey: Option<String>,
}

/// Complete fail-closed runtime kill-switch & feature-flag configuration (`PHASE_5_EXECUTION_PLAN.md` §2.3).
/// Covers all 9 canonical `FF_*` flags; unset variables default safely while any invalid/empty
/// string fails closed at boot with `ErrorCode::RelayFailClosedMisconfigured` and zero raw echo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayFeatureFlagsConfig {
    pub blossom_uploads_enabled: bool,
    pub int06_strict_quarantine: bool,
    pub pos_display_enabled: bool,
    pub merchant_discount_publish: bool,
    pub push_bridge_enabled: bool,
    pub classroom_federated_sync: bool,
    pub managed_tenant_provisioning: bool,
    pub public_nostr_scope_enabled: bool,
    pub fiat_rate_secondary_only: bool,
}

impl Default for RelayFeatureFlagsConfig {
    fn default() -> Self {
        Self {
            blossom_uploads_enabled: true,
            int06_strict_quarantine: false,
            pos_display_enabled: true,
            merchant_discount_publish: true,
            push_bridge_enabled: true,
            classroom_federated_sync: true,
            managed_tenant_provisioning: false,
            public_nostr_scope_enabled: true,
            fiat_rate_secondary_only: false,
        }
    }
}

/// Pure, fail-closed parser for all 9 canonical `FF_*` runtime kill-switch environment variables.
/// - Unset (`None`) variables inherit [`RelayFeatureFlagsConfig::default`].
/// - Set (`Some`) variables MUST be strictly `"true"` or `"false"` (case-insensitive trimmed);
///   empty or non-boolean values fail closed (`RelayFailClosedMisconfigured`) with ZERO raw echo.
pub fn parse_feature_flags_env_config<F: Fn(&str) -> Option<String>>(
    get_env: F,
    trace_id: &str,
) -> Result<RelayFeatureFlagsConfig, DomainError> {
    let defaults = RelayFeatureFlagsConfig::default();
    let parse_flag =
        |var: &'static str, default_val: bool, detail: &'static str| -> Result<bool, DomainError> {
            match get_env(var) {
                None => Ok(default_val),
                Some(raw) => parse_strict_bool(&raw, detail, trace_id),
            }
        };

    Ok(RelayFeatureFlagsConfig {
        blossom_uploads_enabled: parse_flag(
            "FF_BLOSSOM_UPLOADS_ENABLED",
            defaults.blossom_uploads_enabled,
            "FF_BLOSSOM_UPLOADS_ENABLED must be strictly 'true' or 'false'",
        )?,
        int06_strict_quarantine: parse_flag(
            "FF_INT06_STRICT_QUARANTINE",
            defaults.int06_strict_quarantine,
            "FF_INT06_STRICT_QUARANTINE must be strictly 'true' or 'false'",
        )?,
        pos_display_enabled: parse_flag(
            "FF_POS_DISPLAY_ENABLED",
            defaults.pos_display_enabled,
            "FF_POS_DISPLAY_ENABLED must be strictly 'true' or 'false'",
        )?,
        merchant_discount_publish: parse_flag(
            "FF_MERCHANT_DISCOUNT_PUBLISH",
            defaults.merchant_discount_publish,
            "FF_MERCHANT_DISCOUNT_PUBLISH must be strictly 'true' or 'false'",
        )?,
        push_bridge_enabled: parse_flag(
            "FF_PUSH_BRIDGE_ENABLED",
            defaults.push_bridge_enabled,
            "FF_PUSH_BRIDGE_ENABLED must be strictly 'true' or 'false'",
        )?,
        classroom_federated_sync: parse_flag(
            "FF_CLASSROOM_FEDERATED_SYNC",
            defaults.classroom_federated_sync,
            "FF_CLASSROOM_FEDERATED_SYNC must be strictly 'true' or 'false'",
        )?,
        managed_tenant_provisioning: parse_flag(
            "FF_MANAGED_TENANT_PROVISIONING",
            defaults.managed_tenant_provisioning,
            "FF_MANAGED_TENANT_PROVISIONING must be strictly 'true' or 'false'",
        )?,
        public_nostr_scope_enabled: parse_flag(
            "FF_PUBLIC_NOSTR_SCOPE_ENABLED",
            defaults.public_nostr_scope_enabled,
            "FF_PUBLIC_NOSTR_SCOPE_ENABLED must be strictly 'true' or 'false'",
        )?,
        fiat_rate_secondary_only: parse_flag(
            "FF_FIAT_RATE_SECONDARY_ONLY",
            defaults.fiat_rate_secondary_only,
            "FF_FIAT_RATE_SECONDARY_ONLY must be strictly 'true' or 'false'",
        )?,
    })
}

fn is_rfc1918_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

fn is_ula_ipv6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InternalIpClass {
    Loopback,
    PrivateRfc1918,
    PrivateUla,
    Wildcard,
    Ipv4MappedV6,
    Disallowed,
}

fn classify_internal_ip(ip: IpAddr) -> InternalIpClass {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.octets()[0] == 0 {
                InternalIpClass::Wildcard
            } else if v4.is_loopback() {
                InternalIpClass::Loopback
            } else if is_rfc1918_ipv4(v4) {
                InternalIpClass::PrivateRfc1918
            } else {
                InternalIpClass::Disallowed
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                InternalIpClass::Wildcard
            } else if v6.is_loopback() {
                InternalIpClass::Loopback
            } else if v6.to_ipv4_mapped().is_some() {
                // Explicitly block IPv4-mapped IPv6 (`::ffff:0:0/96`, e.g. `::ffff:8.8.8.8`, `::ffff:10.0.0.1`) always
                InternalIpClass::Ipv4MappedV6
            } else if is_ula_ipv6(v6) {
                InternalIpClass::PrivateUla
            } else {
                InternalIpClass::Disallowed
            }
        }
    }
}

/// Validates a single pinned reverse-proxy peer IP (`SEC-P5S1-02`, `OPS-P5S1-04`).
/// Accepts ONLY loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`),
/// or IPv6 ULA (`fc00::/7`); fails closed with zero raw echo on wildcard, public, link-local,
/// CG-NAT, multicast, or IPv4-mapped IPv6 (`::ffff:0:0/96`) addresses.
pub fn validate_trusted_proxy_ip(ip: IpAddr, trace_id: &str) -> Result<IpAddr, DomainError> {
    match classify_internal_ip(ip) {
        InternalIpClass::Loopback
        | InternalIpClass::PrivateRfc1918
        | InternalIpClass::PrivateUla => Ok(ip),
        InternalIpClass::Wildcard => Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_TRUSTED_PROXY_IP forbids wildcard/unspecified IP addresses")),
        InternalIpClass::Ipv4MappedV6 => Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_TRUSTED_PROXY_IP forbids IPv4-mapped IPv6 addresses")),
        InternalIpClass::Disallowed => Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail(
            "PCA_TRUSTED_PROXY_IP permits only a single loopback, RFC1918, or IPv6 ULA proxy IP",
        )),
    }
}

/// Pure, fail-closed parser for optional `PCA_TRUSTED_PROXY_IP` (`SEC-P5S1-02`, `OPS-P5S1-04`):
/// - Unset (`None`) -> `Ok(None)` (default loopback-only `X-Forwarded-For` trust).
/// - Empty, whitespace, CIDR (`172.29.0.0/24`), `host:port`, or non-IP -> `Err(RelayFailClosedMisconfigured)` (zero raw echo).
/// - Single loopback (`127.0.0.0/8`, `::1`), RFC1918, or IPv6 ULA (`fc00::/7`) -> `Ok(Some(ip))`.
/// - Wildcard (`0.0.0.0`, `0.0.0.0/8`, `::`), public routable, link-local, CG-NAT, multicast,
///   and IPv4-mapped IPv6 (`::ffff:0:0/96`) -> REJECTED ALWAYS with zero raw echo.
pub fn parse_trusted_proxy_ip<F: Fn(&str) -> Option<String>>(
    get_env: F,
    trace_id: &str,
) -> Result<Option<IpAddr>, DomainError> {
    let Some(raw_ip) = get_env("PCA_TRUSTED_PROXY_IP") else {
        return Ok(None);
    };

    if raw_ip.is_empty()
        || !raw_ip.is_ascii()
        || raw_ip != raw_ip.trim()
        || raw_ip.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_TRUSTED_PROXY_IP must be a single valid IP address without whitespace"));
    }

    let ip = raw_ip.parse::<IpAddr>().map_err(|_| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail(
            "PCA_TRUSTED_PROXY_IP must be a single valid IPv4 or IPv6 address (no CIDR or port)",
        )
    })?;

    validate_trusted_proxy_ip(ip, trace_id).map(Some)
}

/// Pure, fail-closed parser & bind-interface guard for optional `PCA_METRICS_BIND_ADDR` (`PHASE_5_EXECUTION_PLAN.md` §2.3):
/// - Unset `PCA_METRICS_BIND_ADDR` -> `Ok(None)` (BYOR zero-tax default).
/// - Empty or malformed `PCA_METRICS_BIND_ADDR` -> `Err(RelayFailClosedMisconfigured)` (zero raw echo).
/// - Wildcard/unspecified (`0.0.0.0`, `0.0.0.0/8`, `::`) -> REJECTED ALWAYS, even if `PCA_METRICS_ALLOW_PRIVATE_BIND=true`.
/// - Loopback (`127.0.0.0/8`, `::1`) -> ALLOWED ALWAYS.
/// - RFC1918 (`10/8`, `172.16/12`, `192.168/16`) or IPv6 ULA (`fc00::/7`) -> ALLOWED ONLY when
///   `PCA_METRICS_ALLOW_PRIVATE_BIND` is strictly `"true"`; rejected fail-closed otherwise.
/// - Any other IP (public routable, link-local, CG-NAT, multicast, IPv4-mapped IPv6 `::ffff:0:0/96`) -> REJECTED ALWAYS.
pub fn parse_metrics_bind_addr<F: Fn(&str) -> Option<String>>(
    get_env: F,
    trace_id: &str,
) -> Result<Option<SocketAddr>, DomainError> {
    let allow_private = match get_env("PCA_METRICS_ALLOW_PRIVATE_BIND") {
        None => false,
        Some(raw) => parse_strict_bool(
            &raw,
            "PCA_METRICS_ALLOW_PRIVATE_BIND must be strictly 'true' or 'false'",
            trace_id,
        )?,
    };

    let Some(raw_addr) = get_env("PCA_METRICS_BIND_ADDR") else {
        return Ok(None);
    };

    if raw_addr.is_empty()
        || !raw_addr.is_ascii()
        || raw_addr != raw_addr.trim()
        || raw_addr.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_METRICS_BIND_ADDR must be a valid IP:port socket address without whitespace"));
    }

    let addr = raw_addr.parse::<SocketAddr>().map_err(|_| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_METRICS_BIND_ADDR must be a valid IP:port socket address")
    })?;

    match classify_internal_ip(addr.ip()) {
        InternalIpClass::Wildcard => Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_METRICS_BIND_ADDR forbids wildcard/unspecified bind addresses")),
        InternalIpClass::Loopback => Ok(Some(addr)),
        InternalIpClass::Ipv4MappedV6 => Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail("PCA_METRICS_BIND_ADDR forbids IPv4-mapped IPv6 bind addresses")),
        InternalIpClass::PrivateRfc1918 => {
            if allow_private {
                Ok(Some(addr))
            } else {
                Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::startup_preflight",
                    trace_id,
                )
                .with_detail(
                    "PCA_METRICS_BIND_ADDR requires PCA_METRICS_ALLOW_PRIVATE_BIND=true for RFC1918 private addresses",
                ))
            }
        }
        InternalIpClass::PrivateUla => {
            if allow_private {
                Ok(Some(addr))
            } else {
                Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::startup_preflight",
                    trace_id,
                )
                .with_detail(
                    "PCA_METRICS_BIND_ADDR requires PCA_METRICS_ALLOW_PRIVATE_BIND=true for IPv6 ULA private addresses",
                ))
            }
        }
        InternalIpClass::Disallowed => Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::startup_preflight",
            trace_id,
        )
        .with_detail(
            "PCA_METRICS_BIND_ADDR permits only loopback or (with opt-in) RFC1918/ULA private interfaces",
        )),
    }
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
    let raw_platform_pubkey = get_env("PCA_PLATFORM_LNURL_NOSTR_PUBKEY");

    let explicit_platform_pubkey = match raw_platform_pubkey {
        None => None,
        Some(pk) => {
            if !is_canonical_hex64(&pk) {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::startup_preflight",
                    trace_id,
                )
                .with_detail(
                    "PCA_PLATFORM_LNURL_NOSTR_PUBKEY must be canonical 64-char lowercase hex",
                ));
            }
            Some(pk)
        }
    };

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
            platform_lnurl_nostr_pubkey: explicit_platform_pubkey,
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

    let platform_lnurl_nostr_pubkey = match explicit_platform_pubkey {
        Some(pk) => Some(pk),
        None if mode == CommunityLnurlMode::SharedFallbackDomain => {
            Some(authoritative_lnurl_nostr_pubkey.clone())
        }
        None => None,
    };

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
        platform_lnurl_nostr_pubkey,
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

    if let Some(ref plat_pk) = cfg.platform_lnurl_nostr_pubkey {
        if !is_canonical_hex64(plat_pk) || plat_pk == &cfg.boot.owner_pubkey_hex64 {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::startup_preflight",
                trace_id,
            )
            .with_detail(
                "platform_lnurl_nostr_pubkey must be canonical 64-hex and distinct from owner_pubkey_hex64",
            ));
        }
        if let Some(ref lp) = cfg.lnurl_profile {
            if lp.mode == CommunityLnurlMode::SelfHostedCommunityLnurl
                && plat_pk == &lp.authoritative_lnurl_nostr_pubkey
            {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::startup_preflight",
                    trace_id,
                )
                .with_detail(
                    "platform_lnurl_nostr_pubkey must not collide with Mode A authoritative_lnurl_nostr_pubkey",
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
            platform_lnurl_nostr_pubkey: parsed.platform_lnurl_nostr_pubkey,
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
                platform_lnurl_nostr_pubkey: None,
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

    #[test]
    fn feature_flags_env_parser_handles_defaults_valid_toggles_and_fails_closed_without_echo() {
        let empty: BTreeMap<String, String> = BTreeMap::new();
        let parsed_default =
            parse_feature_flags_env_config(|k| empty.get(k).cloned(), "t-ff-def").unwrap();
        assert_eq!(parsed_default, RelayFeatureFlagsConfig::default());
        assert!(parsed_default.blossom_uploads_enabled);
        assert!(!parsed_default.int06_strict_quarantine);
        assert!(parsed_default.pos_display_enabled);
        assert!(parsed_default.merchant_discount_publish);
        assert!(parsed_default.push_bridge_enabled);
        assert!(parsed_default.classroom_federated_sync);
        assert!(!parsed_default.managed_tenant_provisioning);
        assert!(parsed_default.public_nostr_scope_enabled);
        assert!(!parsed_default.fiat_rate_secondary_only);

        // Toggle all 9 flags to their opposite values
        let toggled_env = env_from_pairs(&[
            ("FF_BLOSSOM_UPLOADS_ENABLED", "false"),
            ("FF_INT06_STRICT_QUARANTINE", "true"),
            ("FF_POS_DISPLAY_ENABLED", "FALSE"),
            ("FF_MERCHANT_DISCOUNT_PUBLISH", " false "),
            ("FF_PUSH_BRIDGE_ENABLED", "false"),
            ("FF_CLASSROOM_FEDERATED_SYNC", "false"),
            ("FF_MANAGED_TENANT_PROVISIONING", "TRUE"),
            ("FF_PUBLIC_NOSTR_SCOPE_ENABLED", "false"),
            ("FF_FIAT_RATE_SECONDARY_ONLY", " true "),
        ]);
        let parsed_toggled =
            parse_feature_flags_env_config(|k| toggled_env.get(k).cloned(), "t-ff-tog").unwrap();
        assert!(!parsed_toggled.blossom_uploads_enabled);
        assert!(parsed_toggled.int06_strict_quarantine);
        assert!(!parsed_toggled.pos_display_enabled);
        assert!(!parsed_toggled.merchant_discount_publish);
        assert!(!parsed_toggled.push_bridge_enabled);
        assert!(!parsed_toggled.classroom_federated_sync);
        assert!(parsed_toggled.managed_tenant_provisioning);
        assert!(!parsed_toggled.public_nostr_scope_enabled);
        assert!(parsed_toggled.fiat_rate_secondary_only);

        // Invalid or empty values fail closed with zero secret canary echo across ALL 9 vars
        let secret_canary = "FF_SECRET_CANARY_DO_NOT_ECHO_424242";
        for var in [
            "FF_BLOSSOM_UPLOADS_ENABLED",
            "FF_INT06_STRICT_QUARANTINE",
            "FF_POS_DISPLAY_ENABLED",
            "FF_MERCHANT_DISCOUNT_PUBLISH",
            "FF_PUSH_BRIDGE_ENABLED",
            "FF_CLASSROOM_FEDERATED_SYNC",
            "FF_MANAGED_TENANT_PROVISIONING",
            "FF_PUBLIC_NOSTR_SCOPE_ENABLED",
            "FF_FIAT_RATE_SECONDARY_ONLY",
        ] {
            for bad_val in ["", "   ", "1", "0", "yes", "no", secret_canary] {
                let env = env_from_pairs(&[(var, bad_val)]);
                let err = parse_feature_flags_env_config(|k| env.get(k).cloned(), "t-ff-bad")
                    .unwrap_err();
                assert_eq!(
                    err.code,
                    ErrorCode::RelayFailClosedMisconfigured,
                    "var={var} bad_val={bad_val:?}"
                );
                assert!(
                    !err.safe_detail
                        .as_deref()
                        .unwrap_or("")
                        .contains(secret_canary),
                    "safe_detail MUST NEVER echo raw env value for {var}"
                );
            }
        }
    }

    #[test]
    fn metrics_bind_addr_enforces_loopback_private_opt_in_and_rejects_wildcards_public_and_v4mapped()
    {
        let secret_canary = "METRICS_SECRET_CANARY_999888";

        // 1. Unset -> Ok(None) (BYOR zero-tax default)
        let empty: BTreeMap<String, String> = BTreeMap::new();
        assert_eq!(
            parse_metrics_bind_addr(|k| empty.get(k).cloned(), "t-m-none").unwrap(),
            None
        );

        // 2. Loopback IPv4 & IPv6 allowed WITHOUT private-bind opt-in
        for addr in ["127.0.0.1:9090", "127.10.20.30:9101", "[::1]:9090"] {
            let env = env_from_pairs(&[("PCA_METRICS_BIND_ADDR", addr)]);
            let parsed = parse_metrics_bind_addr(|k| env.get(k).cloned(), "t-m-lo").unwrap();
            assert_eq!(parsed, Some(addr.parse::<SocketAddr>().unwrap()));
        }

        // 3. Wildcard/unspecified rejected ALWAYS (even WITH PCA_METRICS_ALLOW_PRIVATE_BIND=true!)
        for wildcard in ["0.0.0.0:9090", "0.1.2.3:9090", "[::]:9090"] {
            for allow_priv in [None, Some("false"), Some("true")] {
                let mut pairs = vec![("PCA_METRICS_BIND_ADDR", wildcard)];
                if let Some(ap) = allow_priv {
                    pairs.push(("PCA_METRICS_ALLOW_PRIVATE_BIND", ap));
                }
                let env = env_from_pairs(&pairs);
                let err =
                    parse_metrics_bind_addr(|k| env.get(k).cloned(), "t-m-wild").unwrap_err();
                assert_eq!(
                    err.code,
                    ErrorCode::RelayFailClosedMisconfigured,
                    "wildcard={wildcard} allow_priv={allow_priv:?}"
                );
            }
        }

        // 4. RFC1918 & IPv6 ULA denied by default, allowed strictly when PCA_METRICS_ALLOW_PRIVATE_BIND=true
        for private_addr in [
            "10.0.0.5:9090",
            "172.16.0.1:9090",
            "172.31.255.254:9090",
            "192.168.1.42:9090",
            "[fc00::1]:9090",
            "[fd12:3456:789a::1]:9090",
        ] {
            let env_default = env_from_pairs(&[("PCA_METRICS_BIND_ADDR", private_addr)]);
            assert_eq!(
                parse_metrics_bind_addr(|k| env_default.get(k).cloned(), "t-m-priv-def")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayFailClosedMisconfigured,
                "private {private_addr} must fail without opt-in"
            );

            let env_false = env_from_pairs(&[
                ("PCA_METRICS_BIND_ADDR", private_addr),
                ("PCA_METRICS_ALLOW_PRIVATE_BIND", "false"),
            ]);
            assert_eq!(
                parse_metrics_bind_addr(|k| env_false.get(k).cloned(), "t-m-priv-false")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayFailClosedMisconfigured
            );

            let env_true = env_from_pairs(&[
                ("PCA_METRICS_BIND_ADDR", private_addr),
                ("PCA_METRICS_ALLOW_PRIVATE_BIND", "true"),
            ]);
            assert_eq!(
                parse_metrics_bind_addr(|k| env_true.get(k).cloned(), "t-m-priv-true").unwrap(),
                Some(private_addr.parse::<SocketAddr>().unwrap())
            );
        }

        // 5. Public routable, link-local, CG-NAT, multicast, and IPv4-mapped IPv6 ALWAYS rejected
        for always_denied in [
            "8.8.8.8:9090",
            "1.1.1.1:9090",
            "172.32.0.1:9090",
            "100.64.0.1:9090",
            "169.254.169.254:9090",
            "224.0.0.1:9090",
            "255.255.255.255:9090",
            "[2606:2800:220:1:248:1893:25c8:1946]:9090",
            "[fe80::1]:9090",
            "[ff02::1]:9090",
            "[::ffff:8.8.8.8]:9090",
            "[::ffff:10.0.0.1]:9090",
            "[::ffff:127.0.0.1]:9090",
            "[::ffff:0.0.0.0]:9090",
        ] {
            let env = env_from_pairs(&[
                ("PCA_METRICS_BIND_ADDR", always_denied),
                ("PCA_METRICS_ALLOW_PRIVATE_BIND", "true"),
            ]);
            assert_eq!(
                parse_metrics_bind_addr(|k| env.get(k).cloned(), "t-m-deny")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayFailClosedMisconfigured,
                "address {always_denied} must ALWAYS be rejected"
            );
        }

        // 6. Empty, malformed, non-strict boolean, and secret canary never echoed in safe_detail
        for bad_pairs in [
            vec![("PCA_METRICS_BIND_ADDR", "")],
            vec![("PCA_METRICS_BIND_ADDR", " 127.0.0.1:9090 ")],
            vec![("PCA_METRICS_BIND_ADDR", secret_canary)],
            vec![
                ("PCA_METRICS_BIND_ADDR", "10.0.0.5:9090"),
                ("PCA_METRICS_ALLOW_PRIVATE_BIND", "1"),
            ],
            vec![
                ("PCA_METRICS_BIND_ADDR", "10.0.0.5:9090"),
                ("PCA_METRICS_ALLOW_PRIVATE_BIND", secret_canary),
            ],
            vec![("PCA_METRICS_ALLOW_PRIVATE_BIND", secret_canary)],
        ] {
            let env = env_from_pairs(&bad_pairs);
            let err = parse_metrics_bind_addr(|k| env.get(k).cloned(), "t-m-bad").unwrap_err();
            assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured);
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
    fn trusted_proxy_ip_enforces_single_loopback_rfc1918_or_ula_and_rejects_wildcards_cidr_port_public_and_v4mapped()
    {
        let secret_canary = "TRUSTED_PROXY_SECRET_CANARY_777666";

        // 1. Unset -> Ok(None) (default loopback-only XFF trust)
        let empty: BTreeMap<String, String> = BTreeMap::new();
        assert_eq!(
            parse_trusted_proxy_ip(|k| empty.get(k).cloned(), "t-tp-none").unwrap(),
            None
        );

        // 2. Single loopback (IPv4/IPv6), RFC1918, or IPv6 ULA accepted
        for allowed_ip in [
            "127.0.0.1",
            "127.10.20.30",
            "::1",
            "10.0.0.2",
            "172.16.0.1",
            "172.29.0.2",
            "172.31.255.254",
            "192.168.1.42",
            "fc00::1",
            "fd12:3456:789a::2",
        ] {
            let env = env_from_pairs(&[("PCA_TRUSTED_PROXY_IP", allowed_ip)]);
            let parsed = parse_trusted_proxy_ip(|k| env.get(k).cloned(), "t-tp-ok").unwrap();
            assert_eq!(
                parsed,
                Some(allowed_ip.parse::<IpAddr>().unwrap()),
                "expected {allowed_ip} to be accepted"
            );
        }

        // 3. Reject wildcard, CIDR, host:port, bracketed IPv6, public, link-local, CG-NAT, multicast,
        //    IPv4-mapped IPv6, empty/whitespace, non-UTF8 marker, and raw canary (zero raw echo!)
        for rejected in [
            "",
            "   ",
            " 172.29.0.2 ",
            "\u{FFFD}",
            secret_canary,
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "172.29.0.0/24",
            "10.0.0.0/8",
            "fd00::/8",
            "172.29.0.2:8080",
            "127.0.0.1:80",
            "[::1]:8080",
            "[fd00::1]",
            "caddy.internal",
            "8.8.8.8",
            "1.1.1.1",
            "172.32.0.1",
            "2001:4860::8888",
            "169.254.169.254",
            "fe80::1",
            "100.64.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
            "::ffff:10.0.0.1",
            "::ffff:172.29.0.2",
            "::ffff:8.8.8.8",
            "::ffff:127.0.0.1",
            "::ffff:0.0.0.0",
        ] {
            let env = env_from_pairs(&[("PCA_TRUSTED_PROXY_IP", rejected)]);
            let err = parse_trusted_proxy_ip(|k| env.get(k).cloned(), "t-tp-deny").unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::RelayFailClosedMisconfigured,
                "PCA_TRUSTED_PROXY_IP={rejected:?} must fail closed"
            );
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
    fn platform_lnurl_nostr_pubkey_parses_inherits_in_mode_c_and_fails_closed_on_bad_or_owner_collision() {
        let owner_pk = "a".repeat(64);
        let plat_pk = "d".repeat(64);
        let comm_pk = "c".repeat(64);
        let pub_pk = "e".repeat(64);

        // 1. Standalone PCA_PLATFORM_LNURL_NOSTR_PUBKEY with no PCA_LNURL_* succeeds
        let env_only_plat = env_from_pairs(&[("PCA_PLATFORM_LNURL_NOSTR_PUBKEY", &plat_pk)]);
        let parsed = parse_lnurl_env_config(|k| env_only_plat.get(k).cloned(), "t-plat-only")
            .unwrap();
        assert_eq!(parsed.profile, None);
        assert_eq!(parsed.platform_lnurl_nostr_pubkey.as_deref(), Some(plat_pk.as_str()));
        let cfg_ok = base_relay_config(&owner_pk, parsed);
        assert!(run_startup_preflight(&cfg_ok, "t-plat-boot").is_ok());

        // 2. Mode C inherits platform_lnurl_nostr_pubkey from PCA_LNURL_NOSTR_PUBKEY when unset
        let env_mode_c = env_from_pairs(&[
            ("PCA_LNURL_MODE", "mode_c"),
            ("PCA_LNURL_DOMAIN", "getkijiji.com"),
            ("PCA_LNURL_NOSTR_PUBKEY", &plat_pk),
        ]);
        let parsed_c =
            parse_lnurl_env_config(|k| env_mode_c.get(k).cloned(), "t-plat-c").unwrap();
        assert_eq!(
            parsed_c.platform_lnurl_nostr_pubkey.as_deref(),
            Some(plat_pk.as_str())
        );

        // 3. Mode A with distinct platform_lnurl_nostr_pubkey preserves both pinned signers
        let env_mode_a = env_from_pairs(&[
            ("PCA_LNURL_MODE", "mode_a"),
            ("PCA_LNURL_DOMAIN", "kimbo.bitcoinbabies.org"),
            ("PCA_LNURL_NOSTR_PUBKEY", &comm_pk),
            ("PCA_LNURL_ZAP_PUBLISHER_PUBKEY", &pub_pk),
            ("PCA_PLATFORM_LNURL_NOSTR_PUBKEY", &plat_pk),
        ]);
        let parsed_a =
            parse_lnurl_env_config(|k| env_mode_a.get(k).cloned(), "t-plat-a").unwrap();
        assert_eq!(
            parsed_a.platform_lnurl_nostr_pubkey.as_deref(),
            Some(plat_pk.as_str())
        );
        assert!(run_startup_preflight(&base_relay_config(&owner_pk, parsed_a), "t-a-ok").is_ok());

        // 4. Malformed PCA_PLATFORM_LNURL_NOSTR_PUBKEY fails closed with zero raw echo
        for bad in ["", "not-hex", &"A".repeat(64), &"d".repeat(63), "nsec1secret"] {
            let env_bad = env_from_pairs(&[("PCA_PLATFORM_LNURL_NOSTR_PUBKEY", bad)]);
            let err = parse_lnurl_env_config(|k| env_bad.get(k).cloned(), "t-plat-bad")
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured);
            if !bad.is_empty() {
                assert!(!err.safe_detail.as_deref().unwrap_or("").contains(bad));
            }
        }

        // 5. Owner pubkey collision fails closed in run_startup_preflight
        let env_collide = env_from_pairs(&[("PCA_PLATFORM_LNURL_NOSTR_PUBKEY", &owner_pk)]);
        let parsed_col =
            parse_lnurl_env_config(|k| env_collide.get(k).cloned(), "t-plat-col").unwrap();
        let err = run_startup_preflight(&base_relay_config(&owner_pk, parsed_col), "t-col-boot")
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured);

        // 6. Mode A collision between platform_lnurl_nostr_pubkey and authoritative_lnurl_nostr_pubkey fails closed (`SEC-M23-03`)
        let env_mode_a_col = env_from_pairs(&[
            ("PCA_LNURL_MODE", "mode_a"),
            ("PCA_LNURL_DOMAIN", "kimbo.bitcoinbabies.org"),
            ("PCA_LNURL_NOSTR_PUBKEY", &comm_pk),
            ("PCA_LNURL_ZAP_PUBLISHER_PUBKEY", &pub_pk),
            ("PCA_PLATFORM_LNURL_NOSTR_PUBKEY", &comm_pk),
        ]);
        let parsed_a_col =
            parse_lnurl_env_config(|k| env_mode_a_col.get(k).cloned(), "t-a-col").unwrap();
        let err_a_col =
            run_startup_preflight(&base_relay_config(&owner_pk, parsed_a_col), "t-a-col-boot")
                .unwrap_err();
        assert_eq!(err_a_col.code, ErrorCode::RelayFailClosedMisconfigured);
    }

    #[test]
    fn server_mode_defaults_to_relay_accepts_platform_nip05_and_fails_closed_without_echo() {
        let secret_canary = "SERVER_MODE_SECRET_CANARY_314159";
        let empty: BTreeMap<String, String> = BTreeMap::new();
        assert_eq!(
            parse_server_mode(|k| empty.get(k).cloned(), "t-sm-def").unwrap(),
            ServerMode::Relay
        );

        for (raw, expected) in [
            ("relay", ServerMode::Relay),
            ("RELAY", ServerMode::Relay),
            (" platform_nip05 ", ServerMode::PlatformNip05),
            ("PLATFORM_NIP05", ServerMode::PlatformNip05),
        ] {
            let env = env_from_pairs(&[("PCA_SERVER_MODE", raw)]);
            assert_eq!(
                parse_server_mode(|k| env.get(k).cloned(), "t-sm-ok").unwrap(),
                expected
            );
        }

        for bad in ["", "   ", "invalid", "nip05", "\u{FFFD}", secret_canary] {
            let env = env_from_pairs(&[("PCA_SERVER_MODE", bad)]);
            let err = parse_server_mode(|k| env.get(k).cloned(), "t-sm-bad").unwrap_err();
            assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured);
            assert!(
                !err.safe_detail
                    .as_deref()
                    .unwrap_or("")
                    .contains(secret_canary),
                "safe_detail MUST NEVER echo raw PCA_SERVER_MODE value"
            );
        }
    }

    #[test]
    fn platform_nip05_boot_config_enforces_db_policy_domain_proxy_bind_and_max_handles() {
        let secret_canary = "PLATFORM_BOOT_SECRET_CANARY_271828";

        // 1. Minimal valid config gets safe defaults (`0.0.0.0:8080`, `100_000` handles)
        let ok_env = env_from_pairs(&[
            ("PCA_DATABASE_URL", "sqlite:///var/lib/pca/platform-nip05.db"),
            ("PCA_PLATFORM_DOMAIN", "GetKijiji.com"),
            ("PCA_TRUSTED_PROXY_IP", "172.30.0.2"),
        ]);
        let cfg = parse_platform_nip05_boot_config(|k| ok_env.get(k).cloned(), "t-pn-ok").unwrap();
        assert_eq!(cfg.platform_domain, "getkijiji.com");
        assert_eq!(cfg.trusted_proxy_ip, "172.30.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(cfg.bind_addr, "0.0.0.0:8080".parse::<SocketAddr>().unwrap());
        assert_eq!(cfg.max_handles, DEFAULT_PLATFORM_MAX_HANDLES);

        // 2. Explicit valid overrides accepted
        let custom_env = env_from_pairs(&[
            ("PCA_DATABASE_URL", "sqlite:///var/lib/pca/platform-nip05.db"),
            ("PCA_PLATFORM_DOMAIN", "getkijiji.com"),
            ("PCA_TRUSTED_PROXY_IP", "127.0.0.1"),
            ("PCA_BIND_ADDR", "127.0.0.1:8088"),
            ("PCA_PLATFORM_MAX_HANDLES", "250000"),
        ]);
        let custom =
            parse_platform_nip05_boot_config(|k| custom_env.get(k).cloned(), "t-pn-cust").unwrap();
        assert_eq!(custom.bind_addr, "127.0.0.1:8088".parse::<SocketAddr>().unwrap());
        assert_eq!(custom.max_handles, 250_000);

        // 3. Ephemeral `:memory:` SQLite or missing DB URL rejected fail-closed
        for bad_db in [None, Some(""), Some("sqlite::memory:"), Some("sqlite://:memory:")] {
            let mut pairs = vec![
                ("PCA_PLATFORM_DOMAIN", "getkijiji.com"),
                ("PCA_TRUSTED_PROXY_IP", "172.30.0.2"),
            ];
            if let Some(url) = bad_db {
                pairs.push(("PCA_DATABASE_URL", url));
            }
            let env = env_from_pairs(&pairs);
            assert_eq!(
                parse_platform_nip05_boot_config(|k| env.get(k).cloned(), "t-pn-db")
                    .unwrap_err()
                    .code,
                ErrorCode::RelayFailClosedMisconfigured,
                "bad_db={bad_db:?}"
            );
        }

        // 4. Forbidden/invalid platform domains rejected (zero raw echo!)
        for bad_domain in [
            "",
            "breez.tips",
            "sub.breez.tips",
            "foo.example",
            "bar.test",
            "baz.invalid",
            "example.com",
            "sub.example.com",
            "example.net",
            "example.org",
            "getkijiji.com.",
            "get\\kijiji.com",
            "https://getkijiji.com",
            "getkijiji.com:443",
            "127.0.0.1",
            "relay.local",
            "hidden.onion",
            "xn--bcher-kva.com",
            secret_canary,
        ] {
            let env = env_from_pairs(&[
                ("PCA_DATABASE_URL", "sqlite:///var/lib/pca/platform-nip05.db"),
                ("PCA_PLATFORM_DOMAIN", bad_domain),
                ("PCA_TRUSTED_PROXY_IP", "172.30.0.2"),
            ]);
            let err =
                parse_platform_nip05_boot_config(|k| env.get(k).cloned(), "t-pn-dom").unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::RelayFailClosedMisconfigured,
                "bad_domain={bad_domain:?}"
            );
            assert!(
                !err.safe_detail
                    .as_deref()
                    .unwrap_or("")
                    .contains(secret_canary)
            );
        }

        // 5. Missing/invalid PCA_TRUSTED_PROXY_IP rejected
        let missing_proxy = env_from_pairs(&[
            ("PCA_DATABASE_URL", "sqlite:///var/lib/pca/platform-nip05.db"),
            ("PCA_PLATFORM_DOMAIN", "getkijiji.com"),
        ]);
        assert_eq!(
            parse_platform_nip05_boot_config(|k| missing_proxy.get(k).cloned(), "t-pn-mp")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // 6. Invalid PCA_BIND_ADDR & out-of-bounds PCA_PLATFORM_MAX_HANDLES rejected
        for bad_bind in ["", "0.0.0.0:0", "not-a-socket", " 0.0.0.0:8080 ", secret_canary] {
            let env = env_from_pairs(&[
                ("PCA_DATABASE_URL", "sqlite:///var/lib/pca/platform-nip05.db"),
                ("PCA_PLATFORM_DOMAIN", "getkijiji.com"),
                ("PCA_TRUSTED_PROXY_IP", "172.30.0.2"),
                ("PCA_BIND_ADDR", bad_bind),
            ]);
            let err =
                parse_platform_nip05_boot_config(|k| env.get(k).cloned(), "t-pn-bind").unwrap_err();
            assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured);
            assert!(
                !err.safe_detail
                    .as_deref()
                    .unwrap_or("")
                    .contains(secret_canary)
            );
        }
        for bad_cap in ["", "0", "1000001", "-1", "abc", secret_canary] {
            let env = env_from_pairs(&[
                ("PCA_DATABASE_URL", "sqlite:///var/lib/pca/platform-nip05.db"),
                ("PCA_PLATFORM_DOMAIN", "getkijiji.com"),
                ("PCA_TRUSTED_PROXY_IP", "172.30.0.2"),
                ("PCA_PLATFORM_MAX_HANDLES", bad_cap),
            ]);
            let err =
                parse_platform_nip05_boot_config(|k| env.get(k).cloned(), "t-pn-cap").unwrap_err();
            assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured);
            assert!(
                !err.safe_detail
                    .as_deref()
                    .unwrap_or("")
                    .contains(secret_canary)
            );
        }
    }
}
