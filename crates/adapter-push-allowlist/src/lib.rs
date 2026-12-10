//! Tier-1 Blind Push 3-Field Allowlist & UnifiedPush Outbound SSRF Guard (`ADR-0005` / `SEC-P3-02` / `SEC-P4S0-05`).
//!
//! Enforces:
//! 1. Exact locked 3-field `INT-02` blind wakeup payload:
//!    `{"type":"wake","wake_id":"<opaque_uuid>","issued_at_bucket":<unix_minute>}`
//!    (`0` `community_hash`, `0` titles, `0` bodies, `0` sats/fiat, `0` names).
//! 2. UnifiedPush outbound SSRF guard (`https://`-only, default port `443`, `max_redirects = 0`,
//!    strict authority parsing over `['/', '?', '#']`, zero backslashes/whitespace/trailing-dot localhost,
//!    and fail-closed global-unicast post-DNS dial-time IP block covering RFC1918, loopback, link-local,
//!    IPv6 ULA `fc00::/7`, IPv4-mapped `::ffff:0:0/96`, IPv4-compatible `::/96`, NAT64, 6to4 `2002::/16`,
//!    Teredo `2001::/32`, doc `2001:db8::/32`, unspecified, multicast, CGNAT, and `169.254.169.254`).

use core_ports::BlindWakeFrame;
use core_types::{DomainError, ErrorCode};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Hard redirect ceiling for UnifiedPush outbound HTTP clients (`ADR-0005` §4 #1).
pub const UNIFIEDPUSH_MAX_REDIRECTS: usize = 0;

/// Default required TLS port for UnifiedPush endpoints.
pub const UNIFIEDPUSH_DEFAULT_PORT: u16 = 443;

fn is_valid_wake_id(wake_id: &str) -> bool {
    !wake_id.is_empty()
        && wake_id.len() <= 64
        && wake_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Builds and strictly validates the exact 3-field `INT-02` blind wakeup JSON string.
/// `issued_at_bucket` is deterministically rounded down to the UTC minute bucket.
pub fn serialize_blind_wake(
    wake_id: &str,
    now_unix: i64,
    trace_id: &str,
) -> Result<(BlindWakeFrame, String), DomainError> {
    if !is_valid_wake_id(wake_id) {
        return Err(DomainError::new(
            ErrorCode::PushPayloadPiiViolation,
            "adapter-push-allowlist",
            trace_id,
        )
        .with_detail("wake_id must be a short opaque ASCII token"));
    }

    if now_unix < 0 {
        return Err(DomainError::new(
            ErrorCode::PushPayloadPiiViolation,
            "adapter-push-allowlist",
            trace_id,
        )
        .with_detail("now_unix must be non-negative"));
    }
    let issued_at_bucket = now_unix - now_unix.rem_euclid(60);
    let frame = BlindWakeFrame {
        r#type: "wake".to_string(),
        wake_id: wake_id.to_string(),
        issued_at_bucket,
    };

    let json = serde_json::to_string(&frame).map_err(|_| {
        DomainError::new(
            ErrorCode::PushPayloadPiiViolation,
            "adapter-push-allowlist",
            trace_id,
        )
    })?;

    validate_outbound_blind_wake_json(&json, trace_id)?;
    Ok((frame, json))
}

/// Positive-allowlist pre-egress spy enforcing the exact 3 fields of `INT-02`.
/// Rejects ANY extra key (including `community_hash`, `body`, `title`, `amount`, `sender`)
/// and enforces strict `wake_id` charset hygiene (`SEC-P4S0-05`).
pub fn validate_outbound_blind_wake_json(raw_json: &str, trace_id: &str) -> Result<(), DomainError> {
    let parsed: Value = serde_json::from_str(raw_json).map_err(|_| {
        DomainError::new(
            ErrorCode::PushPayloadPiiViolation,
            "adapter-push-allowlist",
            trace_id,
        )
    })?;

    let obj = parsed.as_object().ok_or_else(|| {
        DomainError::new(
            ErrorCode::PushPayloadPiiViolation,
            "adapter-push-allowlist",
            trace_id,
        )
    })?;

    if obj.len() != 3 {
        return Err(DomainError::new(
            ErrorCode::PushPayloadPiiViolation,
            "adapter-push-allowlist",
            trace_id,
        )
        .with_detail("outbound push frame must contain exactly 3 allowlisted keys"));
    }

    let type_ok = obj.get("type").and_then(Value::as_str) == Some("wake");
    let wake_id_ok = obj
        .get("wake_id")
        .and_then(Value::as_str)
        .is_some_and(is_valid_wake_id);
    let bucket_ok = obj
        .get("issued_at_bucket")
        .and_then(Value::as_i64)
        .is_some_and(|b| b >= 0 && b % 60 == 0);

    if !(type_ok && wake_id_ok && bucket_ok) {
        return Err(DomainError::new(
            ErrorCode::PushPayloadPiiViolation,
            "adapter-push-allowlist",
            trace_id,
        )
        .with_detail("outbound push frame violated INT-02 exact 3-field allowlist"));
    }

    Ok(())
}

/// Parsed UnifiedPush endpoint URL after scheme/port/host pre-validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPushTarget {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Validates a UnifiedPush endpoint URL BEFORE DNS resolution (`https://`-only, port 443,
/// zero backslashes/whitespace/control chars, zero embedded credentials, zero trailing-dot localhost,
/// and zero direct forbidden IP literals — `SEC-P4S0-05`).
pub fn validate_unifiedpush_url(
    endpoint_url: &str,
    trace_id: &str,
) -> Result<ValidatedPushTarget, DomainError> {
    if endpoint_url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err(DomainError::new(
            ErrorCode::PushSsrfBlocked,
            "adapter-push-allowlist",
            trace_id,
        )
        .with_detail("control characters, whitespace, or backslash forbidden in UnifiedPush URL"));
    }

    let rest = endpoint_url.strip_prefix("https://").ok_or_else(|| {
        DomainError::new(
            ErrorCode::PushSsrfBlocked,
            "adapter-push-allowlist",
            trace_id,
        )
        .with_detail("only https:// endpoints permitted")
    })?;

    // Split authority strictly on first '/', '?', or '#' (`SEC-P4S0-05`)
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(DomainError::new(
            ErrorCode::PushSsrfBlocked,
            "adapter-push-allowlist",
            trace_id,
        )
        .with_detail("empty authority or embedded credentials forbidden"));
    }

    let (host, port) = parse_host_and_port(authority, trace_id)?;
    if host.is_empty() || port != UNIFIEDPUSH_DEFAULT_PORT {
        return Err(DomainError::new(
            ErrorCode::PushSsrfBlocked,
            "adapter-push-allowlist",
            trace_id,
        )
        .with_detail("empty host or non-443 UnifiedPush port blocked by default SSRF policy"));
    }

    // Normalize trailing DNS root dot(s) before local-hostname check (`localhost.` blocked!)
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    if lower_host.is_empty()
        || lower_host == "localhost"
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".local")
        || lower_host.ends_with(".internal")
    {
        return Err(DomainError::new(
            ErrorCode::PushSsrfBlocked,
            "adapter-push-allowlist",
            trace_id,
        )
        .with_detail("local/internal hostname blocked"));
    }

    // Reject direct literal IPs that are non-global before attempting DNS resolution (use normalized lower_host)
    if let Ok(ip) = lower_host.parse::<IpAddr>() {
        validate_resolved_dial_ip(ip, trace_id)?;
    }

    Ok(ValidatedPushTarget {
        host: lower_host,
        port,
        path: path.to_string(),
    })
}

fn parse_host_and_port(authority: &str, trace_id: &str) -> Result<(String, u16), DomainError> {
    if let Some(stripped) = authority.strip_prefix('[') {
        let close = stripped.find(']').ok_or_else(|| {
            DomainError::new(
                ErrorCode::PushSsrfBlocked,
                "adapter-push-allowlist",
                trace_id,
            )
        })?;
        let host = &stripped[..close];
        // Strict IPv6 literal parsing rejects zone-ID smuggling (`[fe80::1%25eth0]`) (`SEC-P4S1-13`)
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(DomainError::new(
                ErrorCode::PushSsrfBlocked,
                "adapter-push-allowlist",
                trace_id,
            )
            .with_detail("bracketed host must be a valid bare IPv6 address"));
        }
        let tail = &stripped[close + 1..];
        let port = if tail.is_empty() {
            UNIFIEDPUSH_DEFAULT_PORT
        } else if let Some(p_str) = tail.strip_prefix(':') {
            p_str.parse::<u16>().map_err(|_| {
                DomainError::new(
                    ErrorCode::PushSsrfBlocked,
                    "adapter-push-allowlist",
                    trace_id,
                )
            })?
        } else {
            return Err(DomainError::new(
                ErrorCode::PushSsrfBlocked,
                "adapter-push-allowlist",
                trace_id,
            ));
        };
        Ok((host.to_string(), port))
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        // Reject unbracketed IPv6 or extra colons (`CR-P4S1-12`)
        if h.contains(':') {
            return Err(DomainError::new(
                ErrorCode::PushSsrfBlocked,
                "adapter-push-allowlist",
                trace_id,
            )
            .with_detail("unbracketed IPv6 literal forbidden"));
        }
        let port = p_str.parse::<u16>().map_err(|_| {
            DomainError::new(
                ErrorCode::PushSsrfBlocked,
                "adapter-push-allowlist",
                trace_id,
            )
        })?;
        Ok((h.to_string(), port))
    } else {
        Ok((authority.to_string(), UNIFIEDPUSH_DEFAULT_PORT))
    }
}

/// Rejects ANY HTTP redirect (`3xx`) on UnifiedPush outbound delivery (`UNIFIEDPUSH_MAX_REDIRECTS = 0`).
pub fn check_http_redirect_forbidden(status_code: u16, trace_id: &str) -> Result<(), DomainError> {
    if (300..400).contains(&status_code) {
        return Err(DomainError::new(
            ErrorCode::PushSsrfBlocked,
            "adapter-push-allowlist",
            trace_id,
        )
        .with_detail("HTTP redirects are strictly disabled on UnifiedPush delivery (max_redirects=0)"));
    }
    Ok(())
}

/// Post-DNS dial-time IP validator defeating DNS rebinding, IPv4-mapped/compatible IPv6 bypasses,
/// RFC1918, loopback, link-local, ULA, unspecified, multicast, CGNAT, 6to4, Teredo, and cloud metadata.
pub fn validate_resolved_dial_ip(ip: IpAddr, trace_id: &str) -> Result<(), DomainError> {
    if is_forbidden_ssrf_ip(ip) {
        return Err(DomainError::new(
            ErrorCode::PushSsrfBlocked,
            "adapter-push-allowlist",
            trace_id,
        )
        .with_detail("resolved dial IP falls inside blocked private/special range"));
    }
    Ok(())
}

/// Validates ALL resolved IPs for a hostname (fails closed if ANY resolved IP is forbidden or empty).
pub fn validate_resolved_dial_ips(ips: &[IpAddr], trace_id: &str) -> Result<(), DomainError> {
    if ips.is_empty() {
        return Err(DomainError::new(
            ErrorCode::PushSsrfBlocked,
            "adapter-push-allowlist",
            trace_id,
        )
        .with_detail("empty DNS resolution set"));
    }
    for &ip in ips {
        validate_resolved_dial_ip(ip, trace_id)?;
    }
    Ok(())
}

#[must_use]
pub fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8 (unspecified)
    o[0] == 0
        // 10.0.0.0/8 (RFC1918)
        || o[0] == 10
        // 100.64.0.0/10 (CGNAT / shared address space)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        // 127.0.0.0/8 (loopback)
        || o[0] == 127
        // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
        || (o[0] == 169 && o[1] == 254)
        // 172.16.0.0/12 (RFC1918)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        // 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        // 192.88.99.0/24 (6to4 relay anycast)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        // 192.168.0.0/16 (RFC1918)
        || (o[0] == 192 && o[1] == 168)
        // 198.18.0.0/15 (benchmarking) & 198.51.100.0/24 (TEST-NET-2)
        || (o[0] == 198 && ((18..=19).contains(&o[1]) || (o[1] == 51 && o[2] == 100)))
        // 203.0.113.0/24 (TEST-NET-3)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + broadcast 255.255.255.255)
        || o[0] >= 224
}

/// Fail-closed IPv6 SSRF guard (`SEC-P4S0-05`): permits ONLY public global unicast `2000::/3`,
/// excluding special/tunnel/doc blocks (`2001::/32` Teredo, `2001:2::/48` benchmarking,
/// `2001:10::/28` ORCHID, `2001:20::/28` ORCHIDv2, `2001:db8::/32` documentation, `2002::/16` 6to4).
/// Automatically blocks `::`, `::1`, `::/96` (IPv4-compatible), `::ffff:0:0/96` (IPv4-mapped),
/// `::ffff:0:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`, `fc00::/7`, `fe80::/10`, `ff00::/8`.
fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    // Must be inside Global Unicast `2000::/3` (`0x2000..=0x3fff`)
    if (segs[0] & 0xe000) != 0x2000 {
        return true;
    }
    // Block 6to4 `2002::/16` (can tunnel arbitrary private IPv4!)
    if segs[0] == 0x2002 {
        return true;
    }
    // Block `2001::` special-use sub-blocks
    if segs[0] == 0x2001
        && (segs[1] == 0x0000 // Teredo `2001::/32`
            || (segs[1] == 0x0002 && segs[2] == 0x0000) // Benchmarking `2001:2::/48`
            || (segs[1] & 0xfff0) == 0x0010 // ORCHID `2001:10::/28`
            || (segs[1] & 0xfff0) == 0x0020 // ORCHIDv2 `2001:20::/28`
            || segs[1] == 0x0db8) // Documentation `2001:db8::/32`
    {
        return true;
    }
    false
}
