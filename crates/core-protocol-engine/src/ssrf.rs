//! Tier-1 Zero-I/O Canonical SSRF Validator (`crates/core-protocol-engine/src/ssrf.rs`, `SEC-P4S6-SPEC-09`).
//!
//! Single audited source of truth shared by `handles_and_profiles`, `adapter-push-allowlist`,
//! `adapter-wallet-spark`, `services/relay-server`, and `test-doubles`:
//! - Strict public lowercase FQDN validation (rejects `.localhost`, `.local`, `.internal`, `.arpa`,
//!   `.lan`, `.home`, `.onion`, `.corp`, `.intranet`, IP literals, uppercase, control chars, `xn--` Punycode).
//! - Strict HTTPS-only port-443 LNURL URL validation (`http://` -> `WalletPlaintextHttpLnurlBlocked`,
//!   non-`https://`/non-443/private/userinfo/fragment/backslash/BiDi -> `WalletLnurlSsrfBlocked`).
//! - Fail-closed post-DNS global-unicast IPv4 & IPv6 filtering (strict `2000::/3` minus Teredo,
//!   BMWG, ORCHID/ORCHIDv2, 6to4, RFC 3849 `2001:db8::/32`, and RFC 9637 `3fff::/20`), parameterized
//!   with caller `ErrorCode` (`PushSsrfBlocked` vs `WalletLnurlSsrfBlocked`).

use crate::handles_and_profiles::has_forbidden_control_or_bidi;
use core_types::{DomainError, ErrorCode};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MODULE_BOUNDARY: &str = "core-protocol-engine::ssrf";

/// Maximum permitted LNURL HTTPS URL byte length (`SEC-P4S6-SPEC-09`, `CR-P4S6-06`).
/// Raised to `4_096` bytes so RFC 3986 percent-encoded multilingual/Urdu/Swahili `kind:9734`
/// zap callback URLs do not false-reject while staying strictly below `8 KiB` HTTP request-line limits.
pub const MAX_LNURL_URL_LEN: usize = 4_096;

/// Mandatory default HTTPS TLS port for outbound LNURL & UnifiedPush requests.
pub const REQUIRED_HTTPS_PORT: u16 = 443;

/// Validated `https://` public-FQDN port-443 URL returned by [`validate_lnurl_https_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedHttpsUrl {
    pub fqdn: String,
    pub port: u16,
    pub path_and_query: String,
}

impl ValidatedHttpsUrl {
    /// Returns the canonical normalized `https://<fqdn><path_and_query>` URL string.
    #[must_use]
    pub fn canonical_url(&self) -> String {
        format!("https://{}{}", self.fqdn, self.path_and_query)
    }
}

/// Validates a strict public lowercase FQDN (`SEC-P4S5-03`, `SEC-P4S6-SPEC-09`):
/// rejects empty, `> 253` bytes, non-ASCII, uppercase, control chars, IPv4/IPv6 literals,
/// single-label hostnames, leading/trailing dots, leading/trailing label hyphens, `xn--` Punycode,
/// and private/special-use TLDs (`localhost`, `.localhost`, `.local`, `.internal`, `.arpa`, `.lan`,
/// `.home`, `.onion`, `.corp`, `.intranet`).
#[must_use]
pub fn is_valid_public_fqdn(domain: &str) -> bool {
    if domain.is_empty()
        || domain.len() > 253
        || !domain.is_ascii()
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain == "localhost"
        || domain.ends_with(".localhost")
        || domain.ends_with(".local")
        || domain.ends_with(".internal")
        || domain.ends_with(".arpa")
        || domain.ends_with(".lan")
        || domain.ends_with(".home")
        || domain.ends_with(".onion")
        || domain.ends_with(".corp")
        || domain.ends_with(".intranet")
        || domain.parse::<IpAddr>().is_ok()
    {
        return false;
    }

    let mut last_label = "";
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || label.starts_with("xn--")
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }

    last_label.len() >= 2 && last_label.bytes().all(|b| b.is_ascii_lowercase())
}

/// Strictly pre-validates an outbound LNURL HTTPS URL (`SEC-P4S6-SPEC-09`, `CR-P4S6-06`):
/// - Rejects empty, `> 4096` bytes, leading/trailing whitespace, ASCII control chars, Unicode BiDi
///   overrides, backslashes `\`, fragments `#`, and authority userinfo `@`.
/// - Rejects `http://` (case-insensitive) with `ErrorCode::WalletPlaintextHttpLnurlBlocked`.
/// - Rejects non-`https://`, non-443 port, IP literals, Punycode, or private/non-public FQDNs with
///   `ErrorCode::WalletLnurlSsrfBlocked`.
pub fn validate_lnurl_https_url(
    raw_url: &str,
    trace_id: &str,
) -> Result<ValidatedHttpsUrl, DomainError> {
    if raw_url.is_empty()
        || raw_url.len() > MAX_LNURL_URL_LEN
        || raw_url != raw_url.trim()
        || has_forbidden_control_or_bidi(raw_url, false)
        || raw_url
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#')
    {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail(
                    "LNURL URL failed length, whitespace, control/BiDi, backslash, or fragment hygiene",
                ),
        );
    }

    if raw_url.len() >= 7 && raw_url[..7].eq_ignore_ascii_case("http://") {
        return Err(DomainError::new(
            ErrorCode::WalletPlaintextHttpLnurlBlocked,
            MODULE_BOUNDARY,
            trace_id,
        )
        .with_detail("plaintext http:// LNURL blocked fail-closed"));
    }

    let Some(rest) = raw_url
        .get(8..)
        .filter(|_| raw_url.len() > 8 && raw_url[..8].eq_ignore_ascii_case("https://"))
    else {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL URL must use https:// scheme"),
        );
    };

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let auth = &rest[..idx];
            let tail = &rest[idx..];
            let pq = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, pq)
        }
        None => (rest, "/".to_string()),
    };

    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
    {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("empty authority, userinfo '@', or IPv6 literal forbidden in LNURL URL"),
        );
    }

    let (host_raw, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(DomainError::new(
                ErrorCode::WalletLnurlSsrfBlocked,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("malformed host/port authority in LNURL URL"));
        }
        let parsed_port = p_str.parse::<u16>().map_err(|_| {
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid port in LNURL URL")
        })?;
        (h, parsed_port)
    } else {
        (authority, REQUIRED_HTTPS_PORT)
    };

    if port != REQUIRED_HTTPS_PORT {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("only HTTPS port 443 is permitted for LNURL"),
        );
    }

    let host_lower = host_raw.to_ascii_lowercase();
    if !is_valid_public_fqdn(&host_lower) {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL host must be a valid public FQDN (no private/local/IP/xn--)"),
        );
    }

    if !path_and_query
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b'\\' && b != b'#')
    {
        return Err(
            DomainError::new(ErrorCode::WalletLnurlSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("LNURL path/query must contain only printable ASCII URI bytes"),
        );
    }

    Ok(ValidatedHttpsUrl {
        fqdn: host_lower,
        port,
        path_and_query,
    })
}

/// Returns `true` if `ip` falls inside any blocked private, loopback, link-local, CG-NAT,
/// documentation, multicast, unspecified, reserved, tunnel, or non-global-unicast CIDR.
#[must_use]
pub fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

/// Blocked IPv4 CIDRs (`SEC-P4S6-SPEC-09`):
/// `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`,
/// `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`,
/// `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4` (incl. `255.255.255.255`).
#[must_use]
pub fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8 (unspecified)
    o[0] == 0
        // 10.0.0.0/8 (RFC 1918)
        || o[0] == 10
        // 100.64.0.0/10 (CG-NAT / shared address space)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        // 127.0.0.0/8 (loopback)
        || o[0] == 127
        // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
        || (o[0] == 169 && o[1] == 254)
        // 172.16.0.0/12 (RFC 1918)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        // 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        // 192.88.99.0/24 (6to4 relay anycast)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        // 192.168.0.0/16 (RFC 1918)
        || (o[0] == 192 && o[1] == 168)
        // 198.18.0.0/15 (benchmarking) & 198.51.100.0/24 (TEST-NET-2)
        || (o[0] == 198 && ((18..=19).contains(&o[1]) || (o[1] == 51 && o[2] == 100)))
        // 203.0.113.0/24 (TEST-NET-3)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + broadcast 255.255.255.255)
        || o[0] >= 224
}

/// Fail-closed IPv6 SSRF guard (`SEC-P4S0-05`, `SEC-P4S6-SPEC-09`):
/// permits ONLY global unicast `2000::/3`, excluding:
/// - `2001::/32` (Teredo)
/// - `2001:2::/48` (BMWG benchmarking)
/// - `2001:10::/28` (ORCHID)
/// - `2001:20::/28` (ORCHIDv2)
/// - `2001:db8::/32` (RFC 3849 documentation)
/// - `2002::/16` (6to4)
/// - `3fff::/20` (RFC 9637 documentation)
///
/// Also defense-in-depth checks `ip.to_ipv4_mapped()` and automatically blocks `::`, `::1`,
/// `::/96`, `::ffff:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`, `fc00::/7`,
/// `fe80::/10`, and `ff00::/8`.
#[must_use]
pub fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    // Explicit defense-in-depth check on IPv4-mapped `::ffff:0:0/96`
    if let Some(v4) = ip.to_ipv4_mapped() {
        let _ = is_forbidden_ipv4(v4);
        return true;
    }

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
    // Block RFC 9637 documentation range `3fff::/20` (`3fff:0000::` .. `3fff:0fff::`)
    if segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000 {
        return true;
    }
    false
}

/// Post-DNS dial-time single-IP validator parameterized with caller `ErrorCode` and module boundary.
pub fn validate_resolved_dial_ip_with_code(
    ip: IpAddr,
    error_code: ErrorCode,
    module_boundary: &'static str,
    trace_id: &str,
) -> Result<(), DomainError> {
    if is_forbidden_ssrf_ip(ip) {
        return Err(
            DomainError::new(error_code, module_boundary, trace_id)
                .with_detail("resolved dial IP falls inside blocked private/special range"),
        );
    }
    Ok(())
}

/// Validates ALL resolved IPs in a DNS RRset and returns the first validated global-unicast IP.
/// Fails closed if `ips` is empty OR if **ANY** returned IP in the RRset is forbidden (defeats
/// mixed public+private RRset smuggling — `SEC-P4S6-SPEC-09`).
pub fn validate_resolved_dial_ips_with_code(
    ips: &[IpAddr],
    error_code: ErrorCode,
    module_boundary: &'static str,
    trace_id: &str,
) -> Result<IpAddr, DomainError> {
    let Some(&first) = ips.first() else {
        return Err(
            DomainError::new(error_code, module_boundary, trace_id)
                .with_detail("empty DNS resolution set"),
        );
    };
    for &ip in ips {
        validate_resolved_dial_ip_with_code(ip, error_code, module_boundary, trace_id)?;
    }
    Ok(first)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn fqdn_validator_rejects_onion_corp_intranet_local_punycode_and_ip_literals() {
        for valid in ["kijiji.app", "pay.example.org", "sub-1.kimbo.co.ke"] {
            assert!(is_valid_public_fqdn(valid), "expected valid FQDN: {valid}");
        }

        for invalid in [
            "",
            "localhost",
            "api.localhost",
            "printer.local",
            "relay.internal",
            "1.0.0.127.in-addr.arpa",
            "router.lan",
            "nas.home",
            "hiddenservice.onion",
            "sub.hidden.onion",
            "intranet.corp",
            "billing.intranet",
            "xn--bcher-kva.example",
            "127.0.0.1",
            "93.184.216.34",
            "::1",
            "Pay.Example.Org",
            ".example.org",
            "example.org.",
            "-bad.example.org",
            "bad-.example.org",
            "singlelabel",
            "a.123",
        ] {
            assert!(
                !is_valid_public_fqdn(invalid),
                "expected FQDN rejection for {invalid:?}"
            );
        }
    }

    #[test]
    fn ipv4_and_ipv6_ssrf_cidrs_including_rfc9637_and_mixed_rrsets_fail_closed() {
        let blocked_v4 = [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ];
        for s in blocked_v4 {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_forbidden_ssrf_ip(ip), "expected IPv4 block for {s}");
        }

        let allowed_v4 = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "172.32.0.1", "100.128.0.1"];
        for s in allowed_v4 {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_forbidden_ssrf_ip(ip), "expected IPv4 allow for {s}");
        }

        let blocked_v6 = [
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:93.184.216.34",
            "64:ff9b::1",
            "64:ff9b:1::1",
            "100::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:db8::1",
            "2002:0a00:0001::1",
            "3fff::1",
            "3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff",
        ];
        for s in blocked_v6 {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_forbidden_ssrf_ip(ip), "expected IPv6 block for {s}");
        }

        let allowed_v6 = [
            "2606:2800:220:1:248:1893:25c8:1946",
            "2001:4860:4860::8888",
            "3fff:1000::1",
        ];
        for s in allowed_v6 {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_forbidden_ssrf_ip(ip), "expected IPv6 allow for {s}");
        }

        // Mixed RRset [public, private] MUST fail closed!
        let mixed = [
            "93.184.216.34".parse::<IpAddr>().unwrap(),
            "127.0.0.1".parse::<IpAddr>().unwrap(),
        ];
        assert_eq!(
            validate_resolved_dial_ips_with_code(
                &mixed,
                ErrorCode::WalletLnurlSsrfBlocked,
                "test",
                "t-mix"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );
        assert_eq!(
            validate_resolved_dial_ips_with_code(
                &mixed,
                ErrorCode::PushSsrfBlocked,
                "test",
                "t-mix-push"
            )
            .unwrap_err()
            .code,
            ErrorCode::PushSsrfBlocked
        );
        assert_eq!(
            validate_resolved_dial_ips_with_code(
                &[],
                ErrorCode::WalletLnurlSsrfBlocked,
                "test",
                "t-empty"
            )
            .unwrap_err()
            .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );
        let ok_set = [
            "93.184.216.34".parse::<IpAddr>().unwrap(),
            "2606:2800:220:1:248:1893:25c8:1946".parse::<IpAddr>().unwrap(),
        ];
        assert_eq!(
            validate_resolved_dial_ips_with_code(
                &ok_set,
                ErrorCode::WalletLnurlSsrfBlocked,
                "test",
                "t-ok"
            )
            .unwrap(),
            ok_set[0]
        );
    }

    #[test]
    fn lnurl_https_url_validator_enforces_scheme_port_fqdn_and_hygiene() {
        let ok = validate_lnurl_https_url(
            "https://Pay.Example.Org:443/.well-known/lnurlp/grace?foo=1",
            "t-ok",
        )
        .unwrap();
        assert_eq!(ok.fqdn, "pay.example.org");
        assert_eq!(ok.port, 443);
        assert_eq!(ok.path_and_query, "/.well-known/lnurlp/grace?foo=1");
        assert_eq!(
            ok.canonical_url(),
            "https://pay.example.org/.well-known/lnurlp/grace?foo=1"
        );

        assert_eq!(
            validate_lnurl_https_url("http://pay.example.org/.well-known/lnurlp/grace", "t-http")
                .unwrap_err()
                .code,
            ErrorCode::WalletPlaintextHttpLnurlBlocked
        );
        assert_eq!(
            validate_lnurl_https_url("HTTP://pay.example.org/x", "t-http-up")
                .unwrap_err()
                .code,
            ErrorCode::WalletPlaintextHttpLnurlBlocked
        );

        for blocked in [
            "ftp://pay.example.org/x",
            "https://pay.example.org:8443/.well-known/lnurlp/grace",
            "https://user@pay.example.org/.well-known/lnurlp/grace",
            "https://127.0.0.1/.well-known/lnurlp/grace",
            "https://[::1]/.well-known/lnurlp/grace",
            "https://hidden.onion/.well-known/lnurlp/grace",
            "https://billing.corp/.well-known/lnurlp/grace",
            "https://api.intranet/.well-known/lnurlp/grace",
            "https://printer.local/.well-known/lnurlp/grace",
            "https://xn--bcher-kva.example/.well-known/lnurlp/grace",
            "https://pay.example.org/.well-known/lnurlp/grace#frag",
            "https://pay.example.org\\evil",
            " https://pay.example.org/.well-known/lnurlp/grace",
            "https://pay.example.org/.well-known/lnurlp/gr\u{202E}ace",
        ] {
            assert_eq!(
                validate_lnurl_https_url(blocked, "t-blk").unwrap_err().code,
                ErrorCode::WalletLnurlSsrfBlocked,
                "expected WalletLnurlSsrfBlocked for {blocked:?}"
            );
        }
    }

    #[test]
    fn lnurl_https_url_validator_enforces_4096_byte_ceiling_cr_p4s6_06() {
        assert_eq!(MAX_LNURL_URL_LEN, 4_096);
        let prefix = "https://pay.example.org/lnurlp/grace/callback?amount=21000&nostr=";

        // Percent-encoded multilingual (Urdu/Swahili) kind:9734 zap callback URL > 2_048 bytes passes
        let encoded_chunk = "%D8%B4%DA%A9%D8%B1%DB%8C%DB%81";
        let mut multilingual_url = String::from(prefix);
        while multilingual_url.len() + encoded_chunk.len() <= 2_500 {
            multilingual_url.push_str(encoded_chunk);
        }
        assert!(multilingual_url.len() > 2_048);
        assert!(multilingual_url.len() <= MAX_LNURL_URL_LEN);
        let ok_multi = validate_lnurl_https_url(&multilingual_url, "t-len-multi").unwrap();
        assert_eq!(ok_multi.canonical_url(), multilingual_url);

        // Exact boundary: 4_096 bytes MUST pass
        let exact_4096 = format!("{prefix}{}", "a".repeat(MAX_LNURL_URL_LEN - prefix.len()));
        assert_eq!(exact_4096.len(), 4_096);
        let ok_4096 = validate_lnurl_https_url(&exact_4096, "t-len-4096").unwrap();
        assert_eq!(ok_4096.canonical_url().len(), 4_096);

        // Exact overflow: 4_097 bytes MUST fail closed with WalletLnurlSsrfBlocked
        let over_4097 = format!("{exact_4096}a");
        assert_eq!(over_4097.len(), 4_097);
        assert_eq!(
            validate_lnurl_https_url(&over_4097, "t-len-4097")
                .unwrap_err()
                .code,
            ErrorCode::WalletLnurlSsrfBlocked
        );
    }
}
