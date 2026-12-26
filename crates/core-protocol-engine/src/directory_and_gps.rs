//! 7-Field Public Directory Card, `NIP-11` Compliance & Zero-GPS Guards (`INT-01`, `FE-01`, `NEG-05`).

use crate::handles_and_profiles::{
    has_forbidden_control_or_bidi, is_canonical_hex64, is_valid_public_fqdn,
};
use crate::ssrf::REQUIRED_HTTPS_PORT;
use core_redaction::contains_gps_pattern;
use core_types::{
    CircularEconomyNip11V1, CommunityLnurlMode, DirectoryCard7Fields, DomainError, ErrorCode,
    NostrEventEnvelope, CIRCULAR_ECONOMY_PROFILE_VERSION, NIP42_MAX_SKEW_SECONDS,
    REQUIRED_SUPPORTED_NIPS,
};
use serde_json::Value;

/// Forbidden GPS / geofence / PII keys anywhere inside a public `directory_card` JSON object.
const FORBIDDEN_GPS_KEYS: &[&str] = &[
    "lat",
    "lon",
    "lng",
    "latitude",
    "longitude",
    "geohash",
    "radius_m",
    "gps",
    "coordinates",
    "geofence",
];

/// Parses and validates raw `directory_card` JSON strictly enforcing the exact 7 safe fields
/// (`DIRECTORY_PII_SCHEMA_VIOLATION` / `ZERO_GPS_VIOLATION`).
pub fn parse_and_validate_directory_card(
    raw_json: &str,
    trace_id: &str,
) -> Result<DirectoryCard7Fields, DomainError> {
    let val: Value = serde_json::from_str(raw_json).map_err(|_| {
        DomainError::new(
            ErrorCode::DirectoryPiiSchemaViolation,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        )
    })?;

    if let Some(obj) = val.as_object() {
        for key in obj.keys() {
            let lower = key.to_ascii_lowercase();
            if FORBIDDEN_GPS_KEYS.contains(&lower.as_str()) {
                return Err(DomainError::new(
                    ErrorCode::ZeroGpsViolation,
                    "core-protocol-engine::directory_and_gps",
                    trace_id,
                )
                .with_detail("GPS or coordinate field forbidden in public directory_card"));
            }
        }
    }

    let card: DirectoryCard7Fields = serde_json::from_value(val).map_err(|_| {
        DomainError::new(
            ErrorCode::DirectoryPiiSchemaViolation,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        )
        .with_detail("unknown or missing field in 7-field directory_card")
    })?;

    validate_directory_card(&card, trace_id)?;
    Ok(card)
}

fn validate_directory_text_field(
    value: &str,
    max_chars: usize,
    trace_id: &str,
) -> Result<(), DomainError> {
    if value.is_empty()
        || value.chars().count() > max_chars
        || value.contains('<')
        || value.contains('>')
        || has_forbidden_control_or_bidi(value, false)
    {
        return Err(DomainError::new(
            ErrorCode::DirectoryPiiSchemaViolation,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        ));
    }
    if contains_gps_pattern(&value.to_ascii_lowercase()) {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        ));
    }
    Ok(())
}

pub fn validate_directory_card(
    card: &DirectoryCard7Fields,
    trace_id: &str,
) -> Result<(), DomainError> {
    validate_directory_text_field(&card.name, 80, trace_id)?;
    validate_directory_text_field(&card.welcome_summary, 280, trace_id)?;
    if card.supported_languages.is_empty() || card.supported_languages.len() > 12 {
        return Err(DomainError::new(
            ErrorCode::DirectoryPiiSchemaViolation,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        ));
    }
    for lang in &card.supported_languages {
        validate_directory_text_field(lang, 16, trace_id)?;
    }
    if !(3..=4).contains(&card.local_currency.len())
        || !card
            .local_currency
            .bytes()
            .all(|b| b.is_ascii_uppercase())
    {
        return Err(DomainError::new(
            ErrorCode::DirectoryPiiSchemaViolation,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        ));
    }
    if card.public_classroom_preview_refs.len() > 5 {
        return Err(DomainError::new(
            ErrorCode::DirectoryPiiSchemaViolation,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        ));
    }
    for preview_ref in &card.public_classroom_preview_refs {
        validate_directory_text_field(preview_ref, 256, trace_id)?;
    }
    Ok(())
}

/// Validates a strict bare `https://<public_fqdn>` origin (`port == 443`, `is_valid_public_fqdn`,
/// empty path, zero query/fragment/userinfo/control/BiDi) and returns the canonical lowercase FQDN
/// (`SEC-M22-02`, `SEC-M22-SPEC-02`).
pub fn parse_and_validate_bare_https_origin(
    raw_url: &str,
    trace_id: &str,
) -> Result<String, DomainError> {
    if raw_url.is_empty()
        || raw_url.len() > 268
        || raw_url != raw_url.trim()
        || has_forbidden_control_or_bidi(raw_url, false)
        || raw_url.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || matches!(b, b'\\' | b'#' | b'?' | b'@' | b'%' | b'[' | b']')
        })
    {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        )
        .with_detail("blossom_url must be a clean bare https://<public_fqdn> origin"));
    }

    let Some(authority) = raw_url.strip_prefix("https://") else {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        )
        .with_detail("blossom_url must use lowercase https:// scheme"));
    };

    if authority.is_empty() || authority.contains('/') {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        )
        .with_detail("blossom_url must be a bare origin with empty path"));
    }

    let (host_raw, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') || p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DomainError::new(
                ErrorCode::BlossomOriginInsecure,
                "core-protocol-engine::directory_and_gps",
                trace_id,
            )
            .with_detail("malformed port in blossom_url"));
        }
        let parsed_port = p_str.parse::<u16>().map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomOriginInsecure,
                "core-protocol-engine::directory_and_gps",
                trace_id,
            )
            .with_detail("invalid port in blossom_url")
        })?;
        (h, parsed_port)
    } else {
        (authority, REQUIRED_HTTPS_PORT)
    };

    if port != REQUIRED_HTTPS_PORT {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        )
        .with_detail("blossom_url must use HTTPS port 443"));
    }

    let host_lower = host_raw.to_ascii_lowercase();
    if !is_valid_public_fqdn(&host_lower) {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        )
        .with_detail("blossom_url host must be a valid public lowercase FQDN"));
    }

    Ok(host_lower)
}

/// Validates a Community Relay's `NIP-11` circular-economy profile v1.0 bound to its exact
/// `relay_host` and optional top-level `pubkey` (`ARCH-M2S2-001` §1.1, `SEC-M22-02`, `SEC-M22-SPEC-02`):
/// - Runs full [`validate_nip11_compliance`] (closed auth, required NIPs, profile v1.0, all 7
///   `directory_card` fields against HTML `<`/`>`, control/BiDi, and Zero-GPS).
/// - Validates `blossom_url` is a strict bare `https://<public_fqdn>` origin (port `443`, empty
///   path, zero query/fragment/userinfo) with `blossom_host != relay_host`.
/// - Validates optional top-level `pubkey` is canonical 64-char lowercase hex when present.
pub fn validate_nip11_compliance_for_relay_host(
    doc: &CircularEconomyNip11V1,
    relay_host: &str,
    optional_pubkey: Option<&str>,
    trace_id: &str,
) -> Result<String, DomainError> {
    validate_nip11_compliance(doc, trace_id)?;

    let norm_relay_host = relay_host.to_ascii_lowercase();
    if relay_host != relay_host.trim()
        || has_forbidden_control_or_bidi(relay_host, false)
        || !is_valid_public_fqdn(&norm_relay_host)
    {
        return Err(DomainError::new(
            ErrorCode::RelayNip11NonCompliant,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        )
        .with_detail("relay_host must be a valid public FQDN"));
    }

    let blossom_host =
        parse_and_validate_bare_https_origin(&doc.circular_economy_profile.blossom_url, trace_id)?;
    if blossom_host == norm_relay_host {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        )
        .with_detail("blossom_url host must be strictly distinct from relay_host"));
    }

    if let Some(pk) = optional_pubkey {
        if has_forbidden_control_or_bidi(pk, false) || !is_canonical_hex64(pk) {
            return Err(DomainError::new(
                ErrorCode::RelayNip11NonCompliant,
                "core-protocol-engine::directory_and_gps",
                trace_id,
            )
            .with_detail("NIP-11 pubkey must be canonical 64-char lowercase hex"));
        }
    }

    Ok(format!("https://{blossom_host}"))
}

/// Validates a Community Relay's `NIP-11` circular-economy profile v1.0 (`PHASE_2_INTEGRATION_CONTRACTS.md` §0.2.1).
pub fn validate_nip11_compliance(
    doc: &CircularEconomyNip11V1,
    trace_id: &str,
) -> Result<(), DomainError> {
    if !doc.limitation.auth_required || !doc.limitation.restricted_writes {
        return Err(DomainError::new(
            ErrorCode::RelayNip11NonCompliant,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        )
        .with_detail("auth_required and restricted_writes must both be true"));
    }

    for required_nip in REQUIRED_SUPPORTED_NIPS {
        if !doc.supported_nips.contains(required_nip) {
            return Err(DomainError::new(
                ErrorCode::RelayNip11NonCompliant,
                "core-protocol-engine::directory_and_gps",
                trace_id,
            )
            .with_detail("missing mandatory supported NIP"));
        }
    }

    let p = &doc.circular_economy_profile;
    if p.version != CIRCULAR_ECONOMY_PROFILE_VERSION
        || p.relay_auth_mode != "closed_nip42_req_event"
        || p.nip42_max_skew_seconds != NIP42_MAX_SKEW_SECONDS
        || p.blossom_private_class != "hybrid_b1_b2"
        || p.steward_report_delivery != "multi_steward_fanout_nip59"
    {
        return Err(DomainError::new(
            ErrorCode::RelayNip11NonCompliant,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        ));
    }

    if !p.blossom_url.starts_with("https://") {
        return Err(DomainError::new(
            ErrorCode::BlossomOriginInsecure,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        ));
    }

    if p.admission_modes.is_empty() {
        return Err(DomainError::new(
            ErrorCode::RelayNip11NonCompliant,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        ));
    }

    for mode in &p.admission_modes {
        let lower = mode.to_ascii_lowercase();
        if lower.contains("gps") || lower.contains("geo") || lower.contains("location") {
            return Err(DomainError::new(
                ErrorCode::ZeroGpsViolation,
                "core-protocol-engine::directory_and_gps",
                trace_id,
            ));
        }
        if !matches!(
            mode.as_str(),
            "invite_qr" | "wot_vouch" | "probation_lobby"
        ) {
            return Err(DomainError::new(
                ErrorCode::RelayNip11NonCompliant,
                "core-protocol-engine::directory_and_gps",
                trace_id,
            ));
        }
    }

    validate_directory_card(&p.directory_card, trace_id)?;

    if let Some(ref lp) = p.lnurl_profile {
        if !is_valid_public_fqdn(&lp.lnurl_domain) {
            return Err(DomainError::new(
                ErrorCode::RelayNip11NonCompliant,
                "core-protocol-engine::directory_and_gps",
                trace_id,
            )
            .with_detail("lnurl_profile.lnurl_domain must be a valid public lowercase FQDN"));
        }
        if let Some(ref nip05_dom) = lp.nip05_domain {
            if !is_valid_public_fqdn(nip05_dom) {
                return Err(DomainError::new(
                    ErrorCode::RelayNip11NonCompliant,
                    "core-protocol-engine::directory_and_gps",
                    trace_id,
                )
                .with_detail("lnurl_profile.nip05_domain must be a valid public lowercase FQDN"));
            }
        }
        if !is_canonical_hex64(&lp.authoritative_lnurl_nostr_pubkey) {
            return Err(DomainError::new(
                ErrorCode::RelayNip11NonCompliant,
                "core-protocol-engine::directory_and_gps",
                trace_id,
            )
            .with_detail("authoritative_lnurl_nostr_pubkey must be canonical 64-char lowercase hex"));
        }
        if let Some(ref pub_pk) = lp.zap_receipt_publisher_pubkey {
            if !is_canonical_hex64(pub_pk)
                || lp.mode != CommunityLnurlMode::SelfHostedCommunityLnurl
            {
                return Err(DomainError::new(
                    ErrorCode::RelayNip11NonCompliant,
                    "core-protocol-engine::directory_and_gps",
                    trace_id,
                )
                .with_detail("zap_receipt_publisher_pubkey must be canonical 64-hex and Mode A only"));
            }
        }
    }

    Ok(())
}

/// Validates any Nostr event (especially `NIP-52` calendar events & `NIP-99` listings) against
/// the Zero-GPS invariant (`ADR-0003` §4.2 #4 & `ADR-0004` §4.2 #3):
/// rejects `["g", ...]` geohash tags (`< 10 km` or any `NIP-52` geohash), `geo:`, `maps.google.com`,
/// `openstreetmap.org/#map=`, and raw decimal `lat,lon` pairs.
pub fn enforce_zero_gps_on_event(
    event: &NostrEventEnvelope,
    trace_id: &str,
) -> Result<(), DomainError> {
    let is_nip52 = matches!(event.kind, 31922..=31925);

    for tag in &event.tags {
        if let Some(key) = tag.first().map(String::as_str) {
            if key == "g" {
                let val = tag.get(1).map(String::as_str).unwrap_or("");
                // On NIP-52 any `g` tag is forbidden; elsewhere any fine geohash >= 4 chars (< ~20km) is blocked
                if is_nip52 || val.len() >= 4 {
                    return Err(DomainError::new(
                        ErrorCode::ZeroGpsViolation,
                        "core-protocol-engine::directory_and_gps",
                        trace_id,
                    )
                    .with_detail("geohash g-tag violates Zero-GPS invariant"));
                }
            }
        }
        for val in tag.iter().skip(1) {
            if contains_gps_pattern(&val.to_ascii_lowercase()) {
                return Err(DomainError::new(
                    ErrorCode::ZeroGpsViolation,
                    "core-protocol-engine::directory_and_gps",
                    trace_id,
                )
                .with_detail("coordinate URL or lat,lon detected in event tag"));
            }
        }
    }

    if contains_gps_pattern(&event.content.to_ascii_lowercase()) {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        )
        .with_detail("coordinate URL or lat,lon detected in event content"));
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use core_types::{BoardPolicySummary, CircularEconomyProfileV1, Nip11Limitation};

    fn sample_valid_nip11() -> CircularEconomyNip11V1 {
        CircularEconomyNip11V1 {
            supported_nips: REQUIRED_SUPPORTED_NIPS.to_vec(),
            limitation: Nip11Limitation {
                auth_required: true,
                restricted_writes: true,
            },
            circular_economy_profile: CircularEconomyProfileV1 {
                version: CIRCULAR_ECONOMY_PROFILE_VERSION.to_string(),
                relay_auth_mode: "closed_nip42_req_event".to_string(),
                nip42_max_skew_seconds: NIP42_MAX_SKEW_SECONDS,
                admission_modes: vec!["invite_qr".to_string()],
                blossom_url: "https://media.community.example".to_string(),
                blossom_private_class: "hybrid_b1_b2".to_string(),
                steward_report_delivery: "multi_steward_fanout_nip59".to_string(),
                directory_card: DirectoryCard7Fields {
                    name: "Community Hub".to_string(),
                    welcome_summary: "Closed Bitcoin circular economy community.".to_string(),
                    approx_member_count: 120,
                    verified_merchant_count: 14,
                    supported_languages: vec!["en".to_string(), "sw".to_string()],
                    local_currency: "KES".to_string(),
                    public_classroom_preview_refs: vec!["30023:abc:intro".to_string()],
                },
                board_policy_summary: BoardPolicySummary {
                    merchant_max_active_discounts: 3,
                    merchant_broadcast_max_per_24h: 1,
                    merchant_discount_max_expiry_seconds: 2_592_000,
                },
                lnurl_profile: None,
            },
        }
    }

    #[test]
    fn nip11_for_relay_host_accepts_valid_bare_blossom_origin_and_optional_pubkey() {
        let doc = sample_valid_nip11();
        let pk = "a".repeat(64);
        assert_eq!(
            validate_nip11_compliance_for_relay_host(
                &doc,
                "relay.community.example",
                Some(&pk),
                "t-nip11-ok",
            )
            .unwrap(),
            "https://media.community.example"
        );
        assert_eq!(
            validate_nip11_compliance_for_relay_host(
                &doc,
                "relay.community.example",
                None,
                "t-nip11-ok-nopk",
            )
            .unwrap(),
            "https://media.community.example"
        );
    }

    #[test]
    fn nip11_for_relay_host_rejects_same_host_non_bare_blossom_bad_pubkey_and_card_injection() {
        // 1. blossom_host == relay_host -> BlossomOriginInsecure
        let mut same_host = sample_valid_nip11();
        same_host.circular_economy_profile.blossom_url = "https://relay.community.example".to_string();
        assert_eq!(
            validate_nip11_compliance_for_relay_host(
                &same_host,
                "relay.community.example",
                None,
                "t-same-host",
            )
            .unwrap_err()
            .code,
            ErrorCode::BlossomOriginInsecure
        );

        // 2. Non-bare path, query, fragment, userinfo, non-443 port, IP, localhost, http:// -> BlossomOriginInsecure
        for bad_blossom in [
            "http://media.community.example",
            "https://media.community.example/sub",
            "https://media.community.example/",
            "https://media.community.example?x=1",
            "https://media.community.example#frag",
            "https://user@media.community.example",
            "https://media.community.example:8443",
            "https://127.0.0.1",
            "https://media.localhost",
            "https://media.local",
            "https://xn--bcher-kva.example",
        ] {
            let mut doc = sample_valid_nip11();
            doc.circular_economy_profile.blossom_url = bad_blossom.to_string();
            assert_eq!(
                validate_nip11_compliance_for_relay_host(
                    &doc,
                    "relay.community.example",
                    None,
                    "t-bad-blossom",
                )
                .unwrap_err()
                .code,
                ErrorCode::BlossomOriginInsecure,
                "expected BlossomOriginInsecure for {bad_blossom:?}"
            );
        }

        // 3. Invalid optional pubkey -> RelayNip11NonCompliant
        for bad_pk in ["", "ABCD", &"A".repeat(64), &"g".repeat(64), "a\u{202E}b"] {
            let doc = sample_valid_nip11();
            assert_eq!(
                validate_nip11_compliance_for_relay_host(
                    &doc,
                    "relay.community.example",
                    Some(bad_pk),
                    "t-bad-pk",
                )
                .unwrap_err()
                .code,
                ErrorCode::RelayNip11NonCompliant
            );
        }

        // 4. HTML / BiDi / GPS across name, welcome_summary, supported_languages, classroom refs
        let mut html_name = sample_valid_nip11();
        html_name.circular_economy_profile.directory_card.name = "<script>x</script>".to_string();
        assert_eq!(
            validate_nip11_compliance_for_relay_host(
                &html_name,
                "relay.community.example",
                None,
                "t-html-name",
            )
            .unwrap_err()
            .code,
            ErrorCode::DirectoryPiiSchemaViolation
        );

        let mut bidi_name = sample_valid_nip11();
        bidi_name.circular_economy_profile.directory_card.name = "Hub \u{202E}X".to_string();
        assert_eq!(
            validate_nip11_compliance_for_relay_host(
                &bidi_name,
                "relay.community.example",
                None,
                "t-bidi-name",
            )
            .unwrap_err()
            .code,
            ErrorCode::DirectoryPiiSchemaViolation
        );

        let mut gps_name = sample_valid_nip11();
        gps_name.circular_economy_profile.directory_card.name = "Hub -1.2921, 36.8219".to_string();
        assert_eq!(
            validate_nip11_compliance_for_relay_host(
                &gps_name,
                "relay.community.example",
                None,
                "t-gps-name",
            )
            .unwrap_err()
            .code,
            ErrorCode::ZeroGpsViolation
        );

        let mut bidi_lang = sample_valid_nip11();
        bidi_lang
            .circular_economy_profile
            .directory_card
            .supported_languages = vec!["en\u{202E}".to_string()];
        assert_eq!(
            validate_nip11_compliance_for_relay_host(
                &bidi_lang,
                "relay.community.example",
                None,
                "t-bidi-lang",
            )
            .unwrap_err()
            .code,
            ErrorCode::DirectoryPiiSchemaViolation
        );

        let mut gps_ref = sample_valid_nip11();
        gps_ref
            .circular_economy_profile
            .directory_card
            .public_classroom_preview_refs = vec!["geo:-1.2921,36.8219".to_string()];
        assert_eq!(
            validate_nip11_compliance_for_relay_host(
                &gps_ref,
                "relay.community.example",
                None,
                "t-gps-ref",
            )
            .unwrap_err()
            .code,
            ErrorCode::ZeroGpsViolation
        );

        let mut html_ref = sample_valid_nip11();
        html_ref
            .circular_economy_profile
            .directory_card
            .public_classroom_preview_refs = vec!["<b>bad</b>".to_string()];
        assert_eq!(
            validate_nip11_compliance_for_relay_host(
                &html_ref,
                "relay.community.example",
                None,
                "t-html-ref",
            )
            .unwrap_err()
            .code,
            ErrorCode::DirectoryPiiSchemaViolation
        );
    }

    #[test]
    fn directory_card_local_currency_accepts_3_to_4_uppercase_ascii_including_sats() {
        for ok_code in ["KES", "SATS"] {
            let mut doc = sample_valid_nip11();
            doc.circular_economy_profile.directory_card.local_currency = ok_code.to_string();
            assert!(
                validate_directory_card(&doc.circular_economy_profile.directory_card, "t-cur-ok")
                    .is_ok(),
                "directory_card.local_currency MUST accept {ok_code}"
            );
        }
        for bad_code in ["AB", "ABCDE", "sat"] {
            let mut doc = sample_valid_nip11();
            doc.circular_economy_profile.directory_card.local_currency = bad_code.to_string();
            assert_eq!(
                validate_directory_card(&doc.circular_economy_profile.directory_card, "t-cur-bad")
                    .unwrap_err()
                    .code,
                ErrorCode::DirectoryPiiSchemaViolation,
                "directory_card.local_currency MUST reject {bad_code}"
            );
        }
    }
}
