//! 7-Field Public Directory Card, `NIP-11` Compliance & Zero-GPS Guards (`INT-01`, `FE-01`, `NEG-05`).

use crate::handles_and_profiles::{is_canonical_hex64, is_valid_public_fqdn};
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

pub fn validate_directory_card(
    card: &DirectoryCard7Fields,
    trace_id: &str,
) -> Result<(), DomainError> {
    if card.name.is_empty() || card.name.chars().count() > 80 {
        return Err(DomainError::new(
            ErrorCode::DirectoryPiiSchemaViolation,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        ));
    }
    if card.welcome_summary.is_empty()
        || card.welcome_summary.chars().count() > 280
        || card.welcome_summary.contains('<')
        || card.welcome_summary.contains('>')
    {
        return Err(DomainError::new(
            ErrorCode::DirectoryPiiSchemaViolation,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        ));
    }
    if card.supported_languages.is_empty() || card.supported_languages.len() > 12 {
        return Err(DomainError::new(
            ErrorCode::DirectoryPiiSchemaViolation,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        ));
    }
    if card.local_currency.len() != 3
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
    if contains_gps_pattern(&card.welcome_summary.to_ascii_lowercase()) {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::directory_and_gps",
            trace_id,
        ));
    }
    Ok(())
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
