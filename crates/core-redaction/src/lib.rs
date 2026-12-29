//! Tier-1 Pillar R3.3 16-Class Pre-Egress PII/Secret Scrubber & Halt-on-Leak Breaker (`INT-07`).
//!
//! Enforces `PHASE_2_INTEGRATION_CONTRACTS.md` §2 (`INT-07` — 16 mandatory deny-list classes)
//! with linear-time, ReDoS-immune deterministic scanning and zero external I/O (`DAG-01`, `DAG-05`).
//! Remediates `SEC-P4S0-04` & `QA-S0-02`: embedded BIP-39 mnemonics, `=`/`/` delimiters on email/IP,
//! raw 64-hex private key context, and enforcing `TELEMETRY_REDACTION_HALT` on subsequent emits.

use core_ports::{StructuredTelemetryRecord, TelemetryAndRedactionPort};
use core_types::{DomainError, ErrorCode};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

pub const REDACTED_TOKEN: &str = "<REDACTED_R3_3>";
pub const REDACTED_OAUTH_CALLBACK_URI: &str = "/admin/osm-callback?<REDACTED_OAUTH_CALLBACK>";

/// Canonical 16 Pillar R3.3 Deny-List Classes (`INT-07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RedactionClass {
    /// 1. BIP-39 12/24-word mnemonics & raw wallet seeds
    Bip39MnemonicOrSeed = 1,
    /// 2. Spark key shares & recovery bundles
    SparkKeyShareOrRecoveryBundle = 2,
    /// 3. Nostr `nsec1...`, `ncryptsec1...`, raw 64-hex private keys, passphrases, Spend PINs
    NostrSecretOrPin = 3,
    /// 4. `NIP-42` (`kind:22242`) & `NIP-98` (`kind:27235`) signatures & challenge strings
    Nip42OrNip98Auth = 4,
    /// 5. `BOLT11` (`lnbc...`/`lntb...`/`lnbcrt...`) invoices, preimages, payment memos
    Bolt11OrPreimageOrMemo = 5,
    /// 6. `LNURL` (`lnurl1...`) secrets & callback tokens
    LnurlSecret = 6,
    /// 7. `NIP-43` invite codes/tokens & Merchant POS pairing codes
    InviteOrPosPairingCode = 7,
    /// 8. Push device registration tokens
    PushDeviceToken = 8,
    /// 9. Raw GPS coordinates (`lat`/`lon`) & fine geohashes (`< 10 km`)
    GpsOrFineGeohash = 9,
    /// 10. Photo `EXIF`/`IPTC`/`XMP` metadata segments
    MediaExifMetadata = 10,
    /// 11. Plaintext or ciphertext `NIP-17`/`NIP-59` DMs
    Nip17OrNip59Dm = 11,
    /// 12. `NIP-78` self-encrypted learner progress plaintexts
    Nip78LearnerProgress = 12,
    /// 13. `NIP-56` reporter pubkeys, report notes & blind HMAC bucket keys
    Nip56ReporterOrHmacKey = 13,
    /// 14. Member legal names, phones, emails, home addresses & baby birthdates
    MemberPersonalPii = 14,
    /// 15. Member IPv4/IPv6 addresses
    IpAddress = 15,
    /// 16. `NIP-47` NWC connection URIs (`nostr+walletconnect://`) & NWC shared secrets
    Nip47NwcSecret = 16,
}

/// Result of scanning a field or text payload against all 16 R3.3 deny-list classes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubOutcome {
    pub scrubbed: String,
    pub matched_classes: Vec<RedactionClass>,
}

impl ScrubOutcome {
    #[must_use]
    pub fn had_leak(&self) -> bool {
        !self.matched_classes.is_empty()
    }
}

/// Checks if a structured context key name directly identifies one of the 16 forbidden R3.3 classes.
#[must_use]
pub fn classify_forbidden_key(key: &str) -> Option<RedactionClass> {
    let k = key.to_ascii_lowercase();
    if matches_any(
        &k,
        &[
            "mnemonic",
            "wallet_mnemonic",
            "recovery_mnemonic",
            "seed_phrase",
            "wallet_seed",
            "bip39",
        ],
    ) {
        return Some(RedactionClass::Bip39MnemonicOrSeed);
    }
    if matches_any(&k, &["spark_key", "spark_share", "recovery_bundle"]) {
        return Some(RedactionClass::SparkKeyShareOrRecoveryBundle);
    }
    if matches_any(
        &k,
        &[
            "nsec",
            "ncryptsec",
            "private_key",
            "privkey",
            "spend_pin",
            "biometric_pin",
            "passphrase",
            "secret_key",
            "master_storage_key",
            "master_storage_key_hex",
            "storage_wrap_key",
            "osm_access_token",
            "osm_refresh_token",
            "osm_oauth_code",
            "osm_oauth_state",
            "osm_code_verifier",
            "osm_client_secret",
            "pca_osm_token_encryption_key_hex",
            "token_ciphertext_b64",
            "token_nonce_b64",
            "breez_api_key",
            "pca_breez_api_key",
            "breez_proxy_shared_secret",
            "x_breez_reverse_proxy_shared_secret",
            "x-breez-reverse-proxy-shared-secret",
        ],
    ) || k == "msk"
        || k.ends_with("_msk")
        || k.starts_with("msk_")
    {
        return Some(RedactionClass::NostrSecretOrPin);
    }
    if matches_any(
        &k,
        &[
            "nip42_challenge",
            "nip42_sig",
            "nip98_auth",
            "auth_challenge",
            "blossom_auth",
            "x-nostr-auth",
            "x_nostr_auth",
            "csrf_token",
            "x_kijiji_csrf",
            "x-kijiji-csrf",
            "kind_22242",
            "kind_27235",
            "kind_24242",
        ],
    ) || k == "challenge"
        || k.ends_with("_challenge")
    {
        return Some(RedactionClass::Nip42OrNip98Auth);
    }
    if matches_any(
        &k,
        &[
            "bolt11",
            "invoice",
            "preimage",
            "payment_memo",
            "pay_memo",
            "zap_comment",
            "zap_note",
            "zap_request",
            "kind_9734",
            "kind_9735",
        ],
    ) {
        return Some(RedactionClass::Bolt11OrPreimageOrMemo);
    }
    if matches_any(&k, &["lnurl", "lnurl_callback", "lnurl_secret"]) {
        return Some(RedactionClass::LnurlSecret);
    }
    if matches_any(
        &k,
        &[
            "invite_code",
            "invite_uri",
            "qr_uri",
            "claim_code",
            "pairing_code",
            "pos_pairing",
            "pos_display_token",
            "pos_session_token",
            "pos_display_url",
            "delegation_token",
            "transfer_code",
            "address_transfer",
            "poll_secret",
            "qr_poll_secret",
            "admin_session_token",
            "admin_bearer_token",
        ],
    ) {
        return Some(RedactionClass::InviteOrPosPairingCode);
    }
    if matches_any(
        &k,
        &[
            "push_token",
            "device_token",
            "fcm_token",
            "apns_token",
            "unifiedpush_endpoint",
        ],
    ) {
        return Some(RedactionClass::PushDeviceToken);
    }
    if matches_any(
        &k,
        &[
            "latitude",
            "longitude",
            "gps_lat",
            "gps_lon",
            "geohash",
            "geo_coords",
            "public_shop_lat",
            "public_shop_lon",
            "public_shop_lat_e5",
            "public_shop_lon_e5",
            "center_lat_e5",
            "center_lon_e5",
            "lat_e5",
            "lon_e5",
        ],
    ) || k == "lat"
        || k == "lon"
        || k == "lng"
    {
        return Some(RedactionClass::GpsOrFineGeohash);
    }
    if matches_any(&k, &["exif", "iptc", "xmp_meta", "gps_ifd"]) {
        return Some(RedactionClass::MediaExifMetadata);
    }
    if matches_any(
        &k,
        &[
            "dm_body",
            "dm_ciphertext",
            "nip17",
            "nip59_payload",
            "homework_body",
        ],
    ) {
        return Some(RedactionClass::Nip17OrNip59Dm);
    }
    if matches_any(&k, &["nip78", "learner_progress"]) {
        return Some(RedactionClass::Nip78LearnerProgress);
    }
    if matches_any(
        &k,
        &[
            "reporter_pubkey",
            "reporter_dedup_hash",
            "report_note",
            "blind_hmac_secret",
            "hmac_bucket_key",
            "nip56_reporter",
        ],
    ) {
        return Some(RedactionClass::Nip56ReporterOrHmacKey);
    }
    if matches_any(
        &k,
        &[
            "legal_name",
            "full_name",
            "email",
            "phone",
            "home_address",
            "baby_dob",
            "birthdate",
            "national_id",
            "lud16",
            "nip05",
            "lightning_address",
            "profile_about",
            "picture_url",
            "banner_url",
            "steward_note",
        ],
    ) {
        return Some(RedactionClass::MemberPersonalPii);
    }
    if matches_any(
        &k,
        &["client_ip", "remote_ip", "source_ip", "ipv4", "ipv6", "ip_address"],
    ) || k == "ip"
    {
        return Some(RedactionClass::IpAddress);
    }
    if matches_any(&k, &["nwc_uri", "nwc_secret", "walletconnect", "nip47"]) {
        return Some(RedactionClass::Nip47NwcSecret);
    }
    None
}

fn matches_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

/// Linear-time, zero-ReDoS value-level URI scrubber for `/admin/osm-callback\?[^\s"'<>]+`
/// -> `/admin/osm-callback?<REDACTED_OAUTH_CALLBACK>` (`ADR-0007` `SEC-ADR07-02`).
/// Idempotent: already-scrubbed `/admin/osm-callback?<REDACTED_OAUTH_CALLBACK>` starts with `<`
/// after `?`, so `[^\s"'<>]+` matches zero chars and does not re-trigger.
#[must_use]
pub fn scrub_osm_oauth_callback_uris(value: &str) -> (String, bool) {
    const NEEDLE: &str = "/admin/osm-callback?";
    let lower = value.to_ascii_lowercase();
    let mut out = String::with_capacity(value.len());
    let mut last_flushed = 0usize;
    let mut search_from = 0usize;
    let mut matched = false;

    while let Some(rel) = lower[search_from..].find(NEEDLE) {
        let pos = search_from + rel;
        let query_start = pos + NEEDLE.len();
        let mut query_end = query_start;
        for (offset, ch) in value[query_start..].char_indices() {
            if ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>') {
                break;
            }
            query_end = query_start + offset + ch.len_utf8();
        }
        if query_end > query_start {
            out.push_str(&value[last_flushed..pos]);
            out.push_str(REDACTED_OAUTH_CALLBACK_URI);
            last_flushed = query_end;
            search_from = query_end;
            matched = true;
        } else {
            search_from = query_start;
        }
    }

    if !matched {
        return (value.to_string(), false);
    }
    out.push_str(&value[last_flushed..]);
    (out, true)
}

/// Scans free-text input against all 16 Pillar R3.3 value signatures (linear time, zero ReDoS).
#[must_use]
pub fn scrub_text_value(value: &str) -> ScrubOutcome {
    let (uri_scrubbed, had_osm_callback_uri) = scrub_osm_oauth_callback_uris(value);
    let scan_target = uri_scrubbed.as_str();
    let lower = scan_target.to_ascii_lowercase();
    let mut matched = Vec::new();
    let mut non_uri_match = false;

    // Class 16: NIP-47 NWC URI / secret
    if lower.contains("nostr+walletconnect://") || lower.contains("nwc_secret=") {
        push_unique(&mut matched, RedactionClass::Nip47NwcSecret);
        non_uri_match = true;
    }

    // Class 3: Nostr secret bech32 prefixes, Spend PIN / passphrase / MSK / OSM OAuth secrets / raw 64-hex private key patterns
    if lower.contains("nsec1")
        || lower.contains("ncryptsec1")
        || lower.contains("passphrase=")
        || lower.contains("spend_pin=")
        || contains_key_value_marker(&lower, "spend_pin")
        || contains_key_value_marker(&lower, "biometric_pin")
        || lower.contains("privkey=")
        || lower.contains("private_key=")
        || contains_key_value_marker(&lower, "master_storage_key")
        || contains_key_value_marker(&lower, "master_storage_key_hex")
        || contains_key_value_marker(&lower, "storage_wrap_key")
        || contains_key_value_marker(&lower, "msk")
        || contains_key_value_marker(&lower, "osm_access_token")
        || contains_key_value_marker(&lower, "osm_refresh_token")
        || contains_key_value_marker(&lower, "osm_oauth_code")
        || contains_key_value_marker(&lower, "osm_oauth_state")
        || contains_key_value_marker(&lower, "osm_code_verifier")
        || contains_key_value_marker(&lower, "osm_client_secret")
        || contains_key_value_marker(&lower, "pca_osm_token_encryption_key_hex")
        || contains_key_value_marker(&lower, "token_ciphertext_b64")
        || contains_key_value_marker(&lower, "token_nonce_b64")
        || contains_key_value_marker(&lower, "breez_api_key")
        || contains_key_value_marker(&lower, "pca_breez_api_key")
        || contains_key_value_marker(&lower, "breez_proxy_shared_secret")
        || contains_key_value_marker(&lower, "x_breez_reverse_proxy_shared_secret")
        || contains_key_value_marker(&lower, "x-breez-reverse-proxy-shared-secret")
        || contains_secret_hex64(&lower)
    {
        push_unique(&mut matched, RedactionClass::NostrSecretOrPin);
        non_uri_match = true;
    }

    // Class 5: BOLT11 invoices, preimages, payment memos, & NIP-57 zap request/receipt JSON (`SEC-P4S5-06`)
    if contains_token_with_prefix(&lower, "lnbc", 20)
        || contains_token_with_prefix(&lower, "lntb", 20)
        || contains_token_with_prefix(&lower, "lnbcrt", 20)
        || lower.contains("preimage=")
        || lower.contains("preimage:")
        || contains_json_kind(&lower, "9734")
        || contains_json_kind(&lower, "9735")
    {
        push_unique(&mut matched, RedactionClass::Bolt11OrPreimageOrMemo);
        non_uri_match = true;
    }

    // Class 6: LNURL bech32 strings & LUD-16 well-known endpoints (`SEC-P4S5-06`)
    if contains_token_with_prefix(&lower, "lnurl1", 16)
        || lower.contains("/.well-known/lnurlp/")
    {
        push_unique(&mut matched, RedactionClass::LnurlSecret);
        non_uri_match = true;
    }

    // Class 2: Spark key shares / recovery bundles
    if lower.contains("spark_share")
        || lower.contains("spark_recovery_bundle")
        || lower.contains("spark1")
    {
        push_unique(&mut matched, RedactionClass::SparkKeyShareOrRecoveryBundle);
        non_uri_match = true;
    }

    // Class 4: NIP-42 / NIP-98 / Blossom BUD-11 raw auth envelopes, headers & challenges (`SEC-M22-08`)
    if contains_json_kind(&lower, "22242")
        || contains_json_kind(&lower, "27235")
        || contains_json_kind(&lower, "24242")
        || contains_kind_label(&lower, "22242")
        || contains_kind_label(&lower, "27235")
        || contains_kind_label(&lower, "24242")
        || lower.contains("authorization: nostr ")
        || lower.contains("authorization:nostr ")
        || contains_key_value_marker(&lower, "x-nostr-auth")
        || contains_key_value_marker(&lower, "x_nostr_auth")
        || contains_key_value_marker(&lower, "csrf_token")
        || contains_key_value_marker(&lower, "x_kijiji_csrf")
        || contains_key_value_marker(&lower, "x-kijiji-csrf")
        || contains_key_value_marker(&lower, "blossom_auth")
        || contains_key_value_marker(&lower, "nip42_challenge")
        || contains_key_value_marker(&lower, "challenge")
    {
        push_unique(&mut matched, RedactionClass::Nip42OrNip98Auth);
        non_uri_match = true;
    }

    // Class 7: Invite / POS pairing URIs & raw pair_/del_/inv_/xfer_/pos_/pqr_/pop_/adm_/qps_/qch_ tokens
    // (`SEC-P4S4-03`, `SEC-P4S5-06`, `SEC-P4S6-SPEC-10`, `SEC-M22-08`, `SEC-S11-03`, `SEC-SE-07`)
    if (lower.contains("nostr+community://") && lower.contains("invite="))
        || lower.contains("kijiji://invite?")
        || lower.contains("kijiji-admin-login://")
        || lower.contains("pos_pair:")
        || lower.contains("invite_code=")
        || contains_key_value_marker(&lower, "invite_code")
        || contains_key_value_marker(&lower, "invite_uri")
        || contains_key_value_marker(&lower, "qr_uri")
        || contains_key_value_marker(&lower, "pairing_code")
        || contains_key_value_marker(&lower, "delegation_token")
        || contains_key_value_marker(&lower, "poll_secret")
        || contains_key_value_marker(&lower, "qr_poll_secret")
        || contains_key_value_marker(&lower, "admin_session_token")
        || contains_key_value_marker(&lower, "admin_bearer_token")
        || contains_hex_prefixed_token(&lower, "pair_", 16)
        || contains_hex_prefixed_token(&lower, "del_", 16)
        || contains_hex_prefixed_token(&lower, "inv_", 16)
        || contains_hex_prefixed_token(&lower, "xfer_", 16)
        || contains_hex_prefixed_token(&lower, "pos_", 16)
        || contains_hex_prefixed_token(&lower, "pqr_", 16)
        || contains_hex_prefixed_token(&lower, "pop_", 16)
        || contains_hex_prefixed_token(&lower, "adm_", 16)
        || contains_hex_prefixed_token(&lower, "qps_", 16)
        || contains_hex_prefixed_token(&lower, "qch_", 16)
        || contains_hex_prefixed_token(&lower, "mcl_", 24)
        || contains_hex_prefixed_token(&lower, "srq_", 24)
        || contains_hex_prefixed_token(&lower, "gsq_", 24)
    {
        push_unique(&mut matched, RedactionClass::InviteOrPosPairingCode);
        non_uri_match = true;
    }

    // Class 8: Push device registration tokens
    if lower.contains("fcm_token:")
        || lower.contains("apns_token:")
        || lower.contains("up_endpoint:")
        || lower.contains("push_token=")
    {
        push_unique(&mut matched, RedactionClass::PushDeviceToken);
        non_uri_match = true;
    }

    // Class 9: GPS coordinate URLs, raw decimal lat,lon pairs, storefront coordinate keys, or fine geohashes
    if contains_gps_pattern(&lower)
        || lower.contains("geohash=")
        || lower.contains("[\"g\",")
        || contains_key_value_marker(&lower, "public_shop_lat")
        || contains_key_value_marker(&lower, "public_shop_lon")
        || contains_key_value_marker(&lower, "public_shop_lat_e5")
        || contains_key_value_marker(&lower, "public_shop_lon_e5")
        || contains_key_value_marker(&lower, "center_lat_e5")
        || contains_key_value_marker(&lower, "center_lon_e5")
        || contains_key_value_marker(&lower, "lat_e5")
        || contains_key_value_marker(&lower, "lon_e5")
    {
        push_unique(&mut matched, RedactionClass::GpsOrFineGeohash);
        non_uri_match = true;
    }

    // Class 10: EXIF / IPTC / XMP markers
    if lower.contains("exif\0")
        || lower.contains("gpslatitude")
        || lower.contains("<x:xmpmeta")
        || lower.contains("iptc:")
    {
        push_unique(&mut matched, RedactionClass::MediaExifMetadata);
        non_uri_match = true;
    }

    // Class 11: NIP-17/59 DM envelopes (kind 1059, kind 14, kind 13)
    if contains_json_kind(&lower, "1059")
        || contains_json_kind(&lower, "14")
        || contains_json_kind(&lower, "13")
    {
        push_unique(&mut matched, RedactionClass::Nip17OrNip59Dm);
        non_uri_match = true;
    }

    // Class 12: NIP-78 learner progress payloads
    if contains_json_kind(&lower, "30078") {
        push_unique(&mut matched, RedactionClass::Nip78LearnerProgress);
        non_uri_match = true;
    }

    // Class 13: NIP-56 report rumor markers, blind HMAC bucket keys & Sprint H report signals
    if contains_json_kind(&lower, "1984")
        || lower.contains("reporter_pubkey=")
        || lower.contains("blind_hmac_secret=")
        || contains_key_value_marker(&lower, "reporter_dedup_hash")
        || contains_hex_prefixed_token(&lower, "rsg_", 24)
    {
        push_unique(&mut matched, RedactionClass::Nip56ReporterOrHmacKey);
        non_uri_match = true;
    }

    // Class 14: Email addresses, international phone numbers, NIP-05 lookup query strings, or private merchant steward_note (`SEC-P4S5-06`, `ADR-0007` §10.4)
    if contains_email(scan_target)
        || contains_phone_number(scan_target)
        || lower.contains("/.well-known/nostr.json?name=")
        || contains_key_value_marker(&lower, "steward_note")
    {
        push_unique(&mut matched, RedactionClass::MemberPersonalPii);
        non_uri_match = true;
    }

    // Class 15: IPv4 or IPv6 addresses
    if contains_ip_address(scan_target) {
        push_unique(&mut matched, RedactionClass::IpAddress);
        non_uri_match = true;
    }

    // Class 1: BIP-39 12/24-word mnemonics (standalone OR embedded in longer messages, any case)
    if lower.contains("mnemonic=")
        || lower.contains("seed_phrase=")
        || contains_key_value_marker(&lower, "mnemonic")
        || contains_key_value_marker(&lower, "wallet_mnemonic")
        || contains_key_value_marker(&lower, "recovery_mnemonic")
        || contains_embedded_bip39_mnemonic(&lower)
    {
        push_unique(&mut matched, RedactionClass::Bip39MnemonicOrSeed);
        non_uri_match = true;
    }

    // ADR-0007 SEC-ADR07-02: `/admin/osm-callback?<query>` value-level URI scrubber
    if had_osm_callback_uri {
        push_unique(&mut matched, RedactionClass::Nip42OrNip98Auth);
    }

    if matched.is_empty() {
        ScrubOutcome {
            scrubbed: value.to_string(),
            matched_classes: matched,
        }
    } else if had_osm_callback_uri && !non_uri_match {
        ScrubOutcome {
            scrubbed: uri_scrubbed,
            matched_classes: matched,
        }
    } else {
        ScrubOutcome {
            scrubbed: REDACTED_TOKEN.to_string(),
            matched_classes: matched,
        }
    }
}

fn push_unique(list: &mut Vec<RedactionClass>, item: RedactionClass) {
    if !list.contains(&item) {
        list.push(item);
    }
}

fn contains_json_kind(lower: &str, kind_digits: &str) -> bool {
    let compact = format!("\"kind\":{kind_digits}");
    let spaced = format!("\"kind\": {kind_digits}");
    for pat in [&compact, &spaced] {
        let mut start = 0usize;
        while let Some(pos) = lower[start..].find(pat.as_str()) {
            let after_idx = start + pos + pat.len();
            let boundary_ok = lower
                .as_bytes()
                .get(after_idx)
                .is_none_or(|b| !b.is_ascii_digit());
            if boundary_ok {
                return true;
            }
            start = after_idx;
        }
    }
    false
}

fn contains_kind_label(lower: &str, kind_digits: &str) -> bool {
    let colon = format!("kind:{kind_digits}");
    let colon_space = format!("kind: {kind_digits}");
    let equals = format!("kind={kind_digits}");
    for pat in [&colon, &colon_space, &equals] {
        let mut start = 0usize;
        while let Some(pos) = lower[start..].find(pat.as_str()) {
            let abs = start + pos;
            let before_ok = abs == 0 || !lower.as_bytes()[abs - 1].is_ascii_alphanumeric();
            let after_idx = abs + pat.len();
            let after_ok = lower
                .as_bytes()
                .get(after_idx)
                .is_none_or(|b| !b.is_ascii_digit());
            if before_ok && after_ok {
                return true;
            }
            start = after_idx;
        }
    }
    false
}

/// Linear-time, zero-ReDoS detector for `key=value`, `key:value`, and JSON `"key":"value"` markers.
fn contains_key_value_marker(lower: &str, key: &str) -> bool {
    let bytes = lower.as_bytes();
    let key_len = key.len();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(key) {
        let pos = start + rel;
        let before_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let mut after = pos + key_len;
        if before_ok {
            if bytes.get(after).is_some_and(|&b| b == b'"' || b == b'\'') {
                after += 1;
            }
            while bytes.get(after).is_some_and(|&b| b == b' ' || b == b'\t') {
                after += 1;
            }
            if bytes.get(after).is_some_and(|&b| b == b'=' || b == b':') {
                return true;
            }
        }
        start = pos + key_len;
    }
    false
}

fn contains_secret_hex64(lower: &str) -> bool {
    // Detects raw 64-hex private key / Master Storage Key material when preceded by secret/key/sk/msk markers
    let markers = [
        "priv",
        "secret",
        "sk=",
        "sk:",
        "nsec_hex",
        "seed=",
        "master_storage_key",
        "master_storage_key_hex",
        "storage_wrap_key",
        "msk=",
        "msk:",
        "\"msk\"",
    ];
    if !markers.iter().any(|m| lower.contains(m)) {
        return false;
    }
    lower
        .split(|c: char| !c.is_ascii_hexdigit())
        .any(|tok| tok.len() == 64)
}

fn contains_token_with_prefix(lower: &str, prefix: &str, min_len: usize) -> bool {
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok.starts_with(prefix) && tok.len() >= min_len)
}

/// Linear-time, zero-ReDoS detector for hex-suffixed secret tokens (`pair_<hex>`, `del_<hex>` — `SEC-P4S4-03`).
/// Requires a non-alphanumeric, non-underscore boundary (or start-of-string) immediately before `prefix`
/// followed by at least `min_hex_len` ASCII hex digits.
fn contains_hex_prefixed_token(lower: &str, prefix: &str, min_hex_len: usize) -> bool {
    let bytes = lower.as_bytes();
    let prefix_len = prefix.len();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(prefix) {
        let pos = start + rel;
        let before_ok = pos == 0 || {
            let prev = bytes[pos - 1];
            !prev.is_ascii_alphanumeric() && prev != b'_'
        };
        let after = pos + prefix_len;
        if before_ok {
            let hex_len = bytes[after..]
                .iter()
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            if hex_len >= min_hex_len {
                return true;
            }
        }
        start = after;
    }
    false
}

fn contains_email(s: &str) -> bool {
    // Delimits on whitespace AND common key=value / URL / markup separators (`SEC-P4S0-04`)
    s.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '=' | '/' | '?' | '&' | '<' | '>' | '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | ':'
            )
    })
    .any(|tok| {
        if let Some((local, domain)) = tok.split_once('@') {
            !local.is_empty()
                && !domain.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && local
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
                && domain
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        } else {
            false
        }
    })
}

fn contains_phone_number(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'+' {
            let mut digits = 0usize;
            for &next in &bytes[i + 1..] {
                if next.is_ascii_digit() {
                    digits += 1;
                } else if matches!(next, b'-' | b' ') {
                    continue;
                } else {
                    break;
                }
            }
            if digits >= 9 {
                return true;
            }
        }
    }
    false
}

fn contains_ip_address(s: &str) -> bool {
    // Delimits on whitespace AND `=`, `/`, `?`, `&`, `<`, `>` while preserving IPv6 colons (`SEC-P4S0-04`)
    for raw in s.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '=' | '/' | '?' | '&' | '<' | '>' | ',' | ';' | '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}'
            )
    }) {
        if raw.is_empty() {
            continue;
        }
        if raw.parse::<Ipv4Addr>().is_ok() {
            return true;
        }
        // Handle `ipv4:port`
        if let Some((host, port)) = raw.rsplit_once(':') {
            if !host.contains(':')
                && port.chars().all(|c| c.is_ascii_digit())
                && !port.is_empty()
                && host.parse::<Ipv4Addr>().is_ok()
            {
                return true;
            }
        }
        if raw.contains(':') && raw.parse::<Ipv6Addr>().is_ok() {
            return true;
        }
    }
    false
}

/// Detects `geo:`, `maps.google.com`, `openstreetmap.org/#map=`, or decimal `lat,lon` pairs.
#[must_use]
pub fn contains_gps_pattern(lower: &str) -> bool {
    if lower.contains("geo:")
        || lower.contains("maps.google.com")
        || lower.contains("goo.gl/maps")
        || lower.contains("openstreetmap.org/#map=")
    {
        return true;
    }
    let tokens: Vec<&str> = lower.split(',').collect();
    for pair in tokens.windows(2) {
        let left = pair[0]
            .split(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-'))
            .rfind(|s| !s.is_empty());
        let right = pair[1]
            .split(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-'))
            .find(|s| !s.is_empty());
        if let (Some(l), Some(r)) = (left, right) {
            if l.contains('.') && r.contains('.') {
                if let (Ok(lat), Ok(lon)) = (l.parse::<f64>(), r.parse::<f64>()) {
                    if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Sliding-window embedded BIP-39 mnemonic detector (`SEC-P4S0-04` & `QA-S0-02`).
/// Detects any contiguous run of `>= 12` ASCII alphabetic 3..=8-letter tokens (case-insensitive),
/// catching both standalone AND embedded mnemonics inside error messages (e.g. `"backup failed: <12 words>"`)
/// while cleanly allowing normal structured telemetry scalars.
fn contains_embedded_bip39_mnemonic(lower: &str) -> bool {
    let mut consecutive = 0usize;
    for raw in lower.split_whitespace() {
        let trimmed = raw.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | '.' | ':' | ';' | '(' | ')' | '[' | ']'));
        let is_bip39_word_shape =
            (3..=8).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_lowercase());
        if is_bip39_word_shape {
            consecutive += 1;
            if consecutive >= 12 {
                return true;
            }
        } else {
            consecutive = 0;
        }
    }
    false
}

/// Thread-safe in-process Pillar R3.3 Redaction Gate & enforcing Halt-on-Leak circuit breaker (`INT-07`).
pub struct RedactionGate {
    halted: AtomicBool,
    intercept_count: AtomicU64,
    captured: Mutex<Vec<StructuredTelemetryRecord>>,
}

impl Default for RedactionGate {
    fn default() -> Self {
        Self::new()
    }
}

impl RedactionGate {
    #[must_use]
    pub fn new() -> Self {
        Self {
            halted: AtomicBool::new(false),
            intercept_count: AtomicU64::new(0),
            captured: Mutex::new(Vec::new()),
        }
    }

    #[must_use]
    pub fn intercept_count(&self) -> u64 {
        self.intercept_count.load(Ordering::SeqCst)
    }

    /// Returns a snapshot of all sanitized records emitted so far (for `assertZeroDenyListLeaks`).
    #[must_use]
    pub fn captured_records(&self) -> Vec<StructuredTelemetryRecord> {
        self.captured
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Verifies that zero captured telemetry records contain any raw R3.3 deny-list payload.
    pub fn assert_zero_deny_list_leaks(&self) -> Result<(), DomainError> {
        for rec in self.captured_records() {
            for (k, v) in &rec.sanitized_context {
                if v == REDACTED_TOKEN {
                    continue;
                }
                if classify_forbidden_key(k).is_some() || scrub_text_value(v).had_leak() {
                    return Err(DomainError::new(
                        ErrorCode::TelemetryRedactionBreach,
                        "core-redaction",
                        rec.trace_id.clone(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl TelemetryAndRedactionPort for RedactionGate {
    fn emit(&self, record: StructuredTelemetryRecord) -> Result<(), DomainError> {
        // SEC-P4S0-04: Enforce TELEMETRY_REDACTION_HALT breaker actively on all subsequent emits
        // once a redaction breach has occurred!
        let mut breach_detected = false;
        let mut clean_context = BTreeMap::new();

        for (k, v) in &record.sanitized_context {
            if classify_forbidden_key(k).is_some() {
                breach_detected = true;
                clean_context.insert(k.clone(), REDACTED_TOKEN.to_string());
                continue;
            }
            let outcome = scrub_text_value(v);
            if outcome.had_leak() {
                breach_detected = true;
            }
            clean_context.insert(k.clone(), outcome.scrubbed);
        }

        if self.halted.load(Ordering::SeqCst) && !breach_detected {
            return Err(DomainError::new(
                ErrorCode::TelemetryRedactionBreach,
                record.module_boundary,
                record.trace_id,
            )
            .with_detail("TELEMETRY_REDACTION_HALT active: egress halted pending audit"));
        }

        let sanitized_record = StructuredTelemetryRecord {
            timestamp_unix: record.timestamp_unix,
            level: record.level,
            module_boundary: record.module_boundary.clone(),
            trace_id: record.trace_id.clone(),
            error_code: if breach_detected {
                Some(ErrorCode::TelemetryRedactionBreach)
            } else {
                record.error_code
            },
            build_commit_sha: record.build_commit_sha,
            component: record.component,
            sanitized_context: clean_context,
        };

        if let Ok(mut guard) = self.captured.lock() {
            guard.push(sanitized_record);
        }

        if breach_detected {
            self.intercept_count.fetch_add(1, Ordering::SeqCst);
            self.halted.store(true, Ordering::SeqCst);
            return Err(DomainError::new(
                ErrorCode::TelemetryRedactionBreach,
                record.module_boundary,
                record.trace_id,
            )
            .with_detail("TELEMETRY_REDACTION_HALT breaker tripped"));
        }

        Ok(())
    }

    fn is_redaction_halt_tripped(&self) -> bool {
        self.halted.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use core_ports::TelemetryLevel;

    fn sample_record(key: &str, val: &str) -> StructuredTelemetryRecord {
        let mut ctx = BTreeMap::new();
        ctx.insert(key.to_string(), val.to_string());
        StructuredTelemetryRecord {
            timestamp_unix: 1_700_000_000,
            level: TelemetryLevel::Info,
            module_boundary: "adapter-merchant-delegation".to_string(),
            trace_id: "t-red-s4".to_string(),
            error_code: None,
            build_commit_sha: "abc1234".to_string(),
            component: "merchant-pos".to_string(),
            sanitized_context: ctx,
        }
    }

    #[test]
    fn class7_redacts_merchant_pairing_codes_delegation_tokens_and_forbidden_key() {
        let pair_32 = "pair_0123456789abcdef0123456789abcdef";
        let del_32 = "del_fedcba9876543210fedcba9876543210";

        // Key-name check for `delegation_token`
        assert_eq!(
            classify_forbidden_key("delegation_token"),
            Some(RedactionClass::InviteOrPosPairingCode)
        );
        assert_eq!(
            classify_forbidden_key("staff_delegation_token_raw"),
            Some(RedactionClass::InviteOrPosPairingCode)
        );

        // Standalone, embedded, JSON-wrapped, and uppercase pair_/del_ values trigger Class 7
        for leaked in [
            pair_32,
            del_32,
            "PAIR_0123456789ABCDEF0123456789ABCDEF",
            "DEL_FEDCBA9876543210FEDCBA9876543210",
            "claim failed for code=pair_0123456789abcdef0123456789abcdef on POS",
            r#"{"token":"del_fedcba9876543210fedcba9876543210"}"#,
            "pair_0123456789abcdef",
            "del_0123456789abcdef",
        ] {
            let outcome = scrub_text_value(leaked);
            assert!(outcome.had_leak(), "expected leak detection for {leaked}");
            assert_eq!(outcome.scrubbed, REDACTED_TOKEN);
            assert!(
                outcome
                    .matched_classes
                    .contains(&RedactionClass::InviteOrPosPairingCode),
                "expected InviteOrPosPairingCode for {leaked}, got {:?}",
                outcome.matched_classes
            );

            let gate = RedactionGate::new();
            let err = gate.emit(sample_record("detail", leaked)).unwrap_err();
            assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
            assert!(gate.is_redaction_halt_tripped());
            assert!(gate.assert_zero_deny_list_leaks().is_ok());
        }

        // `delegation_token` key trips TELEMETRY_REDACTION_BREACH even with benign value
        let gate_key = RedactionGate::new();
        let err_key = gate_key
            .emit(sample_record("delegation_token", "opaque-placeholder"))
            .unwrap_err();
        assert_eq!(err_key.code, ErrorCode::TelemetryRedactionBreach);
        assert!(gate_key.is_redaction_halt_tripped());
    }

    #[test]
    fn class7_hex_prefixed_token_detector_avoids_false_positives_on_normal_prose() {
        for benign in [
            "repair_work scheduled for market stall",
            "model_test passed with zero errors",
            "repair_0123456789abcdef0123456789abcdef",
            "model_0123456789abcdef0123456789abcdef",
            "my_pair_0123456789abcdef0123456789abcdef",
            "my_del_0123456789abcdef0123456789abcdef",
            "pair_0123456789abcde", // only 15 hex chars (< 16)
            "del_0123456789abcde",  // only 15 hex chars (< 16)
            "pair_nothexstringhere12345",
            "del_zzzzzzzzzzzzzzzzzzzz",
        ] {
            let outcome = scrub_text_value(benign);
            assert!(
                !outcome.had_leak(),
                "unexpected false positive on benign input {benign:?}: {:?}",
                outcome.matched_classes
            );
            assert_eq!(outcome.scrubbed, benign);
        }
    }

    #[test]
    fn slice5_sec_p4s5_06_redacts_handles_zaps_well_known_inv_xfer_and_allows_address_rail_mode() {
        // Safe structured telemetry key `address_rail_mode` MUST NOT trip redaction!
        assert_eq!(classify_forbidden_key("address_rail_mode"), None);
        let safe_gate = RedactionGate::new();
        assert!(safe_gate
            .emit(sample_record("address_rail_mode", "shared_fallback_domain"))
            .is_ok());
        assert!(!safe_gate.is_redaction_halt_tripped());
        assert!(safe_gate.assert_zero_deny_list_leaks().is_ok());

        // Forbidden Slice 5 structured keys MUST trip redaction
        let forbidden_keys = [
            ("lud16", RedactionClass::MemberPersonalPii),
            ("nip05", RedactionClass::MemberPersonalPii),
            ("lightning_address", RedactionClass::MemberPersonalPii),
            ("profile_about", RedactionClass::MemberPersonalPii),
            ("picture_url", RedactionClass::MemberPersonalPii),
            ("banner_url", RedactionClass::MemberPersonalPii),
            ("zap_comment", RedactionClass::Bolt11OrPreimageOrMemo),
            ("zap_note", RedactionClass::Bolt11OrPreimageOrMemo),
            ("zap_request", RedactionClass::Bolt11OrPreimageOrMemo),
            ("kind_9734", RedactionClass::Bolt11OrPreimageOrMemo),
            ("kind_9735", RedactionClass::Bolt11OrPreimageOrMemo),
            ("transfer_code", RedactionClass::InviteOrPosPairingCode),
            ("address_transfer", RedactionClass::InviteOrPosPairingCode),
        ];
        for (key, expected_class) in forbidden_keys {
            assert_eq!(
                classify_forbidden_key(key),
                Some(expected_class),
                "expected key {key} to classify as {expected_class:?}"
            );
            let gate = RedactionGate::new();
            let err = gate
                .emit(sample_record(key, "opaque-value"))
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
            assert!(gate.is_redaction_halt_tripped());
        }

        // Forbidden Slice 5 text signatures MUST trip redaction
        let leaked_values = [
            (r#"{"kind":9734,"content":"coffee"}"#, RedactionClass::Bolt11OrPreimageOrMemo),
            (r#"{"kind": 9735,"tags":[]}"#, RedactionClass::Bolt11OrPreimageOrMemo),
            ("GET https://kimbo.bitcoinbabies.org/.well-known/lnurlp/grace", RedactionClass::LnurlSecret),
            ("GET https://kimbo.bitcoinbabies.org/.well-known/nostr.json?name=grace", RedactionClass::MemberPersonalPii),
            ("inv_0123456789abcdef0123456789abcdef", RedactionClass::InviteOrPosPairingCode),
            ("xfer_fedcba9876543210fedcba9876543210", RedactionClass::InviteOrPosPairingCode),
            ("grace@kijiji.app", RedactionClass::MemberPersonalPii),
        ];
        for (val, expected_class) in leaked_values {
            let outcome = scrub_text_value(val);
            assert!(outcome.had_leak(), "expected leak detection for {val}");
            assert_eq!(outcome.scrubbed, REDACTED_TOKEN);
            assert!(
                outcome.matched_classes.contains(&expected_class),
                "expected {expected_class:?} for {val}, got {:?}",
                outcome.matched_classes
            );
        }

        // Short (<16 hex) or word-embedded inv_/xfer_ tokens avoid false positives
        for benign in [
            "inv_0123456789abcde",
            "xfer_0123456789abcde",
            "my_inv_0123456789abcdef0123456789abcdef",
            "my_xfer_0123456789abcdef0123456789abcdef",
            "shared_fallback_domain",
        ] {
            assert!(!scrub_text_value(benign).had_leak(), "false positive on {benign}");
        }
    }

    #[test]
    fn slice6_sec_p4s6_spec10_redacts_pos_display_tokens_urls_and_keys() {
        for key in [
            "pos_display_token",
            "pos_session_token",
            "pos_display_url",
            "merchant_pos_display_token_raw",
            "POS_SESSION_TOKEN",
        ] {
            assert_eq!(
                classify_forbidden_key(key),
                Some(RedactionClass::InviteOrPosPairingCode),
                "expected Class 7 for key {key}"
            );
            let gate = RedactionGate::new();
            let err = gate.emit(sample_record(key, "opaque-value")).unwrap_err();
            assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
            assert!(gate.is_redaction_halt_tripped());
            assert!(gate.assert_zero_deny_list_leaks().is_ok());
        }

        let pos_32 = "pos_a1b2c3d4e5f60718293a4b5c6d7e8f90";
        for leaked in [
            pos_32,
            "POS_A1B2C3D4E5F60718293A4B5C6D7E8F90",
            "https://shop.kimbo.example/?pos_display=pos_a1b2c3d4e5f60718293a4b5c6d7e8f90",
            r#"{"token":"pos_a1b2c3d4e5f60718293a4b5c6d7e8f90"}"#,
            "GET /api/v1/pos-display/sessions/pos_0123456789abcdef0123456789abcdef",
            "pos_0123456789abcdef",
        ] {
            let outcome = scrub_text_value(leaked);
            assert!(outcome.had_leak(), "expected leak detection for {leaked}");
            assert_eq!(outcome.scrubbed, REDACTED_TOKEN);
            assert!(
                outcome
                    .matched_classes
                    .contains(&RedactionClass::InviteOrPosPairingCode),
                "expected InviteOrPosPairingCode for {leaked}, got {:?}",
                outcome.matched_classes
            );

            let gate = RedactionGate::new();
            let err = gate.emit(sample_record("detail", leaked)).unwrap_err();
            assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
            assert!(gate.is_redaction_halt_tripped());
            assert!(gate.assert_zero_deny_list_leaks().is_ok());
        }

        // Benign strings avoid false positives
        for benign in [
            "pos_0123456789abcde", // 15 hex chars (< 16)
            "my_pos_0123456789abcdef0123456789abcdef",
            "deposit_0123456789abcdef0123456789abcdef",
            "pos_counter_ready",
            "position_1234567890abcdef",
        ] {
            let outcome = scrub_text_value(benign);
            assert!(
                !outcome.had_leak(),
                "false positive on {benign:?}: {:?}",
                outcome.matched_classes
            );
            assert_eq!(outcome.scrubbed, benign);
        }
    }

    #[test]
    fn slice_m21_redacts_master_storage_key_storage_wrap_key_and_msk() {
        for key in [
            "master_storage_key",
            "master_storage_key_hex",
            "MASTER_STORAGE_KEY_HEX",
            "storage_wrap_key",
            "android_storage_wrap_key_v1",
            "msk",
            "client_msk",
            "msk_bytes",
        ] {
            assert_eq!(
                classify_forbidden_key(key),
                Some(RedactionClass::NostrSecretOrPin),
                "expected Class 3 for key {key}"
            );
            let gate = RedactionGate::new();
            let err = gate.emit(sample_record(key, "opaque")).unwrap_err();
            assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
            assert!(gate.is_redaction_halt_tripped());
            assert!(gate.assert_zero_deny_list_leaks().is_ok());
        }

        let hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        for leaked in [
            format!("msk={hex64}"),
            format!("MSK={}", hex64.to_ascii_uppercase()),
            format!("msk:{hex64}"),
            format!(r#"{{"master_storage_key_hex":"{hex64}"}}"#),
            format!(r#"{{"master_storage_key": "{hex64}"}}"#),
            format!("master_storage_key={hex64}"),
            format!("storage_wrap_key={hex64}"),
            "storage_wrap_key:alias-material".to_string(),
            format!("client_msk={hex64}"),
            format!("bootstrap error msk={hex64} during open"),
        ] {
            let outcome = scrub_text_value(&leaked);
            assert!(outcome.had_leak(), "expected leak detection for {leaked}");
            assert_eq!(outcome.scrubbed, REDACTED_TOKEN);
            assert!(
                outcome
                    .matched_classes
                    .contains(&RedactionClass::NostrSecretOrPin),
                "expected NostrSecretOrPin for {leaked}, got {:?}",
                outcome.matched_classes
            );

            let gate = RedactionGate::new();
            let err = gate.emit(sample_record("detail", &leaked)).unwrap_err();
            assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
            assert!(gate.is_redaction_halt_tripped());
            assert!(gate.assert_zero_deny_list_leaks().is_ok());
        }

        // Benign storage telemetry avoids false positives
        for benign in [
            "storage_configured=true",
            "has_personal_vault=true",
            "umask=0077",
            "mask=ff",
            hex64, // bare 64-hex public key / event id without secret/msk marker
        ] {
            let outcome = scrub_text_value(benign);
            assert!(
                !outcome.had_leak(),
                "false positive on {benign:?}: {:?}",
                outcome.matched_classes
            );
            assert_eq!(outcome.scrubbed, benign);
        }
    }

    #[test]
    fn slice_m22_sec_m22_08_redacts_json_nostr_auth_blossom_auth_json_invite_kind24242_and_challenge()
    {
        for (key, expected_class) in [
            ("x-nostr-auth", RedactionClass::Nip42OrNip98Auth),
            ("X-Nostr-Auth", RedactionClass::Nip42OrNip98Auth),
            ("x_nostr_auth", RedactionClass::Nip42OrNip98Auth),
            ("blossom_auth", RedactionClass::Nip42OrNip98Auth),
            ("kind_24242", RedactionClass::Nip42OrNip98Auth),
            ("challenge", RedactionClass::Nip42OrNip98Auth),
            ("nip42_challenge", RedactionClass::Nip42OrNip98Auth),
        ] {
            assert_eq!(
                classify_forbidden_key(key),
                Some(expected_class),
                "expected {expected_class:?} for key {key}"
            );
            let gate = RedactionGate::new();
            let err = gate.emit(sample_record(key, "opaque")).unwrap_err();
            assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
            assert!(gate.is_redaction_halt_tripped());
            assert!(gate.assert_zero_deny_list_leaks().is_ok());
        }

        let auth_decoys = [
            r#"X-Nostr-Auth: {"id":"0123456789abcdef","pubkey":"deadbeef","created_at":1700000000,"kind":27235,"tags":[["method","PUT"]],"content":"","sig":"cafe1234"}"#,
            r#"x-nostr-auth={"id":"abc","sig":"def"}"#,
            r#"x_nostr_auth: {"id":"abc","sig":"def"}"#,
            r#"blossom_auth={"id":"abc","kind":24242}"#,
            r#"{"blossom_auth": "opaque-token"}"#,
            r#"Authorization: Nostr eyJpZCI6ImFiYyJ9"#,
            r#"{"kind":24242,"tags":[["t","upload"]]}"#,
            r#"{"kind": 24242,"content":""}"#,
            "signed event kind:24242 rejected",
            "signed event kind:27235 rejected",
            "signed event kind:22242 rejected",
            "challenge=abcdef0123456789abcdef0123456789",
            r#"{"challenge": "abcdef0123456789"}"#,
            "nip42_challenge=abcdef0123456789abcdef0123456789",
        ];
        for decoy in auth_decoys {
            let outcome = scrub_text_value(decoy);
            assert!(outcome.had_leak(), "expected leak detection for {decoy}");
            assert_eq!(outcome.scrubbed, REDACTED_TOKEN);
            assert!(
                outcome
                    .matched_classes
                    .contains(&RedactionClass::Nip42OrNip98Auth),
                "expected Nip42OrNip98Auth for {decoy}, got {:?}",
                outcome.matched_classes
            );
            let gate = RedactionGate::new();
            let err = gate.emit(sample_record("detail", decoy)).unwrap_err();
            assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
            assert!(gate.is_redaction_halt_tripped());
            assert!(gate.assert_zero_deny_list_leaks().is_ok());
        }

        let invite_decoys = [
            r#"{"invite_code": "MY-CUSTOM-INVITE-99"}"#,
            r#"{"invite_code":"inv_0123456789abcdef0123456789abcdef"}"#,
            r#"POST /api/v1/admission/redeem body={"invite_code":"SECRET-CODE"}"#,
            r#"{"pairing_code": "POS-998877"}"#,
        ];
        for decoy in invite_decoys {
            let outcome = scrub_text_value(decoy);
            assert!(outcome.had_leak(), "expected invite leak detection for {decoy}");
            assert_eq!(outcome.scrubbed, REDACTED_TOKEN);
            assert!(
                outcome
                    .matched_classes
                    .contains(&RedactionClass::InviteOrPosPairingCode),
                "expected InviteOrPosPairingCode for {decoy}, got {:?}",
                outcome.matched_classes
            );
        }

        // Benign sync/relay telemetry must avoid false positives
        for benign in [
            "relay_auth_challenge_failed",
            "challenge_count=0",
            "invite_code_status=rejected",
            "blossom_status=clean",
            "event kind:1 synced",
            "event kind:30402 synced",
            "connectivity=online pending_outbox_count=2",
        ] {
            let outcome = scrub_text_value(benign);
            assert!(
                !outcome.had_leak(),
                "false positive on benign input {benign:?}: {:?}",
                outcome.matched_classes
            );
            assert_eq!(outcome.scrubbed, benign);
        }
    }

    #[test]
    fn adr0007_sec_adr07_02_redacts_all_15_keys_and_osm_callback_uri_value_scrubber() {
        let osm_secret_keys = [
            "osm_access_token",
            "osm_refresh_token",
            "osm_oauth_code",
            "osm_oauth_state",
            "osm_code_verifier",
            "osm_client_secret",
            "pca_osm_token_encryption_key_hex",
            "token_ciphertext_b64",
            "token_nonce_b64",
        ];
        for key in osm_secret_keys {
            assert_eq!(
                classify_forbidden_key(key),
                Some(RedactionClass::NostrSecretOrPin),
                "expected NostrSecretOrPin for ADR-0007 key {key}"
            );
            assert_eq!(
                classify_forbidden_key(&key.to_ascii_uppercase()),
                Some(RedactionClass::NostrSecretOrPin),
                "expected case-insensitive match for {key}"
            );
            let gate = RedactionGate::new();
            let err = gate.emit(sample_record(key, "synthetic-val")).unwrap_err();
            assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
            assert!(gate.is_redaction_halt_tripped());
            assert!(gate.assert_zero_deny_list_leaks().is_ok());

            // Also test free-text key=value and JSON key:value detection
            let kv = format!("{key}=synthetic-secret-value");
            let kv_out = scrub_text_value(&kv);
            assert!(kv_out.had_leak(), "expected free-text leak for {kv}");
            assert_eq!(kv_out.scrubbed, REDACTED_TOKEN);
            let json_kv = format!(r#"{{"{key}":"synthetic-secret-value"}}"#);
            let json_out = scrub_text_value(&json_kv);
            assert!(json_out.had_leak(), "expected JSON leak for {json_kv}");
            assert_eq!(json_out.scrubbed, REDACTED_TOKEN);
        }

        let coord_keys = [
            "public_shop_lat",
            "public_shop_lon",
            "public_shop_lat_e5",
            "public_shop_lon_e5",
            "center_lat_e5",
            "center_lon_e5",
            "lat_e5",
            "lon_e5",
        ];
        for key in coord_keys {
            assert_eq!(
                classify_forbidden_key(key),
                Some(RedactionClass::GpsOrFineGeohash),
                "expected GpsOrFineGeohash for ADR-0007 key {key}"
            );
            let gate = RedactionGate::new();
            let err = gate.emit(sample_record(key, "-129206")).unwrap_err();
            assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
            assert!(gate.is_redaction_halt_tripped());
            assert!(gate.assert_zero_deny_list_leaks().is_ok());

            let kv = format!("{key}=-129206");
            let kv_out = scrub_text_value(&kv);
            assert!(kv_out.had_leak(), "expected free-text leak for {kv}");
            assert_eq!(kv_out.scrubbed, REDACTED_TOKEN);
        }

        // Value-level URI scrubber: `/admin/osm-callback\?[^\s"'<>]+` -> `/admin/osm-callback?<REDACTED_OAUTH_CALLBACK>`
        let callback_uri =
            "GET https://relay.community.example/admin/osm-callback?code=synth_code_99&state=synth_state_42 HTTP/1.1";
        let outcome = scrub_text_value(callback_uri);
        assert!(outcome.had_leak());
        assert_eq!(
            outcome.scrubbed,
            "GET https://relay.community.example/admin/osm-callback?<REDACTED_OAUTH_CALLBACK> HTTP/1.1"
        );
        assert!(!outcome.scrubbed.contains("synth_code_99"));
        assert!(!outcome.scrubbed.contains("synth_state_42"));
        // Idempotency check: re-scrubbing the already-scrubbed URI MUST NOT re-trigger
        let second_pass = scrub_text_value(&outcome.scrubbed);
        assert!(!second_pass.had_leak());
        assert_eq!(second_pass.scrubbed, outcome.scrubbed);

        // Quoted/JSON embedded callback URI stops cleanly at `"` delimiter
        let quoted_uri = r#"{"redirect":"/admin/osm-callback?code=abc123&state=xyz789"}"#;
        let quoted_out = scrub_text_value(quoted_uri);
        assert!(quoted_out.had_leak());
        assert_eq!(
            quoted_out.scrubbed,
            r#"{"redirect":"/admin/osm-callback?<REDACTED_OAUTH_CALLBACK>"}"#
        );

        // RedactionGate halts on OSM callback URI AND leaves zero raw query bytes in captured logs
        let gate = RedactionGate::new();
        let err = gate
            .emit(sample_record("request_uri", callback_uri))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
        assert!(gate.is_redaction_halt_tripped());
        assert!(gate.assert_zero_deny_list_leaks().is_ok());

        // Callback URI combined with another secret (e.g. IP) redacts the full string cleanly
        let combined = "src=203.0.113.9 uri=/admin/osm-callback?code=abc&state=def";
        let combined_out = scrub_text_value(combined);
        assert!(combined_out.had_leak());
        assert_eq!(combined_out.scrubbed, REDACTED_TOKEN);

        // Bare path without query does NOT false-positive
        for benign in [
            "/admin/osm-callback",
            "/admin/osm-callback?",
            "tile_proxy_enabled=true",
            "map_bbox_tiles_cached=42",
        ] {
            let out = scrub_text_value(benign);
            assert!(
                !out.had_leak(),
                "unexpected false positive on {benign:?}: {:?}",
                out.matched_classes
            );
            assert_eq!(out.scrubbed, benign);
        }
    }

    #[test]
    fn sec_s11_03_class7_redacts_pqr_pop_adm_tokens_and_kijiji_invite_uri() {
        let samples = [
            "token=pqr_0123456789abcdef0123456789abcdef",
            "nonce pop_abcdef0123456789abcdef0123456789",
            "session adm_fedcba9876543210fedcba9876543210",
            "kijiji://invite?relay=wss%3A%2F%2Frelay.community.example&token=pqr_0123456789abcdef0123456789abcdef&exp=1800000090",
        ];
        for sample in samples {
            let out = scrub_text_value(sample);
            assert!(out.had_leak(), "expected Class 7 leak for {sample}");
            assert!(
                out.matched_classes
                    .contains(&RedactionClass::InviteOrPosPairingCode),
                "expected InviteOrPosPairingCode for {sample}, got {:?}",
                out.matched_classes
            );
            assert_eq!(out.scrubbed, REDACTED_TOKEN);
        }
    }

    #[test]
    fn sprint_e_admin_and_map_center_r33_redaction_parity() {
        let key_expectations = [
            ("center_lat_e5", RedactionClass::GpsOrFineGeohash),
            ("center_lon_e5", RedactionClass::GpsOrFineGeohash),
            ("poll_secret", RedactionClass::InviteOrPosPairingCode),
            ("qr_poll_secret", RedactionClass::InviteOrPosPairingCode),
            ("admin_session_token", RedactionClass::InviteOrPosPairingCode),
            ("admin_bearer_token", RedactionClass::InviteOrPosPairingCode),
            ("csrf_token", RedactionClass::Nip42OrNip98Auth),
            ("x_kijiji_csrf", RedactionClass::Nip42OrNip98Auth),
            ("X-Kijiji-Csrf", RedactionClass::Nip42OrNip98Auth),
        ];

        for (key, expected_class) in key_expectations {
            assert_eq!(
                classify_forbidden_key(key),
                Some(expected_class),
                "expected {expected_class:?} for Sprint E key {key}"
            );
            let gate = RedactionGate::new();
            let err = gate
                .emit(sample_record(key, "synthetic-secret"))
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
            assert!(gate.is_redaction_halt_tripped());
            assert!(gate.assert_zero_deny_list_leaks().is_ok());

            let kv = format!("{key}=synthetic-secret");
            let kv_out = scrub_text_value(&kv);
            assert!(kv_out.had_leak(), "expected free-text leak for {kv}");
            assert!(kv_out.matched_classes.contains(&expected_class));
            assert_eq!(kv_out.scrubbed, REDACTED_TOKEN);

            let json_kv = format!(r#"{{"{key}":"synthetic-secret"}}"#);
            let json_out = scrub_text_value(&json_kv);
            assert!(json_out.had_leak(), "expected JSON leak for {json_kv}");
            assert!(json_out.matched_classes.contains(&expected_class));
            assert_eq!(json_out.scrubbed, REDACTED_TOKEN);
        }

        // Exact 32-hex adm_, qps_, 24-hex qch_ tokens & kijiji-admin-login:// URIs (`B11`/`SEC-SE-07`)
        for secret_sample in [
            "adm_0123456789abcdef0123456789abcdef",
            "Authorization: Bearer adm_fedcba9876543210fedcba9876543210",
            "ADM_0123456789ABCDEF0123456789ABCDEF",
            "qps_0123456789abcdef0123456789abcdef",
            "poll secret=QPS_FEDCBA9876543210FEDCBA9876543210",
            "qch_0123456789abcdef01234567",
            "challenge id qch_abcdef0123456789abcdef01",
            "kijiji-admin-login://v1?relay=https%3A%2F%2Frelay.community.example&challenge=qch_0123456789abcdef01234567&code=4829",
            "KIJIJI-ADMIN-LOGIN://v1?relay=https%3A%2F%2Frelay.example&challenge=abc&code=1234",
        ] {
            let out = scrub_text_value(secret_sample);
            assert!(out.had_leak(), "expected leak for {secret_sample}");
            assert!(out
                .matched_classes
                .contains(&RedactionClass::InviteOrPosPairingCode));
            assert_eq!(out.scrubbed, REDACTED_TOKEN);
        }
    }

    #[test]
    fn sprint_f_steward_note_mcl_srq_two_stage_r33_redaction_parity() {
        // 1. Stage-1 key classification + RedactionGate halt on `steward_note`
        for key in ["steward_note", "STEWARD_NOTE", "claim.steward_note"] {
            assert_eq!(
                classify_forbidden_key(key),
                Some(RedactionClass::MemberPersonalPii),
                "expected MemberPersonalPii for {key}"
            );
            let gate = RedactionGate::new();
            let err = gate
                .emit(sample_record(key, "Ask for Maria behind the red kiosk"))
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
            assert!(gate.is_redaction_halt_tripped());
            assert!(gate.assert_zero_deny_list_leaks().is_ok());
        }

        // 2. Stage-1 free-text & JSON scrubbing for `steward_note`
        for sample in [
            "steward_note=Ask for Maria on Tuesday",
            "STEWARD_NOTE: private shop ownership hint",
            r#"{"steward_note":"Shop next to blue gate"}"#,
            r#"{"steward_note": "Call after 14:00"}"#,
        ] {
            let out = scrub_text_value(sample);
            assert!(out.had_leak(), "expected leak for {sample}");
            assert!(out
                .matched_classes
                .contains(&RedactionClass::MemberPersonalPii));
            assert_eq!(out.scrubbed, REDACTED_TOKEN);
        }

        // 3. Stage-1 Class 7 scrubbing for `mcl_<24hex>` and `srq_<24hex>`
        for token_sample in [
            "mcl_0123456789abcdef01234567",
            "claim_id=MCL_FEDCBA9876543210FEDCBA98",
            "srq_0123456789abcdef01234567",
            r#"{"req_id":"srq_abcdef0123456789abcdef01"}"#,
        ] {
            let out = scrub_text_value(token_sample);
            assert!(out.had_leak(), "expected Class 7 leak for {token_sample}");
            assert!(out
                .matched_classes
                .contains(&RedactionClass::InviteOrPosPairingCode));
            assert_eq!(out.scrubbed, REDACTED_TOKEN);
        }

        // Benign non-matching strings must not false-positive
        for benign in [
            "claim_status=pending",
            "sign_queue_depth=3",
            "mcl_short",
            "srq_short",
        ] {
            let out = scrub_text_value(benign);
            assert!(!out.had_leak(), "unexpected false positive on {benign:?}");
            assert_eq!(out.scrubbed, benign);
        }

        // 4. Stage-2 `infra/compose/otel-collector.yaml` parity verification (zero runtime FS I/O per DAG-01)
        let otel_yaml = include_str!("../../../infra/compose/otel-collector.yaml");
        assert!(
            otel_yaml.contains("|steward_note|"),
            "Stage-2 otel-collector.yaml delete_matching_keys must drop steward_note"
        );
        assert!(
            otel_yaml.contains("steward_note\\\\s*\\\"?\\\\s*[:=]"),
            "Stage-2 otel-collector.yaml must scrub inline/JSON steward_note values"
        );
        assert!(
            otel_yaml.contains("mcl_[0-9a-f]{24}"),
            "Stage-2 otel-collector.yaml must scrub mcl_<24hex> claim IDs"
        );
        assert!(
            otel_yaml.contains("srq_[0-9a-f]{24}"),
            "Stage-2 otel-collector.yaml must scrub srq_<24hex> sign request IDs"
        );
    }

    #[test]
    fn sprint_h_gsq_rsg_reporter_dedup_two_stage_r33_redaction_parity() {
        // 1. Stage-1 Class 13 key classification + RedactionGate halt on `reporter_dedup_hash`
        for key in [
            "reporter_dedup_hash",
            "REPORTER_DEDUP_HASH",
            "signal.reporter_dedup_hash",
        ] {
            assert_eq!(
                classify_forbidden_key(key),
                Some(RedactionClass::Nip56ReporterOrHmacKey),
                "expected Nip56ReporterOrHmacKey for {key}"
            );
            let gate = RedactionGate::new();
            let err = gate
                .emit(sample_record(
                    key,
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                ))
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
            assert!(gate.is_redaction_halt_tripped());
            assert!(gate.assert_zero_deny_list_leaks().is_ok());
        }

        // 2. Stage-1 Class 13 free-text & JSON scrubbing for `reporter_dedup_hash` and `rsg_<24hex>`
        for sample in [
            "reporter_dedup_hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "REPORTER_DEDUP_HASH: deadbeef0123456789abcdef",
            r#"{"reporter_dedup_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#,
            "rsg_0123456789abcdef01234567",
            "signal_id=RSG_FEDCBA9876543210FEDCBA98",
            r#"{"signal_id":"rsg_abcdef0123456789abcdef01"}"#,
        ] {
            let out = scrub_text_value(sample);
            assert!(out.had_leak(), "expected Class 13 leak for {sample}");
            assert!(
                out.matched_classes
                    .contains(&RedactionClass::Nip56ReporterOrHmacKey),
                "expected Nip56ReporterOrHmacKey for {sample}, got {:?}",
                out.matched_classes
            );
            assert_eq!(out.scrubbed, REDACTED_TOKEN);
        }

        // 3. Stage-1 Class 7 scrubbing for `gsq_<24hex>`
        for sample in [
            "gsq_0123456789abcdef01234567",
            "req_id=GSQ_FEDCBA9876543210FEDCBA98",
            r#"{"req_id":"gsq_abcdef0123456789abcdef01"}"#,
        ] {
            let out = scrub_text_value(sample);
            assert!(out.had_leak(), "expected Class 7 leak for {sample}");
            assert!(
                out.matched_classes
                    .contains(&RedactionClass::InviteOrPosPairingCode),
                "expected InviteOrPosPairingCode for {sample}, got {:?}",
                out.matched_classes
            );
            assert_eq!(out.scrubbed, REDACTED_TOKEN);
        }

        // Benign strings must not false-positive
        for benign in [
            "report_status=recorded",
            "governance_queue_depth=2",
            "gsq_short",
            "rsg_short",
            "my_gsq_0123456789abcdef01234567",
            "my_rsg_0123456789abcdef01234567",
        ] {
            let out = scrub_text_value(benign);
            assert!(!out.had_leak(), "unexpected false positive on {benign:?}");
            assert_eq!(out.scrubbed, benign);
        }

        // 4. Stage-2 `infra/compose/otel-collector.yaml` parity verification (zero runtime FS I/O per DAG-01)
        let otel_yaml = include_str!("../../../infra/compose/otel-collector.yaml");
        assert!(
            otel_yaml.contains("|reporter_dedup_hash|"),
            "Stage-2 otel-collector.yaml delete_matching_keys must drop reporter_dedup_hash"
        );
        assert!(
            otel_yaml.contains("gsq_[0-9a-f]{24}"),
            "Stage-2 otel-collector.yaml must scrub gsq_<24hex> governance sign request IDs"
        );
        assert!(
            otel_yaml.contains("rsg_[0-9a-f]{24}"),
            "Stage-2 otel-collector.yaml must scrub rsg_<24hex> townsquare report signal IDs"
        );
        assert!(
            otel_yaml.contains("reporter_pubkey|reporter_dedup_hash|blind_hmac_secret|hmac_bucket_key"),
            "Stage-2 otel-collector.yaml must scrub inline/JSON reporter_dedup_hash values"
        );
    }

    #[test]
    fn fase_c_sec_fc_03_breez_api_key_and_proxy_secret_stage1_key_and_value_redaction() {
        // 1. Key-level classification & RedactionGate halt for all 5 SEC-FC-03 markers
        let markers = [
            "breez_api_key",
            "pca_breez_api_key",
            "breez_proxy_shared_secret",
            "x_breez_reverse_proxy_shared_secret",
            "x-breez-reverse-proxy-shared-secret",
        ];
        for marker in markers {
            for key_variant in [
                marker.to_string(),
                marker.to_ascii_uppercase(),
                format!("spark.{marker}"),
            ] {
                assert_eq!(
                    classify_forbidden_key(&key_variant),
                    Some(RedactionClass::NostrSecretOrPin),
                    "expected NostrSecretOrPin for key={key_variant}"
                );
                let gate = RedactionGate::new();
                let err = gate
                    .emit(sample_record(&key_variant, "synthetic-secret-val-12345"))
                    .unwrap_err();
                assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
                assert!(gate.is_redaction_halt_tripped());
                assert!(gate.assert_zero_deny_list_leaks().is_ok());
            }
        }

        // 2. Value-level scrubbing in free text, HTTP headers, env dumps, and JSON bodies
        for marker in markers {
            for sample in [
                format!("{marker}=synthetic-secret-value-xyz"),
                format!("{}: synthetic-secret-value-xyz", marker.to_ascii_uppercase()),
                format!(r#"{{"{marker}":"synthetic-secret-value-xyz"}}"#),
                format!("config error while applying {marker}: synthetic-secret-value-xyz"),
            ] {
                let out = scrub_text_value(&sample);
                assert!(out.had_leak(), "expected value-level leak for {sample}");
                assert!(
                    out.matched_classes
                        .contains(&RedactionClass::NostrSecretOrPin),
                    "expected NostrSecretOrPin for {sample}, got {:?}",
                    out.matched_classes
                );
                assert_eq!(out.scrubbed, REDACTED_TOKEN);
            }
        }

        // Benign non-matching wallet/proxy diagnostics must NOT false-positive
        for benign in [
            "spark_backend=live_spark_regtest",
            "lnurl_domain=getkijiji.com",
            "wallet_sync_status=ok",
        ] {
            let out = scrub_text_value(benign);
            assert!(!out.had_leak(), "unexpected false positive on {benign:?}");
            assert_eq!(out.scrubbed, benign);
        }
    }

    #[test]
    fn sprint_j_sec_sj_09_stage1_key_and_value_redaction_for_qr_invite_biometric_and_mnemonic() {
        let cases = [
            ("qr_uri", RedactionClass::InviteOrPosPairingCode),
            ("invite_uri", RedactionClass::InviteOrPosPairingCode),
            ("biometric_pin", RedactionClass::NostrSecretOrPin),
            ("wallet_mnemonic", RedactionClass::Bip39MnemonicOrSeed),
            ("recovery_mnemonic", RedactionClass::Bip39MnemonicOrSeed),
        ];

        for (marker, expected_class) in cases {
            for key_variant in [
                marker.to_string(),
                marker.to_ascii_uppercase(),
                format!("payload.{marker}"),
            ] {
                assert_eq!(
                    classify_forbidden_key(&key_variant),
                    Some(expected_class),
                    "expected {expected_class:?} for key={key_variant}"
                );
                let gate = RedactionGate::new();
                let err = gate
                    .emit(sample_record(&key_variant, "synthetic-sensitive-value"))
                    .unwrap_err();
                assert_eq!(err.code, ErrorCode::TelemetryRedactionBreach);
                assert!(gate.is_redaction_halt_tripped());
                assert!(gate.assert_zero_deny_list_leaks().is_ok());
            }

            for sample in [
                format!("{marker}=synthetic-sensitive-value"),
                format!("{}: synthetic-sensitive-value", marker.to_ascii_uppercase()),
                format!(r#"{{"{marker}":"synthetic-sensitive-value"}}"#),
                format!("error formatting field {marker}: synthetic-sensitive-value"),
            ] {
                let out = scrub_text_value(&sample);
                assert!(out.had_leak(), "expected value-level leak for {sample}");
                assert!(
                    out.matched_classes.contains(&expected_class),
                    "expected {expected_class:?} for {sample}, got {:?}",
                    out.matched_classes
                );
                assert_eq!(out.scrubbed, REDACTED_TOKEN);
            }
        }
    }
}
