//! Tier-1 Zero-I/O Pure ESC/POS 58mm Receipt Formatter & Zero-PII Validator
//! (`crates/core-protocol-engine/src/receipt.rs`, `ADR-0006` §4.5 #2, `ARCH-M2S3-001` §4.3, `INV-M23-05`).
//!
//! Strictly enforces:
//! 1. Zero control-byte injection (`0x00..=0x1F`, `0x7F`, specifically `0x1B` ESC and `0x1D` GS)
//!    in all user-supplied text fields (`ErrorCode::ReceiptPiiViolation`).
//! 2. Zero PII, secrets, keys, invoices, preimages, 64-hex hashes, capability tokens, GPS patterns,
//!    or BIP-39 mnemonic phrases (`ErrorCode::ReceiptPiiViolation`).
//! 3. Structured `public_merchant_qr_text` allowlist (`user@public.fqdn` or `https://public.fqdn/...`).

use crate::handles_and_profiles::{
    has_forbidden_control_or_bidi, validate_lud16_format, validate_public_https_url,
};
use core_redaction::{contains_gps_pattern, scrub_text_value};
use core_types::{DomainError, ErrorCode, ReceiptDocument};

const MODULE_BOUNDARY: &str = "core-protocol-engine::receipt";

const MAX_LABEL_LEN: usize = 64;
const MAX_REF_LEN: usize = 32;
const MAX_TIME_LEN: usize = 40;
const MAX_METHOD_LEN: usize = 40;
const MAX_FIAT_CURRENCY_LEN: usize = 12;
const MAX_FIAT_LABEL_LEN: usize = 32;
const MAX_THANK_YOU_LEN: usize = 64;
const MAX_QR_TEXT_LEN: usize = 256;

const FORBIDDEN_SECRET_SUBSTRINGS: &[&str] = &[
    "npub1",
    "nsec1",
    "ncryptsec1",
    "lnbc",
    "lntb",
    "lnbcrt",
    "spark1",
    "sparkrt1",
    "sparkt1",
    "sparks1",
    "nostr+walletconnect://",
    "pos_",
    "inv_",
    "pair_",
    "del_",
    "xfer_",
    "pqr_",
    "pop_",
    "adm_",
];

fn pii_err(trace_id: &str, detail: &'static str) -> DomainError {
    DomainError::new(ErrorCode::ReceiptPiiViolation, MODULE_BOUNDARY, trace_id).with_detail(detail)
}

fn contains_64_hex_run(s: &str) -> bool {
    let mut run = 0usize;
    for b in s.bytes() {
        if b.is_ascii_hexdigit() {
            run += 1;
            if run >= 64 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn contains_bip39_like_phrase(lower: &str) -> bool {
    let mut consecutive_words = 0usize;
    for tok in lower.split_whitespace() {
        let clean = tok.trim_matches(|c: char| matches!(c, ',' | '.' | ';' | ':'));
        if (3..=8).contains(&clean.len()) && clean.bytes().all(|b| b.is_ascii_lowercase()) {
            consecutive_words += 1;
            if consecutive_words >= 12 {
                return true;
            }
        } else {
            consecutive_words = 0;
        }
    }
    false
}

fn contains_pin_secret_marker(lower: &str) -> bool {
    lower.contains("spend_pin")
        || lower.contains("spend pin")
        || lower.contains("pin:")
        || lower.contains("pin=")
        || lower.contains("passphrase")
}

fn validate_printable_ascii_no_ctl(
    value: &str,
    max_len: usize,
    allow_empty: bool,
    trace_id: &str,
) -> Result<(), DomainError> {
    if value.len() > max_len {
        return Err(pii_err(trace_id, "receipt field exceeds maximum byte length"));
    }
    if !allow_empty && value.trim().is_empty() {
        return Err(pii_err(trace_id, "required receipt field must not be empty"));
    }
    if !value.is_ascii()
        || has_forbidden_control_or_bidi(value, false)
        || value.bytes().any(|b| !(0x20..0x7F).contains(&b))
    {
        return Err(pii_err(
            trace_id,
            "control byte (including ESC 0x1B / GS 0x1D) or non-ASCII forbidden in receipt field",
        ));
    }
    Ok(())
}

fn reject_common_secret_patterns(value: &str, trace_id: &str) -> Result<(), DomainError> {
    let lower = value.to_ascii_lowercase();
    if contains_gps_pattern(&lower) {
        return Err(pii_err(trace_id, "GPS pattern forbidden in receipt field"));
    }
    if FORBIDDEN_SECRET_SUBSTRINGS
        .iter()
        .any(|needle| lower.contains(needle))
    {
        return Err(pii_err(
            trace_id,
            "key, invoice, Spark address, or capability token forbidden in receipt field",
        ));
    }
    if contains_64_hex_run(&lower) {
        return Err(pii_err(
            trace_id,
            "64-hex hash, pubkey, or payment preimage forbidden in receipt field",
        ));
    }
    if contains_bip39_like_phrase(&lower) {
        return Err(pii_err(
            trace_id,
            "12+ word BIP-39-like mnemonic phrase forbidden in receipt field",
        ));
    }
    if contains_pin_secret_marker(&lower) {
        return Err(pii_err(trace_id, "PIN or passphrase marker forbidden in receipt field"));
    }
    Ok(())
}

fn validate_receipt_text_field(
    value: &str,
    max_len: usize,
    allow_empty: bool,
    trace_id: &str,
) -> Result<String, DomainError> {
    validate_printable_ascii_no_ctl(value, max_len, allow_empty, trace_id)?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    reject_common_secret_patterns(trimmed, trace_id)?;
    if scrub_text_value(trimmed).had_leak() {
        return Err(pii_err(
            trace_id,
            "R3.3 PII or secret pattern rejected in receipt text field",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_public_merchant_qr(raw: &str, trace_id: &str) -> Result<String, DomainError> {
    validate_printable_ascii_no_ctl(raw, MAX_QR_TEXT_LEN, false, trace_id)?;
    let trimmed = raw.trim();
    reject_common_secret_patterns(trimmed, trace_id)?;

    if trimmed.contains('@') && !trimmed.contains("://") {
        return validate_lud16_format(trimmed, trace_id)
            .map_err(|_| pii_err(trace_id, "public_merchant_qr_text must be valid user@domain"));
    }
    if trimmed.starts_with("https://") {
        let (_, clean) = validate_public_https_url(trimmed, trace_id).map_err(|_| {
            pii_err(
                trace_id,
                "public_merchant_qr_text URL must be a valid public https:// URL",
            )
        })?;
        return Ok(clean);
    }
    Err(pii_err(
        trace_id,
        "public_merchant_qr_text must be a public Lightning Address (user@domain) or https:// URL",
    ))
}

fn push_ascii_line(out: &mut Vec<u8>, line: &str) {
    out.extend_from_slice(line.as_bytes());
    out.push(b'\n');
}

fn push_escpos_qr_frame(out: &mut Vec<u8>, payload: &str) {
    let data = payload.as_bytes();
    // GS ( k: select QR model 2 (49 65 50 0)
    out.extend_from_slice(&[0x1D, 0x28, 0x6B, 0x04, 0x00, 0x31, 0x41, 0x32, 0x00]);
    // GS ( k: module size = 4 (49 67 4)
    out.extend_from_slice(&[0x1D, 0x28, 0x6B, 0x03, 0x00, 0x31, 0x43, 0x04]);
    // GS ( k: error correction level M (49 69 49)
    out.extend_from_slice(&[0x1D, 0x28, 0x6B, 0x03, 0x00, 0x31, 0x45, 0x31]);
    // GS ( k: store data (pL, pH = len + 3)
    let store_len = data.len().saturating_add(3);
    let p_l = (store_len & 0xFF) as u8;
    let p_h = ((store_len >> 8) & 0xFF) as u8;
    out.extend_from_slice(&[0x1D, 0x28, 0x6B, p_l, p_h, 0x31, 0x50, 0x30]);
    out.extend_from_slice(data);
    // GS ( k: print QR symbol (49 81 48)
    out.extend_from_slice(&[0x1D, 0x28, 0x6B, 0x03, 0x00, 0x31, 0x51, 0x30]);
    out.push(b'\n');
}

/// Pure deterministic 58 mm ESC/POS receipt formatter enforcing strict control-byte rejection
/// (`0x00..=0x1F`, `0x7F`, `0x1B` ESC, `0x1D` GS) and `ErrorCode::ReceiptPiiViolation` (`ADR-0006` §4.5 #2).
pub fn format_escpos_receipt(
    doc: &ReceiptDocument,
    trace_id: &str,
) -> Result<Vec<u8>, DomainError> {
    if doc.amount_sats == 0 {
        return Err(pii_err(trace_id, "receipt amount_sats must be > 0"));
    }

    let label = validate_receipt_text_field(&doc.shop_or_wallet_label, MAX_LABEL_LEN, false, trace_id)?;
    let community = validate_receipt_text_field(&doc.community_name, MAX_LABEL_LEN, false, trace_id)?;
    let ref_short = validate_receipt_text_field(&doc.receipt_ref_short, MAX_REF_LEN, false, trace_id)?;
    let settled_bucket =
        validate_receipt_text_field(&doc.settled_at_utc_bucket, MAX_TIME_LEN, false, trace_id)?;
    let method =
        validate_receipt_text_field(&doc.payment_method_label, MAX_METHOD_LEN, false, trace_id)?;
    let thank_you =
        validate_receipt_text_field(&doc.thank_you_line, MAX_THANK_YOU_LEN, false, trace_id)?;

    let fiat_currency = match doc.fiat_currency.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_receipt_text_field(
            raw,
            MAX_FIAT_CURRENCY_LEN,
            false,
            trace_id,
        )?),
        _ => None,
    };
    let fiat_major_label = match doc.fiat_major_label.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_receipt_text_field(
            raw,
            MAX_FIAT_LABEL_LEN,
            false,
            trace_id,
        )?),
        _ => None,
    };
    let qr_text = match doc.public_merchant_qr_text.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_public_merchant_qr(raw, trace_id)?),
        _ => None,
    };

    let mut out = Vec::with_capacity(384);
    // ESC @ (Initialize printer)
    out.extend_from_slice(&[0x1B, 0x40]);
    // ESC a 1 (Center align)
    out.extend_from_slice(&[0x1B, 0x61, 0x01]);
    push_ascii_line(&mut out, &label);
    push_ascii_line(&mut out, &community);
    push_ascii_line(&mut out, "--------------------------------");

    // ESC a 0 (Left align)
    out.extend_from_slice(&[0x1B, 0x61, 0x00]);
    push_ascii_line(&mut out, &format!("Ref: {ref_short}"));
    push_ascii_line(&mut out, &format!("Time: {settled_bucket}"));
    push_ascii_line(&mut out, &format!("Method: {method}"));
    push_ascii_line(&mut out, &format!("Amount: {} sats", doc.amount_sats));
    if let Some(ref fiat_val) = fiat_major_label {
        match fiat_currency {
            Some(ref ccy) if !fiat_val.contains(ccy.as_str()) => {
                push_ascii_line(&mut out, &format!("Fiat: {fiat_val} ({ccy})"));
            }
            _ => {
                push_ascii_line(&mut out, &format!("Fiat: {fiat_val}"));
            }
        }
    }
    push_ascii_line(&mut out, "--------------------------------");

    // ESC a 1 (Center align) for optional structured QR + thank-you footer
    out.extend_from_slice(&[0x1B, 0x61, 0x01]);
    if let Some(ref qr) = qr_text {
        push_escpos_qr_frame(&mut out, qr);
    }
    push_ascii_line(&mut out, &thank_you);
    // ESC d 3 (Feed 3 lines) + GS V 66 0 (Partial cut)
    out.extend_from_slice(&[0x1B, 0x64, 0x03]);
    out.extend_from_slice(&[0x1D, 0x56, 0x42, 0x00]);

    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn valid_doc() -> ReceiptDocument {
        ReceiptDocument {
            shop_or_wallet_label: "Shop: Mama Grace Produce".to_string(),
            community_name: "Kijiji Community".to_string(),
            receipt_ref_short: "rcpt-8f42a1c9".to_string(),
            settled_at_utc_bucket: "2026-12-20 14:00 UTC".to_string(),
            amount_sats: 2_100,
            fiat_currency: Some("KES".to_string()),
            fiat_major_label: Some("KES 210.00".to_string()),
            payment_method_label: "Lightning".to_string(),
            public_merchant_qr_text: Some("mamagrace@rindingvijk.com".to_string()),
            thank_you_line: "Thank you for supporting local!".to_string(),
        }
    }

    #[test]
    fn format_escpos_receipt_produces_deterministic_bytes_and_allows_structured_qr() {
        let doc = valid_doc();
        let bytes_a = format_escpos_receipt(&doc, "t-rcpt-1").unwrap();
        let bytes_b = format_escpos_receipt(&doc, "t-rcpt-2").unwrap();
        assert_eq!(bytes_a, bytes_b);
        assert!(bytes_a.starts_with(&[0x1B, 0x40]));
        assert!(bytes_a.ends_with(&[0x1D, 0x56, 0x42, 0x00]));
        let lossy = String::from_utf8_lossy(&bytes_a);
        assert!(lossy.contains("Amount: 2100 sats"));
        assert!(lossy.contains("mamagrace@rindingvijk.com"));

        // HTTPS merchant verification URL is also allowed as structured QR
        let mut https_doc = valid_doc();
        https_doc.public_merchant_qr_text =
            Some("https://rindingvijk.com/merchants/mamagrace".to_string());
        assert!(format_escpos_receipt(&https_doc, "t-rcpt-https").is_ok());
    }

    #[test]
    fn format_escpos_receipt_rejects_control_byte_injection_and_all_pii_secret_classes() {
        // ESC (0x1B) and GS (0x1D) injection blocked fail-closed
        for bad_label in [
            "Shop \x1B@ Reset",
            "Shop \x1DV Cut",
            "Shop\nLine2",
            "Shop\x00Null",
            "Shop\x7FDel",
        ] {
            let mut doc = valid_doc();
            doc.shop_or_wallet_label = bad_label.to_string();
            assert_eq!(
                format_escpos_receipt(&doc, "t-ctl").unwrap_err().code,
                ErrorCode::ReceiptPiiViolation
            );
        }

        // Keys, invoices, Spark addresses, 64-hex hashes, capability tokens, BIP-39 phrases rejected
        let secret_samples = [
            "npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            "nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            "ncryptsec1qqqqqqqqqqqqqqqqqqqqqq",
            "lnbc2100n1p1234567890",
            "lnbcrt2100n1p1234567890",
            "lntb2100n1p1234567890",
            "spark1pgssx8q9z4y2v6w3n5",
            "sparkrt1pgssx8q9z4y2v6w3n5",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "pos_abcdef123456",
            "inv_abcdef123456",
            "pair_abcdef123456",
            "del_abcdef123456",
            "xfer_abcdef123456",
            "pqr_abcdef123456",
            "pop_abcdef123456",
            "adm_abcdef123456",
            "abandon ability able about above absent absorb abstract absurd abuse access accident",
        ];
        for sample in secret_samples {
            let mut doc = valid_doc();
            doc.thank_you_line = sample.to_string();
            assert_eq!(
                format_escpos_receipt(&doc, "t-sec").unwrap_err().code,
                ErrorCode::ReceiptPiiViolation,
                "expected RECEIPT_PII_VIOLATION for {sample}"
            );
        }

        // Plaintext http:// or arbitrary non-structured text in public_merchant_qr_text rejected
        for bad_qr in [
            "http://rindingvijk.com/shop",
            "just some text",
            "nsec1qqqqqqqqqqqqqqqqqqqqqq",
            "shop@rindingvijk.com\x1B@",
        ] {
            let mut doc = valid_doc();
            doc.public_merchant_qr_text = Some(bad_qr.to_string());
            assert_eq!(
                format_escpos_receipt(&doc, "t-badqr").unwrap_err().code,
                ErrorCode::ReceiptPiiViolation,
                "expected RECEIPT_PII_VIOLATION for qr {bad_qr:?}"
            );
        }
    }
}
