//! Wallet, Merchant Anti-Swap, Decision A1/A5, `SatsFiatCalculator` & L1 Address Guards
//! (`INT-04`, `FE-04`, `SEC-P2-004`, `SEC-EXP-05`, `NEG-03`, `NEG-06`, `NEG-08`, `NEG-09`, `NEG-11`).

use crate::classroom::reject_raw_html_or_script;
use crate::handles_and_profiles::{
    has_forbidden_control_or_bidi, is_canonical_hex64, validate_public_https_url,
};
use core_ports::ExchangeRateSnapshot;
use core_redaction::contains_gps_pattern;
use core_types::{
    BitcoinNetwork, CommunityRole, DomainError, ErrorCode, ListingType, NostrEventEnvelope,
    RateFreshnessBand, WalletBackupState, EXCHANGE_RATE_MAX_DIVERGENCE_BPS,
    EXCHANGE_RATE_STALE_SECONDS, EXCHANGE_RATE_SUPPRESS_SECONDS, L1_DUST_MIN_SATS,
    L1_EXIT_FEE_RATIO_WARN_BPS, MERCHANT_BROADCAST_MAX_PER_24H,
    MERCHANT_DISCOUNT_MAX_EXPIRY_SECONDS, MERCHANT_MAX_ACTIVE_DISCOUNTS,
    MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS, QUICK_ZAP_CAP_SATS,
};

/// Strict 6-item category allowlist for `kind: 30402` (`member_p2p`) community market listings.
pub const MARKET_LISTING_CATEGORIES: &[&str] = &[
    "Food & Groceries",
    "Goods",
    "Services",
    "Crafts",
    "Electronics",
    "Other",
];

/// Maximum satoshi price permitted for a `kind: 30402` community market listing (`1 BTC`).
pub const MARKET_LISTING_MAX_SATS: u64 = 100_000_000;

const MARKET_LISTING_MAX_TITLE_CHARS: usize = 80;
const MARKET_LISTING_MAX_DESC_CHARS: usize = 500;
const MARKET_LISTING_MAX_DISCOUNT_CHARS: usize = 28;
const MARKET_LISTING_MAX_D_LEN: usize = 64;
const MARKET_LISTING_MAX_IMAGE_REF_BYTES: usize = 256;

/// Reserved trust/governance keywords rejected case-insensitively inside `member_p2p` `discount`
/// labels (`SEC-FT2-05`).
const RESERVED_DISCOUNT_TRUST_KEYWORDS: &[&str] = &[
    "verified",
    "official",
    "steward",
    "admin",
    "moderator",
];

/// Decision A2 Hard Wallet-Activation Backup Gate: blocks BOTH Receive and Send until `Active` (`NEG-09`).
pub fn require_wallet_backup_active(
    state: WalletBackupState,
    trace_id: &str,
) -> Result<(), DomainError> {
    if state != WalletBackupState::Active {
        return Err(DomainError::new(
            ErrorCode::WalletBackupRequired,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("Decision A2: complete 12-word + 3-word quiz before Receive or Send"));
    }
    Ok(())
}

/// Hard HTTPS-only LNURL check (`NEG-03`).
pub fn validate_lnurl_endpoint_https(url: &str, trace_id: &str) -> Result<(), DomainError> {
    if !url.starts_with("https://") {
        return Err(DomainError::new(
            ErrorCode::WalletPlaintextHttpLnurlBlocked,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("plaintext http:// LNURL blocked fail-closed"));
    }
    Ok(())
}

/// Anti-swap check for merchant payout target changes (`72h` window evaluated strictly via `ClockPort` — `SEC-P3-05`).
pub fn check_merchant_payout_target_change(
    pinned_owner_target: &str,
    presented_target: &str,
    target_updated_at_unix: i64,
    clock_now_unix: i64,
    trace_id: &str,
) -> Result<(), DomainError> {
    if !pinned_owner_target.eq_ignore_ascii_case(presented_target) {
        return Err(DomainError::new(
            ErrorCode::WalletPaymentTargetMismatch,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("presented payment target does not match Owner-pinned payout target"));
    }

    // Fail-safe on future-dated update (`age < 0` due to backward clock drift) OR `<= 72h` (`SEC-P4S0-07`)
    let age = clock_now_unix.saturating_sub(target_updated_at_unix);
    if age < 0 || (age as u64) <= MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS {
        return Err(DomainError::new(
            ErrorCode::WalletPayoutTargetRecentlyChanged,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("merchant payout target changed within the last 72h (or future-dated)"));
    }

    Ok(())
}

/// Parses & enforces `NIP-99` `listing_type` discriminator, Decision A1 `shop_manager` anti-swap
/// cross-check (`SEC-P2-004`), and Decision A5 quotas/30-day `NIP-40` expiry (`NEG-08`, `NEG-11`).
#[allow(clippy::too_many_arguments)]
pub fn validate_nip99_marketplace_event(
    event: &NostrEventEnvelope,
    signer_roles: &[CommunityRole],
    owner_pinned_payout_target: Option<&str>,
    delegation_active: bool,
    active_discount_count: usize,
    broadcasts_in_last_24h: usize,
    is_townsquare_promo_broadcast: bool,
    clock_now_unix: i64,
    trace_id: &str,
) -> Result<ListingType, DomainError> {
    let listing_types = event.tag_values("listing_type");
    if listing_types.len() != 1 {
        return Err(DomainError::new(
            ErrorCode::MarketplaceListingTypeInvalid,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }
    let raw_type = listing_types[0];

    let listing_type = match raw_type {
        "verified_merchant_discount" => ListingType::VerifiedMerchantDiscount,
        "member_p2p" => ListingType::MemberP2p,
        _ => {
            return Err(DomainError::new(
                ErrorCode::MarketplaceListingTypeInvalid,
                "core-protocol-engine::commerce",
                trace_id,
            ));
        }
    };

    if listing_type == ListingType::MemberP2p {
        if signer_roles.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "core-protocol-engine::commerce",
                trace_id,
            ));
        }
        return Ok(ListingType::MemberP2p);
    }

    // Verified Merchant Discount gate
    let is_owner = signer_roles.contains(&CommunityRole::VerifiedMerchant);
    let is_manager = signer_roles.contains(&CommunityRole::ShopManager);
    let is_cashier = signer_roles.contains(&CommunityRole::CashierPos);

    if is_cashier && !is_owner && !is_manager {
        return Err(DomainError::new(
            ErrorCode::MerchantPosDiscountForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }

    if !is_owner && !is_manager {
        return Err(DomainError::new(
            ErrorCode::RelayMembershipDenied,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }

    if is_manager && !is_owner {
        if !delegation_active {
            return Err(DomainError::new(
                ErrorCode::MerchantDelegationRevoked,
                "core-protocol-engine::commerce",
                trace_id,
            ));
        }
        if event.first_tag_value("shop").is_none()
            || event.first_tag_value("delegation_ref").is_none()
        {
            return Err(DomainError::new(
                ErrorCode::MerchantDelegationRevoked,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("shop_manager listing requires shop and delegation_ref tags"));
        }
    }

    // Mandatory single NIP-40 expiration (strictly in (now, now + 30d]; overflow-proof `abs_diff`)
    let exp_tags = event.tag_values("expiration");
    if exp_tags.len() != 1 {
        return Err(DomainError::new(
            ErrorCode::MarketplaceExpiryOutOfBounds,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }
    let exp_unix: i64 = exp_tags[0].parse::<i64>().map_err(|_| {
        DomainError::new(
            ErrorCode::MarketplaceExpiryOutOfBounds,
            "core-protocol-engine::commerce",
            trace_id,
        )
    })?;

    if exp_unix <= clock_now_unix
        || exp_unix.abs_diff(clock_now_unix) > MERCHANT_DISCOUNT_MAX_EXPIRY_SECONDS
    {
        return Err(DomainError::new(
            ErrorCode::MarketplaceExpiryOutOfBounds,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }

    // Mandatory single HTTPS payout_target matching Owner's pinned target (`SEC-P2-004` + `SEC-P4S0-07`)
    let payout_targets = event.tag_values("payout_target");
    if payout_targets.len() != 1 {
        return Err(DomainError::new(
            ErrorCode::MerchantManagerPayoutEditForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("verified_merchant_discount requires exactly one payout_target tag"));
    }
    let event_target = payout_targets[0];
    validate_lnurl_endpoint_https(event_target, trace_id)?;

    // Fail-closed: delegated shop_manager MUST ALWAYS be verified against Owner-pinned payout target!
    if is_manager && !is_owner && owner_pinned_payout_target.is_none() {
        return Err(DomainError::new(
            ErrorCode::MerchantManagerPayoutEditForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("shop_manager listing requires Owner-pinned payout target for cross-verification"));
    }

    if let Some(pinned) = owner_pinned_payout_target {
        if !pinned.eq_ignore_ascii_case(event_target) {
            return Err(DomainError::new(
                ErrorCode::MerchantManagerPayoutEditForbidden,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("event payout_target disagrees with Owner-pinned payout target"));
        }
    }

    // Decision A5 caps
    if active_discount_count >= MERCHANT_MAX_ACTIVE_DISCOUNTS {
        return Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("MERCHANT_MAX_ACTIVE_DISCOUNTS exceeded"));
    }
    if is_townsquare_promo_broadcast && broadcasts_in_last_24h >= MERCHANT_BROADCAST_MAX_PER_24H {
        return Err(DomainError::new(
            ErrorCode::RelayRateLimited,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("MERCHANT_BROADCAST_MAX_PER_24H exceeded"));
    }

    Ok(ListingType::VerifiedMerchantDiscount)
}

/// Evaluates Decision A1 staff capability boundaries (`NEG-06` & `NEG-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MerchantOperation {
    GeneratePosInvoice,
    PublishDiscount,
    EditPayoutTarget,
    SpendTreasury,
    ManageStaff,
}

pub fn check_merchant_staff_operation(
    role: CommunityRole,
    delegation_active: bool,
    op: MerchantOperation,
    trace_id: &str,
) -> Result<(), DomainError> {
    if role == CommunityRole::VerifiedMerchant {
        return Ok(());
    }
    if !delegation_active {
        return Err(DomainError::new(
            ErrorCode::MerchantDelegationRevoked,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }

    match (role, op) {
        (CommunityRole::CashierPos, MerchantOperation::GeneratePosInvoice) => Ok(()),
        (CommunityRole::CashierPos, MerchantOperation::SpendTreasury) => Err(DomainError::new(
            ErrorCode::MerchantPosSpendForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )),
        (CommunityRole::CashierPos, MerchantOperation::EditPayoutTarget) => Err(DomainError::new(
            ErrorCode::MerchantPosPayoutEditForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )),
        (CommunityRole::CashierPos, MerchantOperation::PublishDiscount)
        | (CommunityRole::CashierPos, MerchantOperation::ManageStaff) => Err(DomainError::new(
            ErrorCode::MerchantPosDiscountForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )),
        (CommunityRole::ShopManager, MerchantOperation::GeneratePosInvoice)
        | (CommunityRole::ShopManager, MerchantOperation::PublishDiscount) => Ok(()),
        (CommunityRole::ShopManager, MerchantOperation::SpendTreasury) => Err(DomainError::new(
            ErrorCode::MerchantManagerSpendForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )),
        (CommunityRole::ShopManager, MerchantOperation::EditPayoutTarget) => Err(DomainError::new(
            ErrorCode::MerchantManagerPayoutEditForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )),
        (CommunityRole::ShopManager, MerchantOperation::ManageStaff) => Err(DomainError::new(
            ErrorCode::MerchantManagerStaffMgmtForbidden,
            "core-protocol-engine::commerce",
            trace_id,
        )),
        _ => Err(DomainError::new(
            ErrorCode::RelayMembershipDenied,
            "core-protocol-engine::commerce",
            trace_id,
        )),
    }
}

/// Evaluates whether a `merchant_owner` may pause/delete a `staff_pubkey`-authored `kind:30402/30403`
/// event tagged `["shop", owner_shop_pubkey]` (`SEC-P2-004` / `NEG-08`).
#[must_use]
pub fn can_owner_override_staff_listing(
    owner_shop_pubkey: &str,
    staff_event: &NostrEventEnvelope,
) -> bool {
    matches!(staff_event.kind, 30402 | 30403)
        && staff_event.first_tag_value("shop") == Some(owner_shop_pubkey)
}

/// Pure fixed-point `SatsFiatCalculator` & Exchange-Rate Staleness / Divergence Engine (`FE-04`, `NEG-03`).
/// Evaluates staleness strictly via `ClockPort` (`clock_now_unix` — NEVER `last_verified_relay_time_unix`).
#[must_use]
pub fn classify_rate_freshness(fetched_at_unix: i64, clock_now_unix: i64) -> RateFreshnessBand {
    let age = clock_now_unix.saturating_sub(fetched_at_unix);
    if age < 0 || (age as u64) <= EXCHANGE_RATE_STALE_SECONDS {
        RateFreshnessBand::Fresh
    } else if (age as u64) <= EXCHANGE_RATE_SUPPRESS_SECONDS {
        RateFreshnessBand::StaleAmberWarn
    } else {
        RateFreshnessBand::SuppressedSatsOnly24h
    }
}

/// Multi-source exchange-rate divergence guard (`> 5%` = `> 500 bps` holds prior known-good median — `NEG-03`).
pub fn select_rate_with_divergence_guard(
    source_a_sats_per_major_x100: u64,
    source_b_sats_per_major_x100: u64,
    prior_known_good_x100: u64,
    trace_id: &str,
) -> Result<u64, (ErrorCode, u64, DomainError)> {
    if source_a_sats_per_major_x100 == 0 || source_b_sats_per_major_x100 == 0 {
        return Err((
            ErrorCode::ExchangeRateUnavailable,
            prior_known_good_x100,
            DomainError::new(
                ErrorCode::ExchangeRateUnavailable,
                "core-protocol-engine::commerce",
                trace_id,
            ),
        ));
    }

    let min_v = source_a_sats_per_major_x100.min(source_b_sats_per_major_x100) as u128;
    let max_v = source_a_sats_per_major_x100.max(source_b_sats_per_major_x100) as u128;
    let diff = max_v - min_v;
    // Strict inequality: diff / min > 500 / 10_000  <=>  diff * 10_000 > min * 500
    if diff * 10_000 > min_v * (EXCHANGE_RATE_MAX_DIVERGENCE_BPS as u128) {
        return Err((
            ErrorCode::ExchangeRateDivergenceGuard,
            prior_known_good_x100,
            DomainError::new(
                ErrorCode::ExchangeRateDivergenceGuard,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("inter-source rate divergence exceeded 5%; holding prior median"),
        ));
    }

    Ok(((min_v + max_v) / 2) as u64)
}

/// Pure integer `sats -> minor fiat units` (e.g., cents) conversion enforcing `> 24h` suppression.
pub fn convert_sats_to_fiat_minor(
    sats: u64,
    snapshot: &ExchangeRateSnapshot,
    clock_now_unix: i64,
    trace_id: &str,
) -> Result<(u64, RateFreshnessBand), DomainError> {
    let band = classify_rate_freshness(snapshot.fetched_at_unix, clock_now_unix);
    if band == RateFreshnessBand::SuppressedSatsOnly24h {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateSuppressed24h,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("fiat rate older than 24h; Sats-Only safety mode active"));
    }
    if snapshot.sats_per_major_unit_x100 == 0 {
        return Err(DomainError::new(
            ErrorCode::ExchangeRateUnavailable,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }
    // sats_per_major_unit_x100 = sats per (1.00 major * 1/100) -> minor units (cents) = (sats * 10_000) / rate_x100
    let minor = ((sats as u128) * 10_000) / (snapshot.sats_per_major_unit_x100 as u128);
    Ok((minor as u64, band))
}

/// Validates L1 Bitcoin address prefix for the active network (`ADR-0003` §4.1 & `SEC-EXP-05`).
pub fn validate_l1_address_network(
    address: &str,
    network: BitcoinNetwork,
    trace_id: &str,
) -> Result<(), DomainError> {
    let addr = address.trim();
    if addr.len() < 26 || addr.len() > 90 || !addr.is_ascii() {
        return Err(DomainError::new(
            ErrorCode::WalletOnchainAddressInvalid,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }
    let valid_prefix = match network {
        BitcoinNetwork::Mainnet => {
            addr.starts_with("bc1q")
                || addr.starts_with("bc1p")
                || addr.starts_with('1')
                || addr.starts_with('3')
        }
        BitcoinNetwork::Testnet | BitcoinNetwork::Signet => {
            addr.starts_with("tb1q")
                || addr.starts_with("tb1p")
                || addr.starts_with('m')
                || addr.starts_with('n')
                || addr.starts_with('2')
        }
        BitcoinNetwork::Regtest => addr.starts_with("bcrt1q") || addr.starts_with("bcrt1p"),
    };
    if !valid_prefix {
        return Err(DomainError::new(
            ErrorCode::WalletOnchainAddressInvalid,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("L1 address prefix does not match active Bitcoin network"));
    }
    Ok(())
}

/// Formats a full Bitcoin L1 address into non-truncated 4-character LTR confirmation chunks (`SEC-EXP-05`).
#[must_use]
pub fn format_chunked_l1_address(address: &str) -> String {
    let chars: Vec<char> = address.trim().chars().collect();
    chars
        .chunks(4)
        .map(|chunk| chunk.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Evaluates L1 withdraw dust floor (`< 546 sats`), `> 20%` dust-exit warning (`SEC-P1-007`),
/// and Spend PIN mandatory rule (`L1` withdraw NEVER bypasses Spend PIN via `QUICK_ZAP_CAP_SATS`).
pub fn evaluate_l1_withdraw_safety(
    balance_sats: u64,
    amount_sats: u64,
    estimated_fee_sats: u64,
    spend_pin_unlocked: bool,
    trace_id: &str,
) -> Result<bool, DomainError> {
    if !spend_pin_unlocked {
        return Err(DomainError::new(
            ErrorCode::PinLockedCooldown,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("L1 on-chain withdraw always requires fresh Spend PIN / Biometric"));
    }
    if amount_sats < L1_DUST_MIN_SATS {
        return Err(DomainError::new(
            ErrorCode::WalletOnchainDustBelowMin,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }
    if amount_sats.saturating_add(estimated_fee_sats) > balance_sats {
        return Err(DomainError::new(
            ErrorCode::WalletInsufficientBalance,
            "core-protocol-engine::commerce",
            trace_id,
        ));
    }
    Ok(is_dust_exit_warning(balance_sats, estimated_fee_sats))
}

/// Pure dust-exit warning formula (`PHASE_2_INTEGRATION_CONTRACTS.md` `INT-04` / `NEG-09`):
/// `dust_exit_warning = (balance > 0) && ((fee / balance > 0.20) || (balance < fee + 546))`
/// Strict `> 20%`: `0.20` does NOT warn, `0.21` warns!
#[must_use]
pub fn is_dust_exit_warning(balance_sats: u64, estimated_exit_fee_sats: u64) -> bool {
    if balance_sats == 0 {
        return false;
    }
    let ratio_exceeds_20pct = (estimated_exit_fee_sats as u128) * 10_000
        > (balance_sats as u128) * (L1_EXIT_FEE_RATIO_WARN_BPS as u128);
    let below_fee_plus_dust = balance_sats < estimated_exit_fee_sats.saturating_add(L1_DUST_MIN_SATS);
    ratio_exceeds_20pct || below_fee_plus_dust
}

/// Checks if a Lightning payment requires Spend PIN unlock (`> QUICK_ZAP_CAP_SATS`, non-community target, or active warning).
#[must_use]
pub fn requires_spend_pin(
    amount_sats: u64,
    is_verified_community_quick_zap: bool,
    has_active_warning: bool,
    user_quick_zap_cap_sats: Option<u64>,
) -> bool {
    let cap = user_quick_zap_cap_sats.unwrap_or(QUICK_ZAP_CAP_SATS);
    has_active_warning || !is_verified_community_quick_zap || amount_sats > cap || cap == 0
}

/// Returns `true` if `s` contains disallowed ASCII control chars or ANY Unicode BiDi / invisible
/// formatting codepoint (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200B..=U+200F`, `U+FEFF`,
/// `U+061C` Arabic Letter Mark, `U+2060` Word Joiner, or `U+00AD` Soft Hyphen — `SEC-FT2-04`).
#[must_use]
fn has_forbidden_listing_control_or_bidi(s: &str, allow_newline: bool) -> bool {
    has_forbidden_control_or_bidi(s, allow_newline)
        || s.chars()
            .any(|ch| matches!(ch, '\u{061C}' | '\u{2060}' | '\u{00AD}'))
}

fn listing_invalid(trace_id: &str, detail: &'static str) -> DomainError {
    DomainError::new(
        ErrorCode::MarketplaceListingTypeInvalid,
        "core-protocol-engine::commerce",
        trace_id,
    )
    .with_detail(detail)
}

fn validate_listing_plain_text(
    text: &str,
    allow_newline: bool,
    trace_id: &str,
) -> Result<(), DomainError> {
    if contains_gps_pattern(&text.to_ascii_lowercase()) {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("GPS coordinate or map URL forbidden in kind:30402 listing"));
    }
    if text.contains('<')
        || text.contains('>')
        || reject_raw_html_or_script(text, trace_id).is_err()
    {
        return Err(listing_invalid(
            trace_id,
            "HTML, script, or angle brackets forbidden in kind:30402 listing",
        ));
    }
    if has_forbidden_listing_control_or_bidi(text, allow_newline) {
        return Err(listing_invalid(
            trace_id,
            "forbidden control or Unicode BiDi/invisible character in kind:30402 listing",
        ));
    }
    Ok(())
}

fn validate_market_listing_d_slug(slug: &str, trace_id: &str) -> Result<(), DomainError> {
    if slug.is_empty()
        || slug.len() > MARKET_LISTING_MAX_D_LEN
        || !slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 d-tag slug must be 1..=64 lowercase ASCII [a-z0-9_-]",
        ));
    }
    Ok(())
}

/// Validates `^[1-9][0-9]{0,11}(\.[0-9]{1,2})?$`.
fn is_valid_price_amount_str(raw: &str) -> bool {
    if !raw.is_ascii() || raw.is_empty() {
        return false;
    }
    let (int_part, frac_part) = match raw.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') {
                return false;
            }
            (i, Some(f))
        }
        None => (raw, None),
    };
    let int_bytes = int_part.as_bytes();
    if int_bytes.is_empty()
        || int_bytes.len() > 12
        || !(b'1'..=b'9').contains(&int_bytes[0])
        || !int_bytes[1..].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    if let Some(frac) = frac_part {
        let frac_bytes = frac.as_bytes();
        if frac_bytes.is_empty()
            || frac_bytes.len() > 2
            || !frac_bytes.iter().all(u8::is_ascii_digit)
        {
            return false;
        }
    }
    true
}

fn is_valid_listing_currency(currency: &str) -> bool {
    currency.len() == 3 && currency.bytes().all(|b| b.is_ascii_uppercase())
}

/// Strictly validates a `kind: 30402` `["image", ref]` value (`SEC-FT2-04`):
/// - `<= 256` bytes, zero `?`/`#`/`\`/`@`/`<`/`>`/whitespace/control/BiDi/`U+061C`/`U+2060`/`U+00AD`.
/// - Permits ONLY:
///   1. `blossom://<64-lower-hex>` (exact 74 bytes), OR
///   2. `https://<pinned-community-blossom-host>/blossom/<64-lower-hex>` (failing closed whenever
///      `community_blossom_origin` is `None`!).
pub fn validate_market_listing_image_ref(
    raw_ref: &str,
    community_blossom_origin: Option<&str>,
    trace_id: &str,
) -> Result<String, DomainError> {
    if raw_ref.is_empty()
        || raw_ref.len() > MARKET_LISTING_MAX_IMAGE_REF_BYTES
        || has_forbidden_listing_control_or_bidi(raw_ref, false)
        || raw_ref.chars().any(char::is_whitespace)
        || raw_ref
            .bytes()
            .any(|b| matches!(b, b'?' | b'#' | b'\\' | b'@' | b'<' | b'>' | b'%'))
        || reject_raw_html_or_script(raw_ref, trace_id).is_err()
    {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 image_ref contains forbidden characters or exceeds 256 bytes",
        ));
    }

    if contains_gps_pattern(&raw_ref.to_ascii_lowercase()) {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("GPS pattern forbidden in kind:30402 image_ref"));
    }

    if let Some(hex_hash) = raw_ref.strip_prefix("blossom://") {
        if raw_ref.len() == 74 && is_canonical_hex64(hex_hash) {
            return Ok(raw_ref.to_string());
        }
        return Err(listing_invalid(
            trace_id,
            "blossom:// image_ref must carry canonical 64-char lowercase hex sha256",
        ));
    }

    if raw_ref.starts_with("https://") {
        let Some(origin) = community_blossom_origin else {
            return Err(listing_invalid(
                trace_id,
                "https:// image_ref rejected fail-closed without pinned community_blossom_origin",
            ));
        };
        let (pinned_host, _) = validate_public_https_url(origin, trace_id).map_err(|err| {
            if err.code == ErrorCode::ZeroGpsViolation {
                err
            } else {
                listing_invalid(trace_id, "invalid community_blossom_origin URL")
            }
        })?;
        let (media_host, _) = validate_public_https_url(raw_ref, trace_id).map_err(|err| {
            if err.code == ErrorCode::ZeroGpsViolation {
                err
            } else {
                listing_invalid(trace_id, "invalid https:// image_ref URL")
            }
        })?;
        if media_host != pinned_host {
            return Err(listing_invalid(
                trace_id,
                "https:// image_ref host does not match pinned community_blossom_origin",
            ));
        }
        let expected_prefix = format!("https://{pinned_host}/blossom/");
        let Some(hex_hash) = raw_ref.strip_prefix(&expected_prefix) else {
            return Err(listing_invalid(
                trace_id,
                "https:// image_ref must match https://<pinned-host>/blossom/<64-lower-hex>",
            ));
        };
        if !is_canonical_hex64(hex_hash) {
            return Err(listing_invalid(
                trace_id,
                "https:// image_ref path hash must be canonical 64-char lowercase hex",
            ));
        }
        return Ok(raw_ref.to_string());
    }

    Err(listing_invalid(
        trace_id,
        "kind:30402 image_ref must use blossom://<64hex> or pinned community https:// origin",
    ))
}

/// Shared zero-I/O validator for NIP-99 `kind: 30402` Community Market Listings invoked identically
/// by `crates/app-runtime` (pre-sign) and `services/relay-server` (ingest) (`SEC-FT2-02`,
/// `SEC-FT2-04`, `SEC-FT2-05`, `NEG-05`).
pub fn validate_market_listing_30402(
    event: &NostrEventEnvelope,
    community_blossom_origin: Option<&str>,
    trace_id: &str,
) -> Result<ListingType, DomainError> {
    if event.kind != 30402 {
        return Err(listing_invalid(trace_id, "expected kind:30402 market listing"));
    }

    // 1. Strict NIP-70 `["-"]`: exact count == 1 AND exact tag array length == 1 (`SEC-FT2-02`)
    let dash_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("-"))
        .collect();
    if dash_tags.len() != 1 || dash_tags[0].len() != 1 {
        return Err(DomainError::new(
            ErrorCode::RelayScopeLeakBlocked,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("kind:30402 requires exactly one NIP-70 ['-'] tag of length 1"));
    }

    // 2. Tightened Zero-GPS (`NEG-05`) & HTML/BiDi hygiene across ALL kind:30402 events
    if contains_gps_pattern(&event.content.to_ascii_lowercase()) {
        return Err(DomainError::new(
            ErrorCode::ZeroGpsViolation,
            "core-protocol-engine::commerce",
            trace_id,
        )
        .with_detail("GPS coordinate or map URL forbidden in kind:30402 content"));
    }
    if event.content.chars().count() > MARKET_LISTING_MAX_DESC_CHARS {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 content exceeds 500 characters",
        ));
    }
    validate_listing_plain_text(&event.content, true, trace_id)?;

    let mut image_tag_count = 0usize;
    for tag in &event.tags {
        let Some(key) = tag.first().map(String::as_str) else {
            return Err(listing_invalid(trace_id, "empty tag array in kind:30402"));
        };
        if key == "g" {
            return Err(DomainError::new(
                ErrorCode::ZeroGpsViolation,
                "core-protocol-engine::commerce",
                trace_id,
            )
            .with_detail("geohash g-tag of any length forbidden on kind:30402"));
        }
        if key == "location" {
            for val in tag.iter().skip(1) {
                let lower = val.to_ascii_lowercase();
                if contains_gps_pattern(&lower)
                    || lower.contains("geo:")
                    || lower.contains("maps.google.com")
                    || lower.contains("openstreetmap.org")
                {
                    return Err(DomainError::new(
                        ErrorCode::ZeroGpsViolation,
                        "core-protocol-engine::commerce",
                        trace_id,
                    )
                    .with_detail("coordinate or map URL forbidden in kind:30402 location tag"));
                }
                validate_listing_plain_text(val, false, trace_id)?;
            }
            continue;
        }
        if key == "image" {
            image_tag_count += 1;
            if image_tag_count > 1 || tag.len() != 2 {
                return Err(listing_invalid(
                    trace_id,
                    "kind:30402 allows at most one ['image', ref] tag",
                ));
            }
            let _ = validate_market_listing_image_ref(&tag[1], community_blossom_origin, trace_id)?;
            continue;
        }
        let allow_newline = key == "summary";
        for val in tag.iter().skip(1) {
            validate_listing_plain_text(val, allow_newline, trace_id)?;
        }
    }

    // 3. Required single `["listing_type", "member_p2p" | "verified_merchant_discount"]`
    let listing_type_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("listing_type"))
        .collect();
    if listing_type_tags.len() != 1 || listing_type_tags[0].len() != 2 {
        return Err(listing_invalid(
            trace_id,
            "kind:30402 requires exactly one ['listing_type', type] tag",
        ));
    }
    let listing_type = match listing_type_tags[0][1].as_str() {
        "member_p2p" => ListingType::MemberP2p,
        "verified_merchant_discount" => ListingType::VerifiedMerchantDiscount,
        _ => {
            return Err(listing_invalid(
                trace_id,
                "unknown kind:30402 listing_type value",
            ));
        }
    };

    // 4. Single `["d", slug]` tag check (required for `member_p2p`, optional 0..=1 for minimal
    // `verified_merchant_discount` preserving `NEG-08` compatibility)
    let d_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("d"))
        .collect();
    if d_tags.len() > 1 {
        return Err(listing_invalid(
            trace_id,
            "duplicate 'd' tags forbidden on kind:30402",
        ));
    }
    if let Some(d_tag) = d_tags.first() {
        if d_tag.len() != 2 {
            return Err(listing_invalid(
                trace_id,
                "kind:30402 'd' tag must have exact form ['d', slug]",
            ));
        }
        validate_market_listing_d_slug(&d_tag[1], trace_id)?;
    } else if listing_type == ListingType::MemberP2p {
        return Err(listing_invalid(
            trace_id,
            "member_p2p kind:30402 requires exactly one ['d', slug] tag",
        ));
    }

    if listing_type == ListingType::VerifiedMerchantDiscount {
        return Ok(ListingType::VerifiedMerchantDiscount);
    }

    // 5. Full catalog schema strictly enforced for `listing_type == "member_p2p"`
    let title_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("title"))
        .collect();
    if title_tags.len() != 1 || title_tags[0].len() != 2 {
        return Err(listing_invalid(
            trace_id,
            "member_p2p listing requires exactly one ['title', title] tag",
        ));
    }
    let title = &title_tags[0][1];
    let title_trimmed = title.trim();
    if title_trimmed.is_empty()
        || title.chars().count() > MARKET_LISTING_MAX_TITLE_CHARS
        || title_trimmed.chars().count() > MARKET_LISTING_MAX_TITLE_CHARS
    {
        return Err(listing_invalid(
            trace_id,
            "member_p2p title must be 1..=80 Unicode scalar chars",
        ));
    }

    let summary_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("summary"))
        .collect();
    if summary_tags.len() != 1 || summary_tags[0].len() != 2 {
        return Err(listing_invalid(
            trace_id,
            "member_p2p listing requires exactly one ['summary', description] tag",
        ));
    }
    if summary_tags[0][1].chars().count() > MARKET_LISTING_MAX_DESC_CHARS {
        return Err(listing_invalid(
            trace_id,
            "member_p2p summary exceeds 500 Unicode scalar chars",
        ));
    }

    let price_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("price"))
        .collect();
    if price_tags.len() != 1 || price_tags[0].len() != 3 {
        return Err(listing_invalid(
            trace_id,
            "member_p2p listing requires exactly one ['price', amount, currency] tag",
        ));
    }
    let price_amount_str = &price_tags[0][1];
    let price_currency = &price_tags[0][2];
    if !is_valid_price_amount_str(price_amount_str) || !is_valid_listing_currency(price_currency) {
        return Err(listing_invalid(
            trace_id,
            "member_p2p price amount or 3-letter uppercase currency invalid",
        ));
    }

    let sats_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("sats"))
        .collect();
    if sats_tags.len() != 1 || sats_tags[0].len() != 2 {
        return Err(listing_invalid(
            trace_id,
            "member_p2p listing requires exactly one ['sats', u64] tag",
        ));
    }
    let sats_str = &sats_tags[0][1];
    let sats_val: u64 = sats_str
        .parse::<u64>()
        .map_err(|_| listing_invalid(trace_id, "member_p2p sats tag must be valid integer"))?;
    if sats_val == 0
        || sats_val > MARKET_LISTING_MAX_SATS
        || sats_val.to_string() != *sats_str
    {
        return Err(listing_invalid(
            trace_id,
            "member_p2p sats must be canonical integer in 1..=100_000_000",
        ));
    }
    if price_currency == "SAT" && price_amount_str != sats_str {
        return Err(listing_invalid(
            trace_id,
            "member_p2p price amount must equal sats when currency is SAT",
        ));
    }

    // Optional `["t", category]` (0..=1, strict 6-item allowlist)
    let category_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("t"))
        .collect();
    if category_tags.len() > 1 {
        return Err(listing_invalid(
            trace_id,
            "member_p2p listing allows at most one ['t', category] tag",
        ));
    }
    if let Some(cat_tag) = category_tags.first() {
        if cat_tag.len() != 2 || !MARKET_LISTING_CATEGORIES.contains(&cat_tag[1].as_str()) {
            return Err(listing_invalid(
                trace_id,
                "member_p2p category must be in strict 6-item allowlist",
            ));
        }
    }

    // Optional `["discount", label]` (0..=1, 1..=28 chars, anti-impersonation reserved keywords)
    let discount_tags: Vec<&Vec<String>> = event
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("discount"))
        .collect();
    if discount_tags.len() > 1 {
        return Err(listing_invalid(
            trace_id,
            "member_p2p listing allows at most one ['discount', label] tag",
        ));
    }
    if let Some(disc_tag) = discount_tags.first() {
        if disc_tag.len() != 2 {
            return Err(listing_invalid(
                trace_id,
                "member_p2p discount tag must have exact form ['discount', label]",
            ));
        }
        let disc = &disc_tag[1];
        let disc_trimmed = disc.trim();
        if disc_trimmed.is_empty()
            || disc.chars().count() > MARKET_LISTING_MAX_DISCOUNT_CHARS
            || disc_trimmed.chars().count() > MARKET_LISTING_MAX_DISCOUNT_CHARS
        {
            return Err(listing_invalid(
                trace_id,
                "member_p2p discount label must be 1..=28 Unicode scalar chars",
            ));
        }
        let disc_lower = disc.to_lowercase();
        if RESERVED_DISCOUNT_TRUST_KEYWORDS
            .iter()
            .any(|kw| disc_lower.contains(kw))
        {
            return Err(listing_invalid(
                trace_id,
                "member_p2p discount label cannot contain reserved trust/governance keywords",
            ));
        }
    }

    Ok(ListingType::MemberP2p)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod market_listing_30402_tests {
    use super::*;

    fn valid_p2p_event() -> NostrEventEnvelope {
        NostrEventEnvelope {
            id: "a".repeat(64),
            pubkey: "b".repeat(64),
            created_at: 1_700_000_120,
            kind: 30402,
            tags: vec![
                vec!["-".to_string()],
                vec!["d".to_string(), "lst_a1b2c3d4e5f60718".to_string()],
                vec!["listing_type".to_string(), "member_p2p".to_string()],
                vec!["title".to_string(), "Fresh Hass Avocados (6 pcs)".to_string()],
                vec![
                    "summary".to_string(),
                    "Picked this morning at Kimbo Stall #4.\nInstant sats accepted.".to_string(),
                ],
                vec!["price".to_string(), "300".to_string(), "KES".to_string()],
                vec!["sats".to_string(), "3000".to_string()],
                vec!["t".to_string(), "Food & Groceries".to_string()],
                vec!["discount".to_string(), "-10% Sats Deal".to_string()],
                vec!["image".to_string(), format!("blossom://{}", "4".repeat(64))],
            ],
            content: "Picked this morning at Kimbo Stall #4.\nInstant sats accepted.".to_string(),
            sig: "c".repeat(128),
        }
    }

    #[test]
    fn valid_member_p2p_and_minimal_verified_merchant_discount_pass() {
        let ev = valid_p2p_event();
        assert_eq!(
            validate_market_listing_30402(&ev, Some("https://media.kimbo.example"), "t-ok")
                .unwrap(),
            ListingType::MemberP2p
        );

        // Pinned HTTPS image ref passes when origin matches
        let mut ev_https = valid_p2p_event();
        ev_https.tags.pop();
        ev_https.tags.push(vec![
            "image".to_string(),
            format!("https://media.kimbo.example/blossom/{}", "f".repeat(64)),
        ]);
        assert_eq!(
            validate_market_listing_30402(&ev_https, Some("https://media.kimbo.example"), "t-https")
                .unwrap(),
            ListingType::MemberP2p
        );

        // Minimal verified_merchant_discount fixture (NEG-08 compatibility) passes
        let vmd = NostrEventEnvelope {
            id: "d".repeat(64),
            pubkey: "e".repeat(64),
            created_at: 1_700_000_120,
            kind: 30402,
            tags: vec![
                vec!["-".to_string()],
                vec![
                    "listing_type".to_string(),
                    "verified_merchant_discount".to_string(),
                ],
                vec!["expiration".to_string(), "1700086520".to_string()],
                vec![
                    "payout_target".to_string(),
                    "https://shop.example/lnurlp/owner".to_string(),
                ],
            ],
            content: "15% off chapati".to_string(),
            sig: "c".repeat(128),
        };
        assert_eq!(
            validate_market_listing_30402(&vmd, None, "t-vmd").unwrap(),
            ListingType::VerifiedMerchantDiscount
        );
    }

    #[test]
    fn nip70_dash_tag_count_and_length_strictly_enforced() {
        let mut missing = valid_p2p_event();
        missing.tags.remove(0);
        assert_eq!(
            validate_market_listing_30402(&missing, None, "t-nodash")
                .unwrap_err()
                .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        let mut junk = valid_p2p_event();
        junk.tags[0] = vec!["-".to_string(), "junk".to_string()];
        assert_eq!(
            validate_market_listing_30402(&junk, None, "t-junk")
                .unwrap_err()
                .code,
            ErrorCode::RelayScopeLeakBlocked
        );

        let mut dup = valid_p2p_event();
        dup.tags.push(vec!["-".to_string()]);
        assert_eq!(
            validate_market_listing_30402(&dup, None, "t-dup")
                .unwrap_err()
                .code,
            ErrorCode::RelayScopeLeakBlocked
        );
    }

    #[test]
    fn zero_gps_bidi_html_image_pinning_and_anti_impersonation_fail_closed() {
        // Coarse 3-char geohash rejected
        let mut ev_g = valid_p2p_event();
        ev_g.tags.push(vec!["g".to_string(), "kzf".to_string()]);
        assert_eq!(
            validate_market_listing_30402(&ev_g, None, "t-g").unwrap_err().code,
            ErrorCode::ZeroGpsViolation
        );

        // Location with GPS or maps URL rejected
        let mut ev_loc = valid_p2p_event();
        ev_loc
            .tags
            .push(vec!["location".to_string(), "geo:-1.2921,36.8219".to_string()]);
        assert_eq!(
            validate_market_listing_30402(&ev_loc, None, "t-loc").unwrap_err().code,
            ErrorCode::ZeroGpsViolation
        );

        // BiDi & invisible chars U+202E, U+061C, U+2060, U+00AD rejected
        for ch in ['\u{202E}', '\u{061C}', '\u{2060}', '\u{00AD}', '\u{2066}', '\u{200B}'] {
            let mut ev_bidi = valid_p2p_event();
            ev_bidi.tags[3][1] = format!("Fresh{ch}Avocados");
            assert_eq!(
                validate_market_listing_30402(&ev_bidi, None, "t-bidi")
                    .unwrap_err()
                    .code,
                ErrorCode::MarketplaceListingTypeInvalid
            );
        }

        // HTML / script / angle brackets rejected
        let mut ev_html = valid_p2p_event();
        ev_html.content = "<b>Promo</b>".to_string();
        assert_eq!(
            validate_market_listing_30402(&ev_html, None, "t-html")
                .unwrap_err()
                .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );

        // Image ref pinning: fail closed on None origin, external host, non-/blossom path, data:, javascript:
        let valid_https = format!("https://media.kimbo.example/blossom/{}", "a".repeat(64));
        assert_eq!(
            validate_market_listing_image_ref(&valid_https, None, "t-nopin")
                .unwrap_err()
                .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );
        for bad_img in [
            format!("https://evil.example/blossom/{}", "a".repeat(64)),
            format!("https://media.kimbo.example/other/{}", "a".repeat(64)),
            format!("https://media.kimbo.example/blossom/{}?track=1", "a".repeat(64)),
            "data:image/png;base64,iVBORw0KGgo=".to_string(),
            "javascript:alert(1)".to_string(),
            "blossom://nothex".to_string(),
        ] {
            assert_eq!(
                validate_market_listing_image_ref(
                    &bad_img,
                    Some("https://media.kimbo.example"),
                    "t-badimg"
                )
                .unwrap_err()
                .code,
                ErrorCode::MarketplaceListingTypeInvalid,
                "expected reject for {bad_img}"
            );
        }

        // member_p2p discount anti-impersonation reserved keywords
        for bad_disc in [
            "Verified Deal",
            "OFFICIAL Promo",
            "Steward Pick",
            "Admin Special",
            "Moderator Fav",
        ] {
            let mut ev_d = valid_p2p_event();
            ev_d.tags[8][1] = bad_disc.to_string();
            assert_eq!(
                validate_market_listing_30402(&ev_d, None, "t-imp")
                    .unwrap_err()
                    .code,
                ErrorCode::MarketplaceListingTypeInvalid,
                "expected reject for {bad_disc}"
            );
        }

        // SAT currency requires price amount == sats
        let mut ev_sat = valid_p2p_event();
        ev_sat.tags[5] = vec!["price".to_string(), "2500".to_string(), "SAT".to_string()];
        ev_sat.tags[6] = vec!["sats".to_string(), "3000".to_string()];
        assert_eq!(
            validate_market_listing_30402(&ev_sat, None, "t-sat-mismatch")
                .unwrap_err()
                .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );

        // Duplicate d-tag rejected
        let mut ev_dup_d = valid_p2p_event();
        ev_dup_d
            .tags
            .push(vec!["d".to_string(), "lst_second".to_string()]);
        assert_eq!(
            validate_market_listing_30402(&ev_dup_d, None, "t-dupd")
                .unwrap_err()
                .code,
            ErrorCode::MarketplaceListingTypeInvalid
        );
    }
}
