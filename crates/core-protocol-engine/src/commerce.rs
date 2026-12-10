//! Wallet, Merchant Anti-Swap, Decision A1/A5, `SatsFiatCalculator` & L1 Address Guards
//! (`INT-04`, `FE-04`, `SEC-P2-004`, `SEC-EXP-05`, `NEG-03`, `NEG-06`, `NEG-08`, `NEG-09`, `NEG-11`).

use core_ports::ExchangeRateSnapshot;
use core_types::{
    BitcoinNetwork, CommunityRole, DomainError, ErrorCode, ListingType, NostrEventEnvelope,
    RateFreshnessBand, WalletBackupState, EXCHANGE_RATE_MAX_DIVERGENCE_BPS,
    EXCHANGE_RATE_STALE_SECONDS, EXCHANGE_RATE_SUPPRESS_SECONDS, L1_DUST_MIN_SATS,
    L1_EXIT_FEE_RATIO_WARN_BPS, MERCHANT_BROADCAST_MAX_PER_24H,
    MERCHANT_DISCOUNT_MAX_EXPIRY_SECONDS, MERCHANT_MAX_ACTIVE_DISCOUNTS,
    MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS, QUICK_ZAP_CAP_SATS,
};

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
