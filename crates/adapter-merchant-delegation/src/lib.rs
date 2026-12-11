//! Tier-1 Merchant Staff Delegation Adapter (`crates/adapter-merchant-delegation`, `BC-03`, Decision A1, `NEG-06`, `NEG-08`).
//!
//! Implements [`core_ports::MerchantDelegationPort`] with zero I/O (`DAG-01`), 128-bit CSPRNG
//! `EntropyPort`-backed single-use pairing codes (`pair_<32hex>`) and delegation tokens (`del_<32hex>`)
//! verified in constant time (`subtle::ConstantTimeEq`), `INT-04` 5-attempt/900s redemption rate limiting,
//! bounded active pairing capacity, strict role separation (`ShopManager` vs receive-only `CashierPos`
//! with `0` Shop Treasury spend key exposure), instant `NEG-08` revocation with atomic
//! `auto_pause_offers`, redacted `Debug`, and poisoned-lock-safe zeroizing session wipe (`DAG-05`).

use core_ports::{EntropyPort, MerchantDelegationPort};
use core_protocol_engine::commerce::check_merchant_staff_operation;
use core_types::{
    CommunityRole, DomainError, ErrorCode, MERCHANT_POS_PAIRING_TTL_SECONDS,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub use core_protocol_engine::commerce::MerchantOperation;

const MODULE_BOUNDARY: &str = "adapter-merchant-delegation";

/// Canonical single-use pairing code TTL (`MERCHANT_POS_PAIRING_TTL_SECONDS = 300s` per Decision A1 / `NEG-06`).
pub const PAIRING_CODE_TTL_SECONDS: i64 = MERCHANT_POS_PAIRING_TTL_SECONDS as i64;

/// Bounded maximum active/retained pairing records (`SEC-P4S4-01` / `CR-P4S4-02`).
pub const MAX_PAIRING_RECORDS: usize = 256;

/// `INT-04` maximum failed pairing-code redemption attempts within `FAILED_CLAIM_WINDOW_SECONDS` (`SEC-P4S4-06`).
pub const MAX_FAILED_CLAIMS_PER_WINDOW: usize = 5;

/// `INT-04` rolling rate-limit window for failed pairing-code redemptions (`15 min = 900s`, `SEC-P4S4-06`).
pub const FAILED_CLAIM_WINDOW_SECONDS: i64 = 900;

struct PairingRecord {
    code_sha256: Zeroizing<[u8; 32]>,
    shop_pubkey: String,
    role: CommunityRole,
    issued_at_unix: i64,
    expires_at_unix: i64,
    claimed: bool,
}

/// Active or revoked staff delegation record scoped strictly to `(shop_pubkey, staff_pubkey)`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ActiveDelegationSnapshot {
    pub role: CommunityRole,
    pub active: bool,
    pub issued_at_unix: i64,
}

struct ActiveDelegation {
    role: CommunityRole,
    active: bool,
    issued_at_unix: i64,
    token_sha256: Zeroizing<[u8; 32]>,
}

#[derive(Default)]
struct DelegationState {
    pairings: Vec<PairingRecord>,
    delegations: BTreeMap<(String, String), ActiveDelegation>,
    active_offers: BTreeMap<(String, String), usize>,
    failed_claim_timestamps: Vec<i64>,
}

/// Tier-1 Decision A1 Merchant Staff Delegation Adapter (`BC-03`, `NEG-06`, `NEG-08`).
pub struct MerchantDelegationAdapter {
    entropy: Arc<dyn EntropyPort>,
    state: Mutex<DelegationState>,
}

impl fmt::Debug for MerchantDelegationAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (pairing_count, delegation_count, active_offer_slots) = self
            .state
            .lock()
            .map(|g| (g.pairings.len(), g.delegations.len(), g.active_offers.len()))
            .unwrap_or((0, 0, 0));
        f.debug_struct("MerchantDelegationAdapter")
            .field("pairing_count", &pairing_count)
            .field("delegation_count", &delegation_count)
            .field("active_offer_slots", &active_offer_slots)
            .field("secrets", &"<REDACTED_MERCHANT_DELEGATION>")
            .finish()
    }
}

impl Drop for MerchantDelegationAdapter {
    fn drop(&mut self) {
        self.wipe_session_state();
    }
}

impl MerchantDelegationAdapter {
    #[must_use]
    pub fn new(entropy: Arc<dyn EntropyPort>) -> Self {
        Self {
            entropy,
            state: Mutex::new(DelegationState::default()),
        }
    }

    /// Claims a single-use staff pairing code while enforcing `caller_pubkey` ownership:
    /// `caller_pubkey` must match either the issuing `shop_pubkey` OR the claiming `staff_pubkey`,
    /// failing closed with `ErrorCode::RelayMembershipDenied` WITHOUT burning the pairing record (`SEC-P4S4-02`).
    pub fn claim_staff_pairing_checked(
        &self,
        pairing_code: &str,
        staff_pubkey: &str,
        caller_pubkey: &str,
        now_unix: i64,
    ) -> Result<String, DomainError> {
        validate_hex64(
            caller_pubkey,
            "caller_pubkey must be canonical 64-char lowercase hex",
            "merchant-claim",
        )?;
        self.claim_staff_pairing_inner(pairing_code, staff_pubkey, Some(caller_pubkey), now_unix)
    }

    /// Registers an active discount offer authored by delegated `staff_pubkey` for `shop_pubkey`,
    /// strictly verifying active `ShopManager` authority (`CashierPos` and revoked staff fail closed).
    pub fn register_staff_offer(
        &self,
        shop_pubkey: &str,
        staff_pubkey: &str,
    ) -> Result<usize, DomainError> {
        validate_hex64(shop_pubkey, "shop_pubkey must be canonical 64-char lowercase hex", "merchant-offer")?;
        validate_hex64(staff_pubkey, "staff_pubkey must be canonical 64-char lowercase hex", "merchant-offer")?;

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                "merchant-offer",
            )
        })?;

        let key = (shop_pubkey.to_string(), staff_pubkey.to_string());
        let (role, active) = match guard.delegations.get(&key) {
            Some(del) => (del.role, del.active),
            None => {
                return Err(DomainError::new(
                    ErrorCode::MerchantDelegationRevoked,
                    MODULE_BOUNDARY,
                    "merchant-offer",
                )
                .with_detail("no active staff delegation found for shop/staff pair"));
            }
        };

        check_merchant_staff_operation(role, active, MerchantOperation::PublishDiscount, "merchant-offer")?;

        let entry = guard.active_offers.entry(key).or_insert(0);
        let next = entry.checked_add(1).ok_or_else(|| {
            DomainError::new(
                ErrorCode::RelayRateLimited,
                MODULE_BOUNDARY,
                "merchant-offer",
            )
            .with_detail("active offer counter overflow")
        })?;
        *entry = next;
        Ok(next)
    }

    /// Returns the number of currently active offers tracked for `(shop_pubkey, staff_pubkey)`.
    #[must_use]
    pub fn active_staff_offer_count(&self, shop_pubkey: &str, staff_pubkey: &str) -> usize {
        self.state
            .lock()
            .ok()
            .and_then(|g| {
                g.active_offers
                    .get(&(shop_pubkey.to_string(), staff_pubkey.to_string()))
                    .copied()
            })
            .unwrap_or(0)
    }

    /// Returns a read-only snapshot of `(shop_pubkey, staff_pubkey)` delegation status if known.
    #[must_use]
    pub fn delegation_snapshot(
        &self,
        shop_pubkey: &str,
        staff_pubkey: &str,
    ) -> Option<ActiveDelegationSnapshot> {
        self.state.lock().ok().and_then(|g| {
            g.delegations
                .get(&(shop_pubkey.to_string(), staff_pubkey.to_string()))
                .map(|d| ActiveDelegationSnapshot {
                    role: d.role,
                    active: d.active,
                    issued_at_unix: d.issued_at_unix,
                })
        })
    }

    /// Enforces Decision A1 POS/staff operation authorization (`NEG-06` & `NEG-08`).
    ///
    /// - `CommunityRole::VerifiedMerchant` (shop owner) delegates directly to
    ///   `check_merchant_staff_operation(VerifiedMerchant, true, op, trace_id)`.
    /// - `CommunityRole::ShopManager` and `CommunityRole::CashierPos` MUST have an active
    ///   delegation matching `(shop_pubkey, staff_pubkey)` and exact `actor_role`, failing closed
    ///   immediately after revocation (`MerchantDelegationRevoked`).
    /// - Any non-merchant role fails closed with `ErrorCode::RelayMembershipDenied`.
    pub fn authorize_pos_operation(
        &self,
        shop_pubkey: &str,
        actor_role: CommunityRole,
        staff_pubkey_opt: Option<&str>,
        op: MerchantOperation,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        validate_hex64(
            shop_pubkey,
            "shop_pubkey must be canonical 64-char lowercase hex",
            trace_id,
        )?;

        if actor_role == CommunityRole::VerifiedMerchant {
            return check_merchant_staff_operation(
                CommunityRole::VerifiedMerchant,
                true,
                op,
                trace_id,
            );
        }

        if !actor_role.is_merchant_staff() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("actor role is not authorized for merchant POS operations"));
        }

        let delegation_active = match staff_pubkey_opt {
            Some(staff_pk) if is_canonical_hex64(staff_pk) => {
                let guard = self.state.lock().map_err(|_| {
                    DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                })?;
                guard
                    .delegations
                    .get(&(shop_pubkey.to_string(), staff_pk.to_string()))
                    .is_some_and(|d| d.active && d.role == actor_role)
            }
            _ => false,
        };

        check_merchant_staff_operation(actor_role, delegation_active, op, trace_id)
    }

    /// Zeroizes and clears all pairing hashes, delegation token hashes, pubkeys, offer counts,
    /// and rate-limit history (poisoned-lock safe).
    pub fn wipe_session_state(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        for rec in &mut guard.pairings {
            rec.code_sha256.zeroize();
            rec.shop_pubkey.zeroize();
            rec.issued_at_unix.zeroize();
            rec.expires_at_unix.zeroize();
            rec.claimed.zeroize();
        }
        guard.pairings.clear();

        for ((mut shop_pk, mut staff_pk), mut del) in std::mem::take(&mut guard.delegations) {
            shop_pk.zeroize();
            staff_pk.zeroize();
            del.token_sha256.zeroize();
            del.active.zeroize();
            del.issued_at_unix.zeroize();
        }

        for ((mut shop_pk, mut staff_pk), mut count) in std::mem::take(&mut guard.active_offers) {
            shop_pk.zeroize();
            staff_pk.zeroize();
            count.zeroize();
        }

        for ts in &mut guard.failed_claim_timestamps {
            ts.zeroize();
        }
        guard.failed_claim_timestamps.clear();
    }

    fn claim_staff_pairing_inner(
        &self,
        pairing_code: &str,
        staff_pubkey: &str,
        caller_pubkey: Option<&str>,
        now_unix: i64,
    ) -> Result<String, DomainError> {
        if now_unix <= 0 {
            return Err(DomainError::new(
                ErrorCode::MerchantPairingCodeExpired,
                MODULE_BOUNDARY,
                "merchant-claim",
            )
            .with_detail("claim timestamp must be > 0"));
        }
        validate_hex64(
            staff_pubkey,
            "staff_pubkey must be canonical 64-char lowercase hex",
            "merchant-claim",
        )?;

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                "merchant-claim",
            )
        })?;

        // INT-04 rate limit (`SEC-P4S4-06`): retain all failed timestamps within the 900s window
        // (including future timestamps on backward clock drift) and fail closed BEFORE scanning!
        let window_start = now_unix.saturating_sub(FAILED_CLAIM_WINDOW_SECONDS);
        guard
            .failed_claim_timestamps
            .retain(|&ts| ts >= window_start);
        if guard.failed_claim_timestamps.len() >= MAX_FAILED_CLAIMS_PER_WINDOW {
            return Err(DomainError::new(
                ErrorCode::RelayRateLimited,
                MODULE_BOUNDARY,
                "merchant-claim",
            )
            .with_detail("merchant pairing claim rate limit exceeded (5 attempts / 900s)"));
        }

        if pairing_code.trim().is_empty() {
            guard.failed_claim_timestamps.push(now_unix);
            return Err(DomainError::new(
                ErrorCode::MerchantPairingCodeExpired,
                MODULE_BOUNDARY,
                "merchant-claim",
            )
            .with_detail("empty merchant staff pairing code"));
        }

        let candidate_hash = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(
            pairing_code.as_bytes(),
        )));

        // Full constant-time scan over all pairing records (zero early exit on hash match).
        let mut matched_idx: Option<usize> = None;
        for (idx, rec) in guard.pairings.iter().enumerate() {
            if bool::from(rec.code_sha256.ct_eq(candidate_hash.as_slice())) {
                matched_idx = Some(idx);
            }
        }

        let Some(idx) = matched_idx else {
            guard.failed_claim_timestamps.push(now_unix);
            return Err(DomainError::new(
                ErrorCode::MerchantPairingCodeExpired,
                MODULE_BOUNDARY,
                "merchant-claim",
            )
            .with_detail("unknown or expired merchant staff pairing code"));
        };

        let (role, issued_at_unix, expires_at_unix, already_claimed) = {
            let rec = &guard.pairings[idx];
            (
                rec.role,
                rec.issued_at_unix,
                rec.expires_at_unix,
                rec.claimed,
            )
        };

        if already_claimed {
            guard.failed_claim_timestamps.push(now_unix);
            return Err(DomainError::new(
                ErrorCode::MerchantPairingCodeReplayed,
                MODULE_BOUNDARY,
                "merchant-claim",
            )
            .with_detail("single-use merchant staff pairing code already claimed"));
        }

        // Enforce `issued_at <= now_unix <= issued_at + PAIRING_CODE_TTL_SECONDS` (reject backward drift & expiry).
        if now_unix < issued_at_unix || now_unix > expires_at_unix {
            guard.failed_claim_timestamps.push(now_unix);
            return Err(DomainError::new(
                ErrorCode::MerchantPairingCodeExpired,
                MODULE_BOUNDARY,
                "merchant-claim",
            )
            .with_detail("merchant staff pairing code expired or invalid clock drift"));
        }

        // Enforce caller ownership BEFORE marking the pairing record claimed (`SEC-P4S4-02`).
        if let Some(caller_pk) = caller_pubkey {
            if caller_pk != guard.pairings[idx].shop_pubkey && caller_pk != staff_pubkey {
                guard.failed_claim_timestamps.push(now_unix);
                return Err(DomainError::new(
                    ErrorCode::RelayMembershipDenied,
                    MODULE_BOUNDARY,
                    "merchant-claim",
                )
                .with_detail("caller vault pubkey cannot claim staff pairing for another member"));
            }
        }

        let shop_pubkey = guard.pairings[idx].shop_pubkey.clone();

        // Generate 128-bit CSPRNG delegation token (`SEC-P4S4-01`, `SEC-P4S4-08`).
        let mut raw_token = Zeroizing::new([0u8; 16]);
        self.entropy.fill_bytes(raw_token.as_mut_slice());
        let token_hex = Zeroizing::new(hex::encode(raw_token.as_slice()));
        let token = format!("del_{}", token_hex.as_str());
        let token_sha256 = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(token.as_bytes())));

        guard.pairings[idx].claimed = true;
        if let Some(mut old) = guard.delegations.insert(
            (shop_pubkey, staff_pubkey.to_string()),
            ActiveDelegation {
                role,
                active: true,
                issued_at_unix: now_unix,
                token_sha256,
            },
        ) {
            old.token_sha256.zeroize();
            old.active.zeroize();
            old.issued_at_unix.zeroize();
        }

        Ok(token)
    }
}

impl MerchantDelegationPort for MerchantDelegationAdapter {
    fn issue_staff_pairing(
        &self,
        shop_pubkey: &str,
        role: CommunityRole,
        now_unix: i64,
    ) -> Result<String, DomainError> {
        if now_unix <= 0 {
            return Err(DomainError::new(
                ErrorCode::MerchantPairingCodeExpired,
                MODULE_BOUNDARY,
                "merchant-issue",
            )
            .with_detail("pairing timestamp must be > 0"));
        }
        validate_hex64(
            shop_pubkey,
            "shop_pubkey must be canonical 64-char lowercase hex",
            "merchant-issue",
        )?;
        if !role.is_merchant_staff() {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                MODULE_BOUNDARY,
                "merchant-issue",
            )
            .with_detail("only shop_manager or cashier_pos roles may be issued staff pairings"));
        }

        let expires_at_unix = now_unix.checked_add(PAIRING_CODE_TTL_SECONDS).ok_or_else(|| {
            DomainError::new(
                ErrorCode::MerchantPairingCodeExpired,
                MODULE_BOUNDARY,
                "merchant-issue",
            )
            .with_detail("clock overflow computing pairing code expiry")
        })?;

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                "merchant-issue",
            )
        })?;

        // Prune expired unclaimed pairings while zeroizing dropped records (`SEC-P4S4-08`).
        guard.pairings.retain_mut(|r| {
            let expired_unclaimed = !r.claimed && now_unix > r.expires_at_unix;
            if expired_unclaimed {
                r.code_sha256.zeroize();
                r.shop_pubkey.zeroize();
                r.issued_at_unix.zeroize();
                r.expires_at_unix.zeroize();
                r.claimed.zeroize();
            }
            !expired_unclaimed
        });

        if guard.pairings.len() >= MAX_PAIRING_RECORDS {
            return Err(DomainError::new(
                ErrorCode::RelayRateLimited,
                MODULE_BOUNDARY,
                "merchant-issue",
            )
            .with_detail("maximum active pairing records reached"));
        }

        // Draw 128-bit CSPRNG pairing code via EntropyPort (`SEC-P4S4-01`, `SEC-P4S4-08`).
        let mut raw_bytes = Zeroizing::new([0u8; 16]);
        self.entropy.fill_bytes(raw_bytes.as_mut_slice());
        let code_hex = Zeroizing::new(hex::encode(raw_bytes.as_slice()));
        let code = format!("pair_{}", code_hex.as_str());
        let code_sha256 = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(code.as_bytes())));

        guard.pairings.push(PairingRecord {
            code_sha256,
            shop_pubkey: shop_pubkey.to_string(),
            role,
            issued_at_unix: now_unix,
            expires_at_unix,
            claimed: false,
        });

        Ok(code)
    }

    fn claim_staff_pairing(
        &self,
        pairing_code: &str,
        staff_pubkey: &str,
        now_unix: i64,
    ) -> Result<String, DomainError> {
        self.claim_staff_pairing_inner(pairing_code, staff_pubkey, None, now_unix)
    }

    fn revoke_staff_delegation(
        &self,
        shop_pubkey: &str,
        staff_pubkey: &str,
        auto_pause_offers: bool,
    ) -> Result<usize, DomainError> {
        validate_hex64(
            shop_pubkey,
            "shop_pubkey must be canonical 64-char lowercase hex",
            "merchant-revoke",
        )?;
        validate_hex64(
            staff_pubkey,
            "staff_pubkey must be canonical 64-char lowercase hex",
            "merchant-revoke",
        )?;

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                "merchant-revoke",
            )
        })?;

        let key = (shop_pubkey.to_string(), staff_pubkey.to_string());
        if let Some(del) = guard.delegations.get_mut(&key) {
            del.active = false;
            del.token_sha256.zeroize();
        }

        let paused_count = if auto_pause_offers {
            guard.active_offers.remove(&key).unwrap_or(0)
        } else {
            0
        };

        Ok(paused_count)
    }
}

/// Checks canonical 64-character lowercase hexadecimal public key encoding.
#[must_use]
pub fn is_canonical_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_hex64(s: &str, detail: &str, trace_id: &str) -> Result<(), DomainError> {
    if !is_canonical_hex64(s) {
        return Err(
            DomainError::new(ErrorCode::RelayMembershipDenied, MODULE_BOUNDARY, trace_id)
                .with_detail(detail),
        );
    }
    Ok(())
}
