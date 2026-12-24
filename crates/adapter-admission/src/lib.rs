//! Tier-1 Community Admission, Invite-QR & Neighbor WoT Vouching Adapter
//! (`crates/adapter-admission`, `BC-02`, `INT-01`, `NEG-06`, `NEG-12`).
//!
//! Enforces:
//! - Zero I/O determinism (`DAG-01`), `Arc<dyn EntropyPort>` 128-bit CSPRNG `inv_<32hex>` invite codes
//!   stored strictly as zeroizing `SHA-256` digests verified in constant time (`subtle::ConstantTimeEq`).
//! - `INVITE_QR_TTL_SECONDS` (`3600s`), `ADMISSION_CLAIM_RATE_LIMIT_MAX` (`5`) / `900s`
//!   backward-clock-drift-safe sliding-window rate limit (`AdmissionRateLimited`).
//! - Uniform unauthenticated wire error (`AdmissionInviteInvalid`) preventing invite existence/expiry/revocation oracles.
//! - Single-use / bounded `max_uses` replay protection.
//! - Neighbor WoT Vouching (`1` -> `ProbationMember`, `2` -> `Neighbor`, max `3/30d`, `14d` newcomer
//!   cooldown, `30d` accountability pause).
//! - Redacted `Debug` (`<REDACTED_ADMISSION_ADAPTER>`) and poisoned-lock-safe zeroizing wipe on session lock & `Drop`.

use core_ports::{AdmissionPort, AdmissionResult, EntropyPort};
use core_protocol_engine::{
    handles_and_profiles::is_canonical_hex64, nip42::canonicalize_wss_relay_url,
};
use core_types::{
    CommunityRole, DomainError, ErrorCode, ADMISSION_CLAIM_RATE_LIMIT_MAX,
    ADMISSION_CLAIM_RATE_WINDOW_SECONDS, INVITE_QR_TTL_SECONDS, SECONDS_PER_DAY,
    WOT_ACCOUNTABILITY_PAUSE_DAYS, WOT_MAX_VOUCHES_PER_30D, WOT_NEWCOMER_COOLDOWN_DAYS,
    WOT_VOUCHES_FOR_NEIGHBOR_PROMOTION, WOT_VOUCHES_FOR_PROBATION,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const MODULE_BOUNDARY: &str = "adapter-admission";
const MAX_ACTIVE_INVITES: usize = 512;
const WOT_ROLLING_WINDOW_SECONDS: i64 = (30 * SECONDS_PER_DAY) as i64;
const WOT_NEWCOMER_COOLDOWN_SECONDS: i64 = (WOT_NEWCOMER_COOLDOWN_DAYS * SECONDS_PER_DAY) as i64;
const WOT_ACCOUNTABILITY_PAUSE_SECONDS: i64 =
    (WOT_ACCOUNTABILITY_PAUSE_DAYS * SECONDS_PER_DAY) as i64;

fn is_rfc2606_example_wss_host(canonical_wss: &str) -> bool {
    if canonical_wss
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return false;
    }
    let Some(rest) = canonical_wss.strip_prefix("wss://") else {
        return false;
    };
    let authority = match rest.find(['/', '?', '#']) {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host_raw = if let Some((h, p)) = authority.rsplit_once(':') {
        if p.parse::<u16>().is_err() {
            return false;
        }
        h
    } else {
        authority
    };
    let host = host_raw.trim_end_matches('.');
    if !host.ends_with(".example") || host.len() <= ".example".len() {
        return false;
    }
    if host.starts_with('.') || host.contains("..") {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
}

struct InviteRecord {
    code_sha256: Zeroizing<[u8; 32]>,
    relay_url: String,
    target_role: CommunityRole,
    issued_at_unix: i64,
    expires_at_unix: i64,
    max_uses: u32,
    uses: u32,
    revoked: bool,
    claimed_by: BTreeSet<String>,
}

struct MemberAdmissionState {
    role: CommunityRole,
    admitted_at_unix: i64,
    vouch_timestamps_30d: Vec<i64>,
    accountability_paused_until: Option<i64>,
}

struct CommunityMeta {
    steward_pubkeys: Vec<String>,
    auto_joined_channels: Vec<String>,
}

#[derive(Default)]
struct AdmissionState {
    invites: Vec<InviteRecord>,
    communities: BTreeMap<String, CommunityMeta>,
    /// Keyed by `(canonical_relay_url, pubkey_hex64)`.
    members: BTreeMap<(String, String), MemberAdmissionState>,
    /// Keyed by `(canonical_relay_url, target_pubkey_hex64)` -> set of distinct voucher pubkeys.
    received_vouches: BTreeMap<(String, String), BTreeSet<String>>,
    /// Per-claimant sliding-window failed invite claim timestamps (`5 / 900s`, backward-drift safe).
    failed_claims_by_actor: BTreeMap<String, Vec<i64>>,
}

/// Tier-1 Zero-I/O Community Admission & WoT Vouching Adapter (`BC-02`, `INT-01`).
pub struct AdmissionAdapter {
    entropy: Arc<dyn EntropyPort>,
    state: Mutex<AdmissionState>,
}

impl fmt::Debug for AdmissionAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (invite_count, member_count) = self
            .state
            .lock()
            .map(|g| (g.invites.len(), g.members.len()))
            .unwrap_or((0, 0));
        f.debug_struct("AdmissionAdapter")
            .field("invite_count", &invite_count)
            .field("member_count", &member_count)
            .field("secrets", &"<REDACTED_ADMISSION_ADAPTER>")
            .finish()
    }
}

impl Drop for AdmissionAdapter {
    fn drop(&mut self) {
        self.wipe_session_state();
    }
}

impl AdmissionAdapter {
    #[must_use]
    pub fn new(entropy: Arc<dyn EntropyPort>) -> Self {
        Self {
            entropy,
            state: Mutex::new(AdmissionState::default()),
        }
    }

    /// Configures steward pubkeys and auto-joined open channels for a community relay.
    pub fn register_community_metadata(
        &self,
        relay_url: &str,
        steward_pubkeys: Vec<String>,
        auto_joined_channels: Vec<String>,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let canonical = canonicalize_wss_relay_url(relay_url, trace_id)?;
        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
        })?;
        guard.communities.insert(
            canonical,
            CommunityMeta {
                steward_pubkeys,
                auto_joined_channels,
            },
        );
        Ok(())
    }

    /// Registers an existing admitted member (used for community bootstrap and WoT tests).
    pub fn register_member(
        &self,
        relay_url: &str,
        pubkey_hex64: &str,
        role: CommunityRole,
        admitted_at_unix: i64,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let canonical = canonicalize_wss_relay_url(relay_url, trace_id)?;
        if !is_canonical_hex64(pubkey_hex64) || admitted_at_unix <= 0 {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteInvalid,
                MODULE_BOUNDARY,
                trace_id,
            ));
        }
        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
        })?;
        guard.members.insert(
            (canonical, pubkey_hex64.to_string()),
            MemberAdmissionState {
                role,
                admitted_at_unix,
                vouch_timestamps_30d: Vec::new(),
                accountability_paused_until: None,
            },
        );
        Ok(())
    }

    /// Returns the admitted role for `(relay_url, pubkey_hex64)` if known.
    #[must_use]
    pub fn member_role(&self, relay_url: &str, pubkey_hex64: &str) -> Option<CommunityRole> {
        let canonical = canonicalize_wss_relay_url(relay_url, "adm-role").ok()?;
        self.state
            .lock()
            .ok()?
            .members
            .get(&(canonical, pubkey_hex64.to_string()))
            .map(|m| m.role)
    }

    /// Issues a new 128-bit CSPRNG `inv_<32hex>` invite code (`INVITE_QR_TTL_SECONDS = 3600s` default).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_invite_code(
        &self,
        relay_url: &str,
        issuer_pubkey: &str,
        target_role: CommunityRole,
        max_uses: u32,
        ttl_seconds: Option<u64>,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<String, DomainError> {
        let canonical = canonicalize_wss_relay_url(relay_url, trace_id)?;
        if !is_canonical_hex64(issuer_pubkey) || now_unix <= 0 || max_uses == 0 {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteInvalid,
                MODULE_BOUNDARY,
                trace_id,
            ));
        }
        let ttl = ttl_seconds.unwrap_or(INVITE_QR_TTL_SECONDS);
        let ttl_i64 = i64::try_from(ttl).map_err(|_| {
            DomainError::new(ErrorCode::AdmissionInviteInvalid, MODULE_BOUNDARY, trace_id)
        })?;
        let expires_at_unix = now_unix.checked_add(ttl_i64).ok_or_else(|| {
            DomainError::new(ErrorCode::AdmissionInviteInvalid, MODULE_BOUNDARY, trace_id)
        })?;

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
        })?;

        // CR-P4S5-07 / SEC-P4S5-CODE-05: Once the community roster for `canonical` contains members,
        // only admitted Steward/Owner members may issue new invite codes!
        let roster_has_members = guard.members.keys().any(|(r, _)| r == &canonical);
        if roster_has_members {
            let issuer_is_steward = guard
                .members
                .get(&(canonical.clone(), issuer_pubkey.to_string()))
                .is_some_and(|m| m.role.is_steward());
            if !issuer_is_steward {
                return Err(DomainError::new(
                    ErrorCode::RelayMembershipDenied,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("only Steward/Owner roster members may issue community invites"));
            }
        }

        // Prune expired unused/exhausted invites while zeroizing secrets
        guard.invites.retain_mut(|rec| {
            let expired = now_unix > rec.expires_at_unix && rec.uses == 0;
            if expired {
                rec.code_sha256.zeroize();
                rec.relay_url.zeroize();
            }
            !expired
        });

        if guard.invites.len() >= MAX_ACTIVE_INVITES {
            return Err(DomainError::new(
                ErrorCode::AdmissionRateLimited,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("maximum active invite records reached"));
        }

        let mut raw = Zeroizing::new([0u8; 16]);
        self.entropy.fill_bytes(raw.as_mut_slice());
        let code_hex = Zeroizing::new(hex::encode(raw.as_slice()));
        let code = format!("inv_{}", code_hex.as_str());
        let code_sha256 = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(code.as_bytes())));

        guard.invites.push(InviteRecord {
            code_sha256,
            relay_url: canonical,
            target_role,
            issued_at_unix: now_unix,
            expires_at_unix,
            max_uses,
            uses: 0,
            revoked: false,
            claimed_by: BTreeSet::new(),
        });

        Ok(code)
    }

    /// Registers a deterministic invite code strictly scoped to RFC 2606 `.example` hosts
    /// (offline test / seeded joinable community demo; `SEC-P4S5-CODE-05`).
    #[allow(clippy::too_many_arguments)]
    pub fn register_seeded_invite_code(
        &self,
        relay_url: &str,
        raw_code: &str,
        target_role: CommunityRole,
        max_uses: u32,
        issued_at_unix: i64,
        expires_at_unix: i64,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let canonical = canonicalize_wss_relay_url(relay_url, trace_id)?;
        if !is_rfc2606_example_wss_host(&canonical) {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("seeded invite codes are strictly restricted to RFC 2606 .example hosts"));
        }
        if raw_code.trim().is_empty() || max_uses == 0 || expires_at_unix < issued_at_unix {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteInvalid,
                MODULE_BOUNDARY,
                trace_id,
            ));
        }
        let code_sha256 = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(
            raw_code.trim().as_bytes(),
        )));
        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
        })?;
        if guard.invites.len() >= MAX_ACTIVE_INVITES {
            return Err(DomainError::new(
                ErrorCode::AdmissionRateLimited,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("maximum active invite records reached"));
        }
        guard.invites.push(InviteRecord {
            code_sha256,
            relay_url: canonical,
            target_role,
            issued_at_unix,
            expires_at_unix,
            max_uses,
            uses: 0,
            revoked: false,
            claimed_by: BTreeSet::new(),
        });
        Ok(())
    }

    /// Revokes an active invite code immediately (constant-time scan, zero wire oracle).
    pub fn revoke_invite_code(&self, raw_code: &str) -> bool {
        let candidate_hash = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(
            raw_code.trim().as_bytes(),
        )));
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        let mut found = false;
        for rec in &mut guard.invites {
            if bool::from(rec.code_sha256.ct_eq(candidate_hash.as_slice())) {
                rec.revoked = true;
                found = true;
            }
        }
        found
    }

    /// Triggers a `30-day` WoT accountability pause on `voucher_pubkey` (e.g., after a vouchee is banned).
    pub fn apply_voucher_accountability_pause(
        &self,
        relay_url: &str,
        voucher_pubkey: &str,
        now_unix: i64,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let canonical = canonicalize_wss_relay_url(relay_url, trace_id)?;
        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
        })?;
        if let Some(member) = guard.members.get_mut(&(canonical, voucher_pubkey.to_string())) {
            member.accountability_paused_until =
                Some(now_unix.saturating_add(WOT_ACCOUNTABILITY_PAUSE_SECONDS));
        }
        Ok(())
    }

    /// Poisoned-lock-safe zeroizing session wipe (`DAG-05`).
    pub fn wipe_session_state(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for rec in &mut guard.invites {
            rec.code_sha256.zeroize();
            rec.relay_url.zeroize();
            rec.issued_at_unix.zeroize();
            rec.expires_at_unix.zeroize();
            rec.uses.zeroize();
            rec.revoked.zeroize();
            rec.claimed_by.clear();
        }
        guard.invites.clear();

        for ((mut r, mut pk), mut m) in std::mem::take(&mut guard.members) {
            r.zeroize();
            pk.zeroize();
            m.admitted_at_unix.zeroize();
            for ts in &mut m.vouch_timestamps_30d {
                ts.zeroize();
            }
            m.vouch_timestamps_30d.clear();
            m.accountability_paused_until = None;
        }
        guard.received_vouches.clear();
        guard.communities.clear();
        for (mut actor, mut ts_list) in std::mem::take(&mut guard.failed_claims_by_actor) {
            actor.zeroize();
            for ts in &mut ts_list {
                ts.zeroize();
            }
        }
    }
}

impl AdmissionPort for AdmissionAdapter {
    fn redeem_invite(
        &self,
        relay_url: &str,
        claimant_pubkey: &str,
        claim_code: &str,
        now_unix: i64,
    ) -> Result<AdmissionResult, DomainError> {
        let uniform_invalid = || {
            DomainError::new(
                ErrorCode::AdmissionInviteInvalid,
                MODULE_BOUNDARY,
                "admission-redeem",
            )
            .with_detail("invite code invalid, expired, revoked, or already used")
        };

        let Ok(canonical_relay) = canonicalize_wss_relay_url(relay_url, "admission-redeem") else {
            return Err(uniform_invalid());
        };
        if !is_canonical_hex64(claimant_pubkey) || now_unix <= 0 {
            return Err(uniform_invalid());
        }

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                "admission-redeem",
            )
        })?;

        // Sliding-window failed-attempt throttle (5 / 900s, backward-clock-drift safe!)
        let window_start = now_unix.saturating_sub(ADMISSION_CLAIM_RATE_WINDOW_SECONDS as i64);
        let attempts = guard
            .failed_claims_by_actor
            .entry(claimant_pubkey.to_string())
            .or_default();
        attempts.retain(|&ts| ts >= window_start);
        if (attempts.len() as u32) >= ADMISSION_CLAIM_RATE_LIMIT_MAX {
            return Err(DomainError::new(
                ErrorCode::AdmissionRateLimited,
                MODULE_BOUNDARY,
                "admission-redeem",
            )
            .with_detail("admission claim rate limit exceeded (5 attempts / 900s)"));
        }

        let trimmed_code = claim_code.trim();
        if trimmed_code.is_empty() {
            if let Some(a) = guard.failed_claims_by_actor.get_mut(claimant_pubkey) {
                a.push(now_unix);
            }
            return Err(uniform_invalid());
        }

        let candidate_hash = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(
            trimmed_code.as_bytes(),
        )));

        // Full constant-time scan over ALL invite records (zero early exit on match)
        let mut matched_idx: Option<usize> = None;
        for (idx, rec) in guard.invites.iter().enumerate() {
            if bool::from(rec.code_sha256.ct_eq(candidate_hash.as_slice())) {
                matched_idx = Some(idx);
            }
        }

        let Some(idx) = matched_idx else {
            if let Some(a) = guard.failed_claims_by_actor.get_mut(claimant_pubkey) {
                a.push(now_unix);
            }
            return Err(uniform_invalid());
        };

        let valid_state = {
            let rec = &guard.invites[idx];
            !rec.revoked
                && rec.relay_url == canonical_relay
                && now_unix >= rec.issued_at_unix
                && now_unix <= rec.expires_at_unix
                && rec.uses < rec.max_uses
                && !rec.claimed_by.contains(claimant_pubkey)
        };

        if !valid_state {
            if let Some(a) = guard.failed_claims_by_actor.get_mut(claimant_pubkey) {
                a.push(now_unix);
            }
            return Err(uniform_invalid());
        }

        let role = {
            let rec = &mut guard.invites[idx];
            rec.uses = rec.uses.saturating_add(1);
            rec.claimed_by.insert(claimant_pubkey.to_string());
            rec.target_role
        };

        guard.members.insert(
            (canonical_relay.clone(), claimant_pubkey.to_string()),
            MemberAdmissionState {
                role,
                admitted_at_unix: now_unix,
                vouch_timestamps_30d: Vec::new(),
                accountability_paused_until: None,
            },
        );

        let (auto_joined_channels, steward_pubkeys) = match guard.communities.get(&canonical_relay) {
            Some(meta) => (
                meta.auto_joined_channels.clone(),
                meta.steward_pubkeys.clone(),
            ),
            None => (
                vec!["general".to_string(), "announcements".to_string()],
                Vec::new(),
            ),
        };

        Ok(AdmissionResult {
            role,
            auto_joined_channels,
            steward_pubkeys,
        })
    }

    fn submit_neighbor_vouch(
        &self,
        relay_url: &str,
        voucher_pubkey: &str,
        target_pubkey: &str,
        now_unix: i64,
    ) -> Result<CommunityRole, DomainError> {
        let canonical_relay = canonicalize_wss_relay_url(relay_url, "admission-vouch")?;
        if !is_canonical_hex64(voucher_pubkey)
            || !is_canonical_hex64(target_pubkey)
            || voucher_pubkey == target_pubkey
            || now_unix <= 0
        {
            return Err(DomainError::new(
                ErrorCode::AdmissionInviteInvalid,
                MODULE_BOUNDARY,
                "admission-vouch",
            )
            .with_detail("invalid voucher/target pubkey or self-vouch attempted"));
        }

        let mut guard = self.state.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                "admission-vouch",
            )
        })?;

        let voucher_key = (canonical_relay.clone(), voucher_pubkey.to_string());
        let Some(voucher) = guard.members.get_mut(&voucher_key) else {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                MODULE_BOUNDARY,
                "admission-vouch",
            )
            .with_detail("voucher is not an admitted community member"));
        };

        let can_vouch = matches!(
            voucher.role,
            CommunityRole::Neighbor
                | CommunityRole::ProgramMember
                | CommunityRole::VerifiedMerchant
                | CommunityRole::Educator
                | CommunityRole::Moderator
                | CommunityRole::BoardAdmin
                | CommunityRole::Owner
        );
        if !can_vouch {
            let err_code = if voucher.role == CommunityRole::ProbationMember {
                ErrorCode::VoucherInProbation
            } else {
                ErrorCode::RelayMembershipDenied
            };
            return Err(DomainError::new(
                err_code,
                MODULE_BOUNDARY,
                "admission-vouch",
            )
            .with_detail("voucher role is not permitted to vouch for newcomers"));
        }

        // 14-day newcomer cooldown (backward-clock-drift safe)
        let cooldown_ends = voucher
            .admitted_at_unix
            .saturating_add(WOT_NEWCOMER_COOLDOWN_SECONDS);
        if now_unix < cooldown_ends {
            return Err(DomainError::new(
                ErrorCode::VoucherInProbation,
                MODULE_BOUNDARY,
                "admission-vouch",
            )
            .with_detail("voucher still inside 14-day newcomer cooldown"));
        }

        // 30-day accountability pause
        if let Some(paused_until) = voucher.accountability_paused_until {
            if now_unix < paused_until {
                return Err(DomainError::new(
                    ErrorCode::VoucherAccountabilityPaused,
                    MODULE_BOUNDARY,
                    "admission-vouch",
                )
                .with_detail("voucher is under 30-day WoT accountability pause"));
            }
        }

        // Rolling 30-day vouch quota (max 3 / 30d, backward-clock-drift safe)
        let window_start = now_unix.saturating_sub(WOT_ROLLING_WINDOW_SECONDS);
        voucher.vouch_timestamps_30d.retain(|&ts| ts >= window_start);
        if (voucher.vouch_timestamps_30d.len() as u32) >= WOT_MAX_VOUCHES_PER_30D {
            return Err(DomainError::new(
                ErrorCode::AdmissionWotQuotaExceeded,
                MODULE_BOUNDARY,
                "admission-vouch",
            )
            .with_detail("voucher exceeded maximum 3 WoT vouches per 30 days"));
        }

        let target_key = (canonical_relay.clone(), target_pubkey.to_string());
        let already_vouched = guard
            .received_vouches
            .get(&target_key)
            .is_some_and(|set| set.contains(voucher_pubkey));
        if already_vouched {
            return Err(DomainError::new(
                ErrorCode::AdmissionWotQuotaExceeded,
                MODULE_BOUNDARY,
                "admission-vouch",
            )
            .with_detail("duplicate vouch from same voucher for same target rejected"));
        }

        // Commit vouch
        if let Some(v) = guard.members.get_mut(&voucher_key) {
            v.vouch_timestamps_30d.push(now_unix);
        }
        let vouch_set = guard.received_vouches.entry(target_key.clone()).or_default();
        vouch_set.insert(voucher_pubkey.to_string());
        let vouch_count = vouch_set.len() as u32;

        let new_role = if vouch_count >= WOT_VOUCHES_FOR_NEIGHBOR_PROMOTION {
            CommunityRole::Neighbor
        } else {
            debug_assert!(vouch_count >= WOT_VOUCHES_FOR_PROBATION);
            CommunityRole::ProbationMember
        };

        guard
            .members
            .entry(target_key)
            .and_modify(|m| {
                if m.role == CommunityRole::ProbationMember && new_role == CommunityRole::Neighbor {
                    m.role = CommunityRole::Neighbor;
                }
            })
            .or_insert(MemberAdmissionState {
                role: new_role,
                admitted_at_unix: now_unix,
                vouch_timestamps_30d: Vec::new(),
                accountability_paused_until: None,
            });

        Ok(new_role)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use test_doubles::SeededDeterministicRng;

    fn hex_pk(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    #[test]
    fn high_03_wot_vouch_enforces_strict_role_allowlist_and_blocks_tourist_staff_probation() {
        let rng = Arc::new(SeededDeterministicRng::new(9001));
        let adapter = AdmissionAdapter::new(rng);
        let relay = "wss://kijiji.community.example";
        let now = 1_750_000_000_i64;
        let veteran_ts = now - WOT_NEWCOMER_COOLDOWN_SECONDS - 3600;

        // Disallowed roles MUST fail closed even long past the 14-day cooldown!
        let disallowed = [
            ('1', CommunityRole::Tourist, ErrorCode::RelayMembershipDenied),
            (
                '2',
                CommunityRole::ProbationMember,
                ErrorCode::VoucherInProbation,
            ),
            (
                '3',
                CommunityRole::ShopManager,
                ErrorCode::RelayMembershipDenied,
            ),
            (
                '4',
                CommunityRole::CashierPos,
                ErrorCode::RelayMembershipDenied,
            ),
        ];
        let target = hex_pk('a');
        for (ch, role, expected_code) in disallowed {
            let voucher = hex_pk(ch);
            adapter
                .register_member(relay, &voucher, role, veteran_ts, "t-reg-deny")
                .unwrap();
            let err = adapter
                .submit_neighbor_vouch(relay, &voucher, &target, now)
                .unwrap_err();
            assert_eq!(
                err.code, expected_code,
                "role {role:?} must be denied WoT vouching"
            );
            assert_eq!(
                adapter.member_role(relay, &target),
                None,
                "denied role {role:?} must never admit target"
            );
        }

        // All 7 explicitly allowlisted roles succeed!
        let allowed = [
            ('5', CommunityRole::Neighbor),
            ('6', CommunityRole::ProgramMember),
            ('7', CommunityRole::VerifiedMerchant),
            ('8', CommunityRole::Educator),
            ('9', CommunityRole::Moderator),
            ('b', CommunityRole::BoardAdmin),
            ('c', CommunityRole::Owner),
        ];
        for (idx, (ch, role)) in allowed.iter().enumerate() {
            let voucher = hex_pk(*ch);
            let t = format!("{:064x}", idx + 0x1000);
            adapter
                .register_member(relay, &voucher, *role, veteran_ts, "t-reg-ok")
                .unwrap();
            let res = adapter
                .submit_neighbor_vouch(relay, &voucher, &t, now)
                .unwrap();
            assert_eq!(res, CommunityRole::ProbationMember);
        }
    }
}
