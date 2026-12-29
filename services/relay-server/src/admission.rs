//! Tier-1 Fail-Closed Live Relay Admission Invites, Dual Bounded Rate Limiter & `--issue-invite` CLI
//! (`services/relay-server/src/admission.rs`, `ARCH-M2S2B-001`, `SEC-M22B-SPEC-01`..`04`).
//!
//! Non-negotiable invariants:
//! - Only lowercase 64-hex `SHA-256(trimmed_code)` is stored in SQLite/PostgreSQL — ZERO plaintext codes on disk!
//! - Raw invite codes, invite URIs, and database URLs are wrapped in `Zeroizing` / `ZeroizeOnDrop` and redacted in `Debug`.
//! - `target_role` is strictly restricted to the 5 non-steward grantable roles (`probation_member`,
//!   `neighbor`, `program_member`, `verified_merchant`, `educator`).
//! - `Moderator` issuance is strictly bounded to `probation_member | neighbor`, and `Moderator`
//!   revocation is restricted to self-issued or peer-`Moderator` invites (never `Owner`/`BoardAdmin`).
//! - Every issue, redeem, and revoke mutation executes inside `RelayDbPool::begin_write_tx()` with
//!   hash-chained `moderation_audit_log` append (`NEG-12`).
//! - CLI `--issue-invite` fails closed with ZERO raw arg/env/DSN/code echo on stderr.

use crate::{
    db::{validate_database_url_policy, BindParam, RelayDbPool, RelayDbTx},
    startup_preflight::{extract_strict_origin_host, parse_lnurl_env_config},
};
use core_ports::{ClockPort, EntropyPort};
use core_protocol_engine::{
    handles_and_profiles::is_canonical_hex64,
    moderation_and_blossom::{sha256_hex, AuditLogEntry},
    nip42::canonicalize_wss_relay_url,
    workshop::{can_role_issue_physical_qr, PHYSICAL_QR_TTL_SECONDS as ENGINE_PHYSICAL_QR_TTL_SECONDS},
};
use core_types::{
    CommunityRole, DomainError, ErrorCode, ADMISSION_CLAIM_RATE_LIMIT_MAX,
    ADMISSION_CLAIM_RATE_WINDOW_SECONDS, INVITE_QR_MAX_USES_DEFAULT, INVITE_QR_TTL_SECONDS,
};
use serde::Serialize;
use std::collections::HashMap;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MODULE_BOUNDARY: &str = "relay-server::admission";

/// Maximum `max_uses` permitted for any admission invite (`ARCH-M2S2B-001` §1.1 & §2.3).
pub const MAX_ADMISSION_INVITE_USES: u32 = 100;
/// Minimum invite TTL (`300 s` = 5 minutes).
pub const MIN_ADMISSION_INVITE_TTL_SECONDS: u64 = 300;
/// Maximum invite TTL (`604_800 s` = 7 days).
pub const MAX_ADMISSION_INVITE_TTL_SECONDS: u64 = 604_800;
/// Default invite TTL (`3_600 s` = 1 hour).
pub const DEFAULT_ADMISSION_INVITE_TTL_SECONDS: u64 = INVITE_QR_TTL_SECONDS;
/// Default invite `max_uses` (`1`).
pub const DEFAULT_ADMISSION_INVITE_MAX_USES: u32 = INVITE_QR_MAX_USES_DEFAULT;
/// Hard ceiling on concurrently active (unrevoked & unexpired) Steward invites (`SEC-M22B-SPEC-04`, `SEC-SJ-04`).
pub const MAX_ACTIVE_ADMISSION_INVITES: i64 = 1_000;
/// Server-hardcoded physical in-person QR invite lifetime (`90 s`, `ADR-0006` §19.1 #1, `SEC-SJ-04`).
pub const PHYSICAL_QR_TTL_SECONDS: i64 = ENGINE_PHYSICAL_QR_TTL_SECONDS;
/// Partitioned active ceiling strictly for `90 s` physical QR invites (`SEC-SJ-04`), isolated from Steward `1_000`.
pub const MAX_ACTIVE_PHYSICAL_QR_INVITES: i64 = 500;
/// Sliding-window per-member issuance cap for physical QR invites (`5` per `3_600 s`, `SEC-SJ-04`).
pub const PHYSICAL_QR_RATE_LIMIT_MAX: usize = 5;
/// Sliding-window duration for physical QR invite issuance (`3_600 s` = 1 hour).
pub const PHYSICAL_QR_RATE_WINDOW_SECONDS: i64 = 3_600;
/// Bounded volatile map cap for per-member physical QR rate limiter (`4_096` pubkeys, fail-closed on saturation).
pub const MAX_PHYSICAL_QR_RATE_ENTRIES: usize = 4_096;
/// Hard request body byte cap for `POST /api/v1/admission/physical-qr-invite` (`1 KiB`, `SEC-SJ-04`).
pub const PHYSICAL_QR_MAX_BODY_BYTES: usize = 1024;
/// Hard key ceiling per map (`by_actor` & `by_ip`) inside `AdmissionClaimRateLimiter`.
pub const MAX_ADMISSION_CLAIM_RATE_ENTRIES: usize = 4_096;
/// Hard entry ceiling on the isolated non-member `admission_auth_replay` cache.
pub const MAX_ADMISSION_AUTH_REPLAY_ENTRIES: usize = 4_096;
/// Hard request body byte cap for `/api/v1/admission/*` endpoints (`4 KiB`).
pub const ADMISSION_MAX_BODY_BYTES: usize = 4 * 1024;
/// Hard pre-parse byte ceiling on `X-Nostr-Auth` header (`4 KiB`, `SEC-M22B-SPEC-04`).
pub const ADMISSION_MAX_AUTH_HEADER_BYTES: usize = 4 * 1024;
/// Maximum raw invite code byte length accepted on `POST /api/v1/admission/redeem`.
pub const MAX_INVITE_CODE_BYTES: usize = 256;

/// Returns `true` strictly for the 5 non-steward grantable invite roles (`SEC-M22B-SPEC-02`, `ADR-0006` §9.1).
/// Unconditionally rejects `Owner`, `BoardAdmin`, `Moderator`, `ShopManager`, `CashierPos`, and `Tourist`.
#[must_use]
pub const fn is_grantable_invite_role(role: CommunityRole) -> bool {
    matches!(
        role,
        CommunityRole::ProbationMember
            | CommunityRole::Neighbor
            | CommunityRole::ProgramMember
            | CommunityRole::VerifiedMerchant
            | CommunityRole::Educator
    )
}

/// Converts a grantable [`CommunityRole`] to its exact canonical `snake_case` DB string.
#[must_use]
pub const fn grantable_role_to_db_str(role: CommunityRole) -> Option<&'static str> {
    match role {
        CommunityRole::ProbationMember => Some("probation_member"),
        CommunityRole::Neighbor => Some("neighbor"),
        CommunityRole::ProgramMember => Some("program_member"),
        CommunityRole::VerifiedMerchant => Some("verified_merchant"),
        CommunityRole::Educator => Some("educator"),
        CommunityRole::Owner
        | CommunityRole::BoardAdmin
        | CommunityRole::Moderator
        | CommunityRole::ShopManager
        | CommunityRole::CashierPos
        | CommunityRole::Tourist => None,
    }
}

/// Parses an exact canonical lowercase `snake_case` grantable role string (rejects stewards/staff/tourist/unknowns).
#[must_use]
pub fn parse_grantable_role_str(raw: &str) -> Option<CommunityRole> {
    match raw {
        "probation_member" => Some(CommunityRole::ProbationMember),
        "neighbor" => Some(CommunityRole::Neighbor),
        "program_member" => Some(CommunityRole::ProgramMember),
        "verified_merchant" => Some(CommunityRole::VerifiedMerchant),
        "educator" => Some(CommunityRole::Educator),
        _ => None,
    }
}

/// Uppercase role suffix for deterministic `moderation_audit_log.reason_code` (`ADMITTED_ROLE_*`).
#[must_use]
pub const fn role_to_audit_upper(role: CommunityRole) -> &'static str {
    match role {
        CommunityRole::ProbationMember => "PROBATION_MEMBER",
        CommunityRole::Neighbor => "NEIGHBOR",
        CommunityRole::ProgramMember => "PROGRAM_MEMBER",
        CommunityRole::VerifiedMerchant => "VERIFIED_MERCHANT",
        CommunityRole::Educator => "EDUCATOR",
        CommunityRole::Owner => "OWNER",
        CommunityRole::BoardAdmin => "BOARD_ADMIN",
        CommunityRole::Moderator => "MODERATOR",
        CommunityRole::ShopManager => "SHOP_MANAGER",
        CommunityRole::CashierPos => "CASHIER_POS",
        CommunityRole::Tourist => "TOURIST",
    }
}

/// RBAC issuance check (`SEC-M22B-SPEC-02`):
/// - `Owner | BoardAdmin` may issue all 5 grantable roles.
/// - `Moderator` is strictly limited to `ProbationMember | Neighbor`.
/// - All non-stewards are denied.
#[must_use]
pub fn steward_can_issue_role(steward_roles: &[CommunityRole], target_role: CommunityRole) -> bool {
    if !is_grantable_invite_role(target_role) {
        return false;
    }
    if steward_roles
        .iter()
        .any(|r| matches!(r, CommunityRole::Owner | CommunityRole::BoardAdmin))
    {
        return true;
    }
    if steward_roles.contains(&CommunityRole::Moderator) {
        return matches!(
            target_role,
            CommunityRole::ProbationMember | CommunityRole::Neighbor
        );
    }
    false
}

/// Hierarchy-safe revocation check (`ARCH-M2S2B-001` §2.3):
/// - `Owner | BoardAdmin` may revoke any invite.
/// - `Moderator` may revoke ONLY invites issued by self or another `Moderator`
///   (NEVER invites issued by `Owner` or `BoardAdmin`).
#[must_use]
pub fn steward_can_revoke_invite(
    caller_pk: &str,
    caller_roles: &[CommunityRole],
    issuer_pk: &str,
    issuer_roles_opt: Option<&[CommunityRole]>,
) -> bool {
    if caller_roles
        .iter()
        .any(|r| matches!(r, CommunityRole::Owner | CommunityRole::BoardAdmin))
    {
        return true;
    }
    if !caller_roles.contains(&CommunityRole::Moderator) {
        return false;
    }
    if caller_pk == issuer_pk {
        return true;
    }
    issuer_roles_opt.is_some_and(|roles| {
        roles.contains(&CommunityRole::Moderator)
            && !roles
                .iter()
                .any(|r| matches!(r, CommunityRole::Owner | CommunityRole::BoardAdmin))
    })
}

/// Merges `granted_role` into `existing_roles` without downgrading existing stewards/roles,
/// and strips [`CommunityRole::ProbationMember`] whenever promoting to a higher role (`SEC-M22B-SPEC-03`).
#[must_use]
pub fn merge_admitted_roles(
    existing_roles: &[CommunityRole],
    granted_role: CommunityRole,
) -> Vec<CommunityRole> {
    let mut merged: Vec<CommunityRole> = Vec::with_capacity(existing_roles.len() + 1);
    for &r in existing_roles {
        if !merged.contains(&r) {
            merged.push(r);
        }
    }

    if granted_role == CommunityRole::ProbationMember {
        let already_higher = merged
            .iter()
            .any(|r| !matches!(r, CommunityRole::ProbationMember | CommunityRole::Tourist));
        if !already_higher {
            merged.retain(|r| *r != CommunityRole::Tourist);
            if !merged.contains(&CommunityRole::ProbationMember) {
                merged.push(CommunityRole::ProbationMember);
            }
        }
    } else {
        merged.retain(|r| !matches!(r, CommunityRole::ProbationMember | CommunityRole::Tourist));
        if !merged.contains(&granted_role) {
            merged.push(granted_role);
        }
    }
    merged
}

/// Validates and trims a raw invite code from `POST /api/v1/admission/redeem` (`1..=256` printable ASCII
/// `0x21..=0x7E`, zero whitespace/control bytes inside) and returns its canonical lowercase 64-hex SHA-256.
/// Drops and zeroizes the raw secret immediately after hashing.
pub fn hash_validated_invite_code(raw_code: Zeroizing<String>) -> Option<String> {
    let trimmed = raw_code.as_str().trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_INVITE_CODE_BYTES
        || !trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        drop(raw_code);
        return None;
    }
    let digest = sha256_hex(trimmed.as_bytes());
    drop(raw_code);
    Some(digest)
}

/// Mints a fresh 128-bit CSPRNG invite code (`inv_<32 lowercase hex>`) wrapped in `Zeroizing`.
#[must_use]
pub fn mint_invite_code(entropy: &dyn EntropyPort) -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 16]);
    entropy.fill_bytes(&mut raw[..]);
    Zeroizing::new(format!("inv_{}", hex::encode(*raw)))
}

/// Bounded dual sliding-window (`900 s`, max `5` failures) admission claim rate limiter tracking
/// failed attempts independently by `actor_pubkey` (`<= 4_096`) AND by `client_ip` (`<= 4_096`)
/// (`SEC-M22B-SPEC-03`, `QA-M22B-02`). Backward-clock-drift safe and fail-closed on saturation.
#[derive(Default)]
pub struct AdmissionClaimRateLimiter {
    by_actor: HashMap<String, Vec<i64>>,
    by_ip: HashMap<String, Vec<i64>>,
}

impl AdmissionClaimRateLimiter {
    const WINDOW_SECS: i64 = ADMISSION_CLAIM_RATE_WINDOW_SECONDS as i64;
    const MAX_FAILS: usize = ADMISSION_CLAIM_RATE_LIMIT_MAX as usize;

    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn prune_map(map: &mut HashMap<String, Vec<i64>>, now_unix: i64) {
        let cutoff = now_unix.saturating_sub(Self::WINDOW_SECS);
        map.retain(|_, window| {
            window.retain(|&ts| ts >= cutoff);
            !window.is_empty()
        });
    }

    fn check_map_allowed(map: &mut HashMap<String, Vec<i64>>, key: &str, now_unix: i64) -> bool {
        let cutoff = now_unix.saturating_sub(Self::WINDOW_SECS);
        if let Some(window) = map.get_mut(key) {
            window.retain(|&ts| ts >= cutoff);
            let len = window.len();
            if len == 0 {
                map.remove(key);
            }
            return len < Self::MAX_FAILS;
        }
        if map.len() >= MAX_ADMISSION_CLAIM_RATE_ENTRIES {
            Self::prune_map(map, now_unix);
            if map.len() >= MAX_ADMISSION_CLAIM_RATE_ENTRIES {
                return false;
            }
        }
        true
    }

    fn record_map_failure(map: &mut HashMap<String, Vec<i64>>, key: &str, now_unix: i64) {
        let cutoff = now_unix.saturating_sub(Self::WINDOW_SECS);
        if let Some(window) = map.get_mut(key) {
            window.retain(|&ts| ts >= cutoff);
            if window.len() < Self::MAX_FAILS + 1 {
                window.push(now_unix);
            }
            return;
        }
        if map.len() >= MAX_ADMISSION_CLAIM_RATE_ENTRIES {
            Self::prune_map(map, now_unix);
            if map.len() >= MAX_ADMISSION_CLAIM_RATE_ENTRIES {
                return;
            }
        }
        map.insert(key.to_string(), vec![now_unix]);
    }

    /// Pre-checks whether `ip_key` is under the failed-attempt limit (`< 5` failures in `900 s`).
    pub fn check_ip_allowed(&mut self, ip_key: &str, now_unix: i64) -> bool {
        Self::check_map_allowed(&mut self.by_ip, ip_key, now_unix)
    }

    /// Pre-checks whether `actor_pubkey` is under the failed-attempt limit (`< 5` failures in `900 s`).
    pub fn check_actor_allowed(&mut self, actor_pubkey: &str, now_unix: i64) -> bool {
        Self::check_map_allowed(&mut self.by_actor, actor_pubkey, now_unix)
    }

    /// Records a pre-auth failure against `ip_key` only (before `actor_pubkey` is authenticated).
    pub fn record_ip_failure(&mut self, ip_key: &str, now_unix: i64) {
        Self::record_map_failure(&mut self.by_ip, ip_key, now_unix);
    }

    /// Records a post-auth failure against BOTH `actor_pubkey` AND `ip_key` (`SEC-M22B-SPEC-03`).
    pub fn record_dual_failure(&mut self, actor_pubkey: &str, ip_key: &str, now_unix: i64) {
        Self::record_map_failure(&mut self.by_actor, actor_pubkey, now_unix);
        Self::record_map_failure(&mut self.by_ip, ip_key, now_unix);
    }

    #[must_use]
    pub fn actor_entry_count(&self) -> usize {
        self.by_actor.len()
    }

    #[must_use]
    pub fn ip_entry_count(&self) -> usize {
        self.by_ip.len()
    }
}

/// Bounded volatile per-member sliding-window (`5 / 3_600 s`, `<= 4_096` tracked pubkeys)
/// rate limiter strictly for `POST /api/v1/admission/physical-qr-invite` (`ADR-0006` §19.1 #1, `SEC-SJ-04`).
/// Backward-clock-drift safe and fail-closed on saturation (`429 RELAY_RATE_LIMITED`).
#[derive(Default)]
pub struct PhysicalQrRateLimiter {
    by_member: HashMap<String, Vec<i64>>,
}

impl PhysicalQrRateLimiter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn prune_expired(&mut self, now_unix: i64) {
        let cutoff = now_unix.saturating_sub(PHYSICAL_QR_RATE_WINDOW_SECONDS);
        self.by_member.retain(|_, window| {
            window.retain(|&ts| ts >= cutoff);
            !window.is_empty()
        });
    }

    /// Attempts to consume one physical QR issuance slot for `member_pubkey` at `now_unix`.
    /// Returns `false` (fail-closed) when `>= 5` issuances occurred in the trailing `3_600 s`
    /// OR when the bounded `4_096`-entry map is saturated after pruning expired windows.
    pub fn try_consume(&mut self, member_pubkey: &str, now_unix: i64) -> bool {
        let cutoff = now_unix.saturating_sub(PHYSICAL_QR_RATE_WINDOW_SECONDS);
        if let Some(window) = self.by_member.get_mut(member_pubkey) {
            window.retain(|&ts| ts >= cutoff);
            if window.len() >= PHYSICAL_QR_RATE_LIMIT_MAX {
                return false;
            }
            window.push(now_unix);
            return true;
        }
        if self.by_member.len() >= MAX_PHYSICAL_QR_RATE_ENTRIES {
            self.prune_expired(now_unix);
            if self.by_member.len() >= MAX_PHYSICAL_QR_RATE_ENTRIES {
                return false;
            }
        }
        self.by_member
            .insert(member_pubkey.to_string(), vec![now_unix]);
        true
    }

    #[must_use]
    pub fn tracked_member_count(&self) -> usize {
        self.by_member.len()
    }
}

/// Issued 90-second single-use physical QR invite payload (`ADR-0006` §19.1 #1, `SEC-SJ-04`).
/// Zeroizes `qr_uri` on drop and redacts it unconditionally in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct IssuedPhysicalQrInviteOutput {
    pub qr_uri: String,
    #[zeroize(skip)]
    pub token_preview: String,
    #[zeroize(skip)]
    pub code_sha256: String,
    #[zeroize(skip)]
    pub issued_at_unix: i64,
    #[zeroize(skip)]
    pub expires_at_unix: i64,
    #[zeroize(skip)]
    pub ttl_seconds: i64,
}

impl fmt::Debug for IssuedPhysicalQrInviteOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedPhysicalQrInviteOutput")
            .field("qr_uri", &"<REDACTED_QR_URI>")
            .field("token_preview", &self.token_preview)
            .field("code_sha256", &self.code_sha256)
            .field("issued_at_unix", &self.issued_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("ttl_seconds", &self.ttl_seconds)
            .finish()
    }
}

/// Issued invite payload returned to the steward/operator (zeroizes raw `invite_code` & `invite_uri` on drop!).
#[derive(Clone, PartialEq, Eq, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct IssuedInviteOutput {
    pub invite_code: String,
    #[zeroize(skip)]
    pub code_sha256: String,
    #[zeroize(skip)]
    pub target_role: CommunityRole,
    #[zeroize(skip)]
    pub max_uses: u32,
    #[zeroize(skip)]
    pub expires_at_unix: i64,
    pub invite_uri: String,
}

impl fmt::Debug for IssuedInviteOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedInviteOutput")
            .field("invite_code", &"<REDACTED_INVITE_CODE>")
            .field("code_sha256", &self.code_sha256)
            .field("target_role", &self.target_role)
            .field("max_uses", &self.max_uses)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("invite_uri", &"<REDACTED_INVITE_URI>")
            .finish()
    }
}

/// Member ACL update produced by a committed `redeem_invite_in_tx` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemedMemberUpdate {
    pub target_role: CommunityRole,
    pub merged_roles: Vec<CommunityRole>,
    pub enrolled_cohorts: Vec<String>,
}

/// Classified internal error from `redeem_invite_in_tx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemInviteError {
    /// Uniform wire `403 ADMISSION_INVITE_INVALID` (anti-enumeration).
    Invalid,
    /// Shop-linked invite target `osm_node_id` was already claimed by another verified merchant (`409 MERCHANT_SHOP_ALREADY_CLAIMED`).
    ShopAlreadyClaimed,
    /// Transient/storage error (`503 RELAY_UNREACHABLE`).
    DbUnavailable,
}

/// Optional shop storefront binding attached to a single-use `verified_merchant` invite (`ADR-0007` §10.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShopInviteLinkParams<'a> {
    pub osm_node_id: Option<i64>,
    pub shop_name: &'a str,
    pub shop_category: &'a str,
    pub public_shop_lat_e5: i32,
    pub public_shop_lon_e5: i32,
    pub landmark_label: &'a str,
}

/// Classified internal error from `revoke_invite_in_tx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeInviteError {
    NotFoundOrAlreadyRevoked,
    Forbidden,
    DbUnavailable,
}

/// Appends one `SHA-256` hash-chained entry to `moderation_audit_log` inside an active write
/// transaction (`NEG-12`, `SEC-M22B-SPEC-01`).
pub async fn append_audit_log_in_tx(
    tx: &mut RelayDbTx<'_>,
    steward_pubkey: &str,
    action: &str,
    target_ref: &str,
    reason_code: &str,
    timestamp_unix: i64,
    trace_id: &str,
) -> Result<AuditLogEntry, DomainError> {
    let tip = tx
        .fetch_optional(
            "SELECT seq, entry_hash FROM moderation_audit_log ORDER BY seq DESC LIMIT 1",
            &[],
        )
        .await
        .map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed reading moderation_audit_log tip")
        })?;

    let (next_seq, prev_hash) = match tip {
        None => (0u64, "GENESIS".to_string()),
        Some(row) => {
            let last_seq = row.try_get_i64("seq").map_err(|_| {
                DomainError::new(
                    ErrorCode::ModerationAuditChainBroken,
                    MODULE_BOUNDARY,
                    trace_id,
                )
            })?;
            if last_seq < 0 {
                return Err(DomainError::new(
                    ErrorCode::ModerationAuditChainBroken,
                    MODULE_BOUNDARY,
                    trace_id,
                ));
            }
            let next_seq = (last_seq as u64).checked_add(1).ok_or_else(|| {
                DomainError::new(
                    ErrorCode::ModerationAuditChainBroken,
                    MODULE_BOUNDARY,
                    trace_id,
                )
            })?;
            let prev_hash = row.try_get_string("entry_hash").map_err(|_| {
                DomainError::new(
                    ErrorCode::ModerationAuditChainBroken,
                    MODULE_BOUNDARY,
                    trace_id,
                )
            })?;
            (next_seq, prev_hash)
        }
    };

    let seq_i64 = i64::try_from(next_seq).map_err(|_| {
        DomainError::new(
            ErrorCode::ModerationAuditChainBroken,
            MODULE_BOUNDARY,
            trace_id,
        )
    })?;
    let entry = AuditLogEntry::create(
        next_seq,
        prev_hash,
        steward_pubkey,
        action,
        target_ref,
        reason_code,
        timestamp_unix,
    );

    tx.execute(
        "INSERT INTO moderation_audit_log \
         (seq, prev_hash, steward_pubkey, action, target_ref, reason_code, timestamp_unix, entry_hash) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        &[
            BindParam::I64(seq_i64),
            BindParam::Text(&entry.prev_hash),
            BindParam::Text(&entry.steward_pubkey),
            BindParam::Text(&entry.action),
            BindParam::Text(&entry.target_ref),
            BindParam::Text(&entry.reason_code),
            BindParam::I64(entry.timestamp_unix),
            BindParam::Text(&entry.entry_hash),
        ],
    )
    .await
    .map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed appending moderation_audit_log entry")
    })?;

    Ok(entry)
}

/// Validates parameters, enforces `MAX_ACTIVE_ADMISSION_INVITES = 1_000`, inserts SHA-256 hash into
/// `admission_invites`, and appends `INVITE_ISSUED` to `moderation_audit_log` inside an active write tx.
#[allow(clippy::too_many_arguments)]
pub async fn issue_invite_in_tx(
    tx: &mut RelayDbTx<'_>,
    issuer_pubkey: &str,
    relay_host: &str,
    target_role: CommunityRole,
    max_uses: u32,
    ttl_seconds: u64,
    audit_reason_code: &str,
    now_unix: i64,
    entropy: &dyn EntropyPort,
    trace_id: &str,
) -> Result<IssuedInviteOutput, DomainError> {
    let Some(role_db_str) = grantable_role_to_db_str(target_role) else {
        return Err(
            DomainError::new(ErrorCode::AdmissionInviteMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("target_role is not a grantable non-steward invite role"),
        );
    };
    if !(1..=MAX_ADMISSION_INVITE_USES).contains(&max_uses) {
        return Err(
            DomainError::new(ErrorCode::AdmissionInviteMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("max_uses must be within 1..=100"),
        );
    }
    if !(MIN_ADMISSION_INVITE_TTL_SECONDS..=MAX_ADMISSION_INVITE_TTL_SECONDS).contains(&ttl_seconds)
    {
        return Err(
            DomainError::new(ErrorCode::AdmissionInviteMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("ttl_seconds must be within 300..=604800"),
        );
    }
    if !is_canonical_hex64(issuer_pubkey) {
        return Err(
            DomainError::new(ErrorCode::RelayMembershipDenied, MODULE_BOUNDARY, trace_id)
                .with_detail("issuer_pubkey must be canonical 64-char lowercase hex"),
        );
    }

    let ttl_i64 = i64::try_from(ttl_seconds).map_err(|_| {
        DomainError::new(ErrorCode::AdmissionInviteMalformed, MODULE_BOUNDARY, trace_id)
    })?;
    let expires_at_unix = now_unix.checked_add(ttl_i64).ok_or_else(|| {
        DomainError::new(ErrorCode::AdmissionInviteMalformed, MODULE_BOUNDARY, trace_id)
            .with_detail("expires_at_unix timestamp overflow")
    })?;
    let max_uses_i32 = i32::try_from(max_uses).map_err(|_| {
        DomainError::new(ErrorCode::AdmissionInviteMalformed, MODULE_BOUNDARY, trace_id)
    })?;

    // SEC-M22B-SPEC-04 & SEC-SJ-04: Enforce partitioned Steward active invite cap = 1_000
    // excluding 90s physical QR invites (`(expires_at_unix - issued_at_unix) != 90`) so
    // physical QR churn can NEVER starve Steward invites!
    let active_count = tx
        .fetch_scalar_i64(
            "SELECT COUNT(*) FROM admission_invites \
             WHERE revoked = 0 AND expires_at_unix > ?1 AND (expires_at_unix - issued_at_unix) != ?2",
            &[BindParam::I64(now_unix), BindParam::I64(PHYSICAL_QR_TTL_SECONDS)],
        )
        .await
        .map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed counting active admission invites")
        })?;
    if active_count >= MAX_ACTIVE_ADMISSION_INVITES {
        return Err(
            DomainError::new(ErrorCode::RelayRateLimited, MODULE_BOUNDARY, trace_id)
                .with_detail("active admission invite ceiling (1000) reached"),
        );
    }

    let raw_code = mint_invite_code(entropy);
    let code_sha256 = sha256_hex(raw_code.as_bytes());

    tx.execute(
        "INSERT INTO admission_invites \
         (code_sha256, target_role, issued_by_pubkey, issued_at_unix, expires_at_unix, max_uses, uses, revoked) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0)",
        &[
            BindParam::Text(&code_sha256),
            BindParam::Text(role_db_str),
            BindParam::Text(issuer_pubkey),
            BindParam::I64(now_unix),
            BindParam::I64(expires_at_unix),
            BindParam::I32(max_uses_i32),
        ],
    )
    .await
    .map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed inserting hashed admission invite")
    })?;

    let target_ref = format!("invite:{}", &code_sha256[..12]);
    append_audit_log_in_tx(
        tx,
        issuer_pubkey,
        "INVITE_ISSUED",
        &target_ref,
        audit_reason_code,
        now_unix,
        trace_id,
    )
    .await?;

    let invite_uri = format!("nostr+community://{relay_host}?invite={}", raw_code.as_str());
    Ok(IssuedInviteOutput {
        invite_code: raw_code.as_str().to_string(),
        code_sha256,
        target_role,
        max_uses,
        expires_at_unix,
        invite_uri,
    })
}

/// Issues a single-use (`max_uses = 1`, `target_role = 'verified_merchant'`) shop-linked invite
/// inside an active write transaction, checking `osm_node_id` is unclaimed, inserting BOTH
/// `admission_invites` and `admission_invite_shop_links`, and appending `ADMIN_SHOP_INVITE_ISSUED`
/// to hash-chained `moderation_audit_log` (`ADR-0007` §10.2).
#[allow(clippy::too_many_arguments)]
pub async fn issue_shop_linked_invite_in_tx(
    tx: &mut RelayDbTx<'_>,
    issuer_pubkey: &str,
    relay_host: &str,
    ttl_seconds: u64,
    shop: &ShopInviteLinkParams<'_>,
    audit_reason_code: &str,
    now_unix: i64,
    entropy: &dyn EntropyPort,
    trace_id: &str,
) -> Result<IssuedInviteOutput, DomainError> {
    if !(MIN_ADMISSION_INVITE_TTL_SECONDS..=MAX_ADMISSION_INVITE_TTL_SECONDS).contains(&ttl_seconds)
    {
        return Err(
            DomainError::new(ErrorCode::AdmissionInviteMalformed, MODULE_BOUNDARY, trace_id)
                .with_detail("ttl_seconds must be within 300..=604800"),
        );
    }
    if !is_canonical_hex64(issuer_pubkey) {
        return Err(
            DomainError::new(ErrorCode::RelayMembershipDenied, MODULE_BOUNDARY, trace_id)
                .with_detail("issuer_pubkey must be canonical 64-char lowercase hex"),
        );
    }

    // Anti-hijack guard: verify osm_node_id is not already claimed in verified_merchant_storefronts
    if let Some(nid) = shop.osm_node_id {
        let already_claimed = tx
            .fetch_optional(
                "SELECT 1 FROM verified_merchant_storefronts WHERE osm_node_id = ?1 LIMIT 1",
                &[BindParam::I64(nid)],
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed checking verified_merchant_storefronts osm_node_id")
            })?;
        if already_claimed.is_some() {
            return Err(DomainError::new(
                ErrorCode::MerchantShopAlreadyClaimed,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("OSM shop node is already linked to a verified merchant storefront"));
        }
    }

    let ttl_i64 = i64::try_from(ttl_seconds).map_err(|_| {
        DomainError::new(ErrorCode::AdmissionInviteMalformed, MODULE_BOUNDARY, trace_id)
    })?;
    let expires_at_unix = now_unix.checked_add(ttl_i64).ok_or_else(|| {
        DomainError::new(ErrorCode::AdmissionInviteMalformed, MODULE_BOUNDARY, trace_id)
            .with_detail("expires_at_unix timestamp overflow")
    })?;

    // SEC-M22B-SPEC-04 & SEC-SJ-04: Partitioned Steward active invite cap = 1_000
    let active_count = tx
        .fetch_scalar_i64(
            "SELECT COUNT(*) FROM admission_invites \
             WHERE revoked = 0 AND expires_at_unix > ?1 AND (expires_at_unix - issued_at_unix) != ?2",
            &[BindParam::I64(now_unix), BindParam::I64(PHYSICAL_QR_TTL_SECONDS)],
        )
        .await
        .map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed counting active admission invites")
        })?;
    if active_count >= MAX_ACTIVE_ADMISSION_INVITES {
        return Err(
            DomainError::new(ErrorCode::RelayRateLimited, MODULE_BOUNDARY, trace_id)
                .with_detail("active admission invite ceiling (1000) reached"),
        );
    }

    let raw_code = mint_invite_code(entropy);
    let code_sha256 = sha256_hex(raw_code.as_bytes());

    // Strictly single-use (`max_uses = 1`) and `target_role = 'verified_merchant'`
    tx.execute(
        "INSERT INTO admission_invites \
         (code_sha256, target_role, issued_by_pubkey, issued_at_unix, expires_at_unix, max_uses, uses, revoked) \
         VALUES (?1, 'verified_merchant', ?2, ?3, ?4, 1, 0, 0)",
        &[
            BindParam::Text(&code_sha256),
            BindParam::Text(issuer_pubkey),
            BindParam::I64(now_unix),
            BindParam::I64(expires_at_unix),
        ],
    )
    .await
    .map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed inserting hashed shop-linked admission invite")
    })?;

    tx.execute(
        "INSERT INTO admission_invite_shop_links \
         (code_sha256, osm_node_id, shop_name, shop_category, public_shop_lat_e5, public_shop_lon_e5, landmark_label, created_at_unix) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        &[
            BindParam::Text(&code_sha256),
            BindParam::OptI64(shop.osm_node_id),
            BindParam::Text(shop.shop_name),
            BindParam::Text(shop.shop_category),
            BindParam::I32(shop.public_shop_lat_e5),
            BindParam::I32(shop.public_shop_lon_e5),
            BindParam::Text(shop.landmark_label),
            BindParam::I64(now_unix),
        ],
    )
    .await
    .map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed inserting admission_invite_shop_links row")
    })?;

    let target_ref = format!("invite:{}", &code_sha256[..12]);
    append_audit_log_in_tx(
        tx,
        issuer_pubkey,
        "ADMIN_SHOP_INVITE_ISSUED",
        &target_ref,
        audit_reason_code,
        now_unix,
        trace_id,
    )
    .await?;

    let invite_uri = format!("nostr+community://{relay_host}?invite={}", raw_code.as_str());
    Ok(IssuedInviteOutput {
        invite_code: raw_code.as_str().to_string(),
        code_sha256,
        target_role: CommunityRole::VerifiedMerchant,
        max_uses: 1,
        expires_at_unix,
        invite_uri,
    })
}

/// Issues a server-hardcoded `90 s`, single-use (`max_uses = 1`), `target_role = 'neighbor'`
/// physical in-person QR invite inside an active write tx (`ADR-0006` §19.1 #1, `SEC-SJ-04`, `0` migrations):
/// 1. Atomically revokes any prior unexpired, unrevoked physical QR invite from `issuer_pubkey`.
/// 2. Enforces partitioned `MAX_ACTIVE_PHYSICAL_QR_INVITES = 500` (`(expires_at_unix - issued_at_unix) = 90`).
/// 3. Inserts ONLY lowercase 64-hex `SHA-256(code)` into `admission_invites`.
/// 4. Appends `PHYSICAL_QR_INVITE_ISSUED` to hash-chained `moderation_audit_log` (`NEG-12`).
pub async fn issue_physical_qr_invite_in_tx(
    tx: &mut RelayDbTx<'_>,
    issuer_pubkey: &str,
    relay_host: &str,
    now_unix: i64,
    entropy: &dyn EntropyPort,
    trace_id: &str,
) -> Result<IssuedPhysicalQrInviteOutput, DomainError> {
    if !is_canonical_hex64(issuer_pubkey) {
        return Err(
            DomainError::new(ErrorCode::RelayMembershipDenied, MODULE_BOUNDARY, trace_id)
                .with_detail("issuer_pubkey must be canonical 64-char lowercase hex"),
        );
    }

    let expires_at_unix = now_unix.checked_add(PHYSICAL_QR_TTL_SECONDS).ok_or_else(|| {
        DomainError::new(ErrorCode::AdmissionInviteMalformed, MODULE_BOUNDARY, trace_id)
            .with_detail("expires_at_unix timestamp overflow")
    })?;

    // 1. Atomically revoke any prior active 90s physical QR issued by the same member (`0` migrations)
    tx.execute(
        "UPDATE admission_invites \
         SET revoked = 1 \
         WHERE issued_by_pubkey = ?1 \
           AND revoked = 0 \
           AND expires_at_unix > ?2 \
           AND (expires_at_unix - issued_at_unix) = 90 \
           AND max_uses = 1 \
           AND target_role = 'neighbor'",
        &[BindParam::Text(issuer_pubkey), BindParam::I64(now_unix)],
    )
    .await
    .map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed revoking prior physical QR invite")
    })?;

    // 2. Enforce partitioned active physical QR ceiling (`500`, isolated from Steward `1_000`)
    let active_physical_count = tx
        .fetch_scalar_i64(
            "SELECT COUNT(*) FROM admission_invites \
             WHERE revoked = 0 AND expires_at_unix > ?1 AND (expires_at_unix - issued_at_unix) = 90",
            &[BindParam::I64(now_unix)],
        )
        .await
        .map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed counting active physical QR invites")
        })?;
    if active_physical_count >= MAX_ACTIVE_PHYSICAL_QR_INVITES {
        return Err(
            DomainError::new(ErrorCode::RelayRateLimited, MODULE_BOUNDARY, trace_id)
                .with_detail("active physical QR invite ceiling (500) reached"),
        );
    }

    // 3. Mint fresh 128-bit `inv_<32-hex>` code (`Zeroizing`), persist ONLY lowercase SHA-256
    let raw_code = mint_invite_code(entropy);
    let code_sha256 = sha256_hex(raw_code.as_bytes());
    let token_preview = format!("{}…", &raw_code.as_str()[..12.min(raw_code.len())]);

    tx.execute(
        "INSERT INTO admission_invites \
         (code_sha256, target_role, issued_by_pubkey, issued_at_unix, expires_at_unix, max_uses, uses, revoked) \
         VALUES (?1, 'neighbor', ?2, ?3, ?4, 1, 0, 0)",
        &[
            BindParam::Text(&code_sha256),
            BindParam::Text(issuer_pubkey),
            BindParam::I64(now_unix),
            BindParam::I64(expires_at_unix),
        ],
    )
    .await
    .map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed inserting hashed physical QR invite")
    })?;

    // 4. Hash-chained `moderation_audit_log` entry (`NEG-12`) — ZERO raw invite code or URI!
    let target_ref = format!("invite:{}", &code_sha256[..12]);
    append_audit_log_in_tx(
        tx,
        issuer_pubkey,
        "PHYSICAL_QR_INVITE_ISSUED",
        &target_ref,
        "PHYSICAL_QR_INVITE_ISSUED",
        now_unix,
        trace_id,
    )
    .await?;

    let qr_uri = Zeroizing::new(format!(
        "nostr+community://{relay_host}?invite={}",
        raw_code.as_str()
    ));
    drop(raw_code);

    Ok(IssuedPhysicalQrInviteOutput {
        qr_uri: qr_uri.as_str().to_string(),
        token_preview,
        code_sha256,
        issued_at_unix: now_unix,
        expires_at_unix,
        ttl_seconds: PHYSICAL_QR_TTL_SECONDS,
    })
}

/// Atomically redeems a hashed invite code inside an active write tx (`ARCH-M2S2B-001` §2.2 Steps 1–7,
/// `ADR-0007` §10.2). Caller MUST hold `audit_log_write_lock`, commit `tx`, and sync
/// `subscriptions.apply_member_acl_update` BEFORE releasing `audit_log_write_lock` (`SEC-M22B-SPEC-03`).
pub async fn redeem_invite_in_tx(
    tx: &mut RelayDbTx<'_>,
    claimant_pubkey: &str,
    code_sha256: &str,
    now_unix: i64,
    trace_id: &str,
) -> Result<RedeemedMemberUpdate, RedeemInviteError> {
    redeem_invite_in_tx_for_community(
        tx,
        claimant_pubkey,
        code_sha256,
        "default",
        now_unix,
        trace_id,
    )
    .await
}

/// Community-slug-aware atomic invite redemption supporting shop-linked invites (`ADR-0007` §10.2).
pub async fn redeem_invite_in_tx_for_community(
    tx: &mut RelayDbTx<'_>,
    claimant_pubkey: &str,
    code_sha256: &str,
    community_slug: &str,
    now_unix: i64,
    trace_id: &str,
) -> Result<RedeemedMemberUpdate, RedeemInviteError> {
    // 1. Reject banned members fail-closed (NEVER unban!)
    let existing_member = tx
        .fetch_optional(
            "SELECT roles_json, enrolled_cohorts_json, is_banned FROM community_members \
             WHERE pubkey_hex64 = ?1 LIMIT 1",
            &[BindParam::Text(claimant_pubkey)],
        )
        .await
        .map_err(|_| RedeemInviteError::DbUnavailable)?;

    let existing_parsed: Option<(Vec<CommunityRole>, Vec<String>)> = match existing_member {
        Some(row) => {
            let is_banned = row
                .try_get_i32("is_banned")
                .map_err(|_| RedeemInviteError::DbUnavailable)?;
            if is_banned != 0 {
                return Err(RedeemInviteError::Invalid);
            }
            let roles_json = row
                .try_get_string("roles_json")
                .map_err(|_| RedeemInviteError::DbUnavailable)?;
            let cohorts_json = row
                .try_get_string("enrolled_cohorts_json")
                .map_err(|_| RedeemInviteError::DbUnavailable)?;
            let roles: Vec<CommunityRole> =
                serde_json::from_str(&roles_json).map_err(|_| RedeemInviteError::DbUnavailable)?;
            let cohorts: Vec<String> = serde_json::from_str(&cohorts_json)
                .map_err(|_| RedeemInviteError::DbUnavailable)?;
            Some((roles, cohorts))
        }
        None => None,
    };

    // 2. Reject duplicate self-claim
    let dup_claim = tx
        .fetch_optional(
            "SELECT 1 FROM admission_invite_claims \
             WHERE code_sha256 = ?1 AND claimant_pubkey = ?2 LIMIT 1",
            &[
                BindParam::Text(code_sha256),
                BindParam::Text(claimant_pubkey),
            ],
        )
        .await
        .map_err(|_| RedeemInviteError::DbUnavailable)?;
    if dup_claim.is_some() {
        return Err(RedeemInviteError::Invalid);
    }

    // 3. Atomic compare-and-increment (`now == expires_at_unix` is expired/rejected!)
    let updated_rows = tx
        .execute(
            "UPDATE admission_invites \
             SET uses = uses + 1 \
             WHERE code_sha256 = ?1 AND revoked = 0 AND expires_at_unix > ?2 AND uses < max_uses",
            &[BindParam::Text(code_sha256), BindParam::I64(now_unix)],
        )
        .await
        .map_err(|_| RedeemInviteError::DbUnavailable)?;
    if updated_rows != 1 {
        return Err(RedeemInviteError::Invalid);
    }

    // 4. Load invite & re-verify live issuer authority (`SEC-M22B-SPEC-02`, `SEC-SJ-04`)
    let invite_row = tx
        .fetch_optional(
            "SELECT target_role, issued_by_pubkey, issued_at_unix, expires_at_unix, max_uses \
             FROM admission_invites WHERE code_sha256 = ?1 LIMIT 1",
            &[BindParam::Text(code_sha256)],
        )
        .await
        .map_err(|_| RedeemInviteError::DbUnavailable)?
        .ok_or(RedeemInviteError::Invalid)?;

    let target_role_str = invite_row
        .try_get_string("target_role")
        .map_err(|_| RedeemInviteError::DbUnavailable)?;
    let target_role =
        parse_grantable_role_str(&target_role_str).ok_or(RedeemInviteError::Invalid)?;
    let issued_by_pubkey = invite_row
        .try_get_string("issued_by_pubkey")
        .map_err(|_| RedeemInviteError::DbUnavailable)?;
    let issued_at_unix = invite_row
        .try_get_i64("issued_at_unix")
        .map_err(|_| RedeemInviteError::DbUnavailable)?;
    let expires_at_unix = invite_row
        .try_get_i64("expires_at_unix")
        .map_err(|_| RedeemInviteError::DbUnavailable)?;
    let max_uses = invite_row
        .try_get_i32("max_uses")
        .map_err(|_| RedeemInviteError::DbUnavailable)?;

    let issuer_row = tx
        .fetch_optional(
            "SELECT roles_json, is_banned FROM community_members \
             WHERE pubkey_hex64 = ?1 LIMIT 1",
            &[BindParam::Text(&issued_by_pubkey)],
        )
        .await
        .map_err(|_| RedeemInviteError::DbUnavailable)?
        .ok_or(RedeemInviteError::Invalid)?;

    let issuer_banned = issuer_row
        .try_get_i32("is_banned")
        .map_err(|_| RedeemInviteError::DbUnavailable)?;
    if issuer_banned != 0 {
        return Err(RedeemInviteError::Invalid);
    }
    let issuer_roles_json = issuer_row
        .try_get_string("roles_json")
        .map_err(|_| RedeemInviteError::DbUnavailable)?;
    let issuer_roles: Vec<CommunityRole> =
        serde_json::from_str(&issuer_roles_json).map_err(|_| RedeemInviteError::Invalid)?;
    let is_physical_qr_invite = target_role == CommunityRole::Neighbor
        && max_uses == 1
        && expires_at_unix.saturating_sub(issued_at_unix) == PHYSICAL_QR_TTL_SECONDS;
    let issuer_authorized = if is_physical_qr_invite {
        can_role_issue_physical_qr(&issuer_roles)
    } else {
        steward_can_issue_role(&issuer_roles, target_role)
    };
    if !issuer_authorized {
        return Err(RedeemInviteError::Invalid);
    }

    // 4b. Check optional shop-linked storefront binding (`ADR-0007` §10.2)
    let shop_link_row = tx
        .fetch_optional(
            "SELECT osm_node_id, shop_name, shop_category, public_shop_lat_e5, public_shop_lon_e5, landmark_label \
             FROM admission_invite_shop_links WHERE code_sha256 = ?1 LIMIT 1",
            &[BindParam::Text(code_sha256)],
        )
        .await
        .map_err(|_| RedeemInviteError::DbUnavailable)?;

    let shop_link = if let Some(row) = shop_link_row {
        // Re-verify single-use verified_merchant invariant fail-closed
        if target_role != CommunityRole::VerifiedMerchant || max_uses != 1 {
            return Err(RedeemInviteError::Invalid);
        }
        let osm_node_id = row
            .try_get_opt_i64("osm_node_id")
            .map_err(|_| RedeemInviteError::DbUnavailable)?;
        let shop_name = row
            .try_get_string("shop_name")
            .map_err(|_| RedeemInviteError::DbUnavailable)?;
        let shop_category = row
            .try_get_string("shop_category")
            .map_err(|_| RedeemInviteError::DbUnavailable)?;
        let public_shop_lat_e5 = row
            .try_get_i32("public_shop_lat_e5")
            .map_err(|_| RedeemInviteError::DbUnavailable)?;
        let public_shop_lon_e5 = row
            .try_get_i32("public_shop_lon_e5")
            .map_err(|_| RedeemInviteError::DbUnavailable)?;
        let landmark_label = row
            .try_get_string("landmark_label")
            .map_err(|_| RedeemInviteError::DbUnavailable)?;

        // SEC-SF-02 Anti-hijack & zero-overwrite check: abort tx (without consuming invite!) if:
        // (a) redeemer already owns ANY row in verified_merchant_storefronts, OR
        // (b) osm_node_id (when Some) is already claimed by ANY merchant.
        let redeemer_owns_storefront = tx
            .fetch_optional(
                "SELECT 1 FROM verified_merchant_storefronts WHERE merchant_pubkey = ?1 LIMIT 1",
                &[BindParam::Text(claimant_pubkey)],
            )
            .await
            .map_err(|_| RedeemInviteError::DbUnavailable)?
            .is_some();
        if redeemer_owns_storefront {
            return Err(RedeemInviteError::ShopAlreadyClaimed);
        }

        if let Some(nid) = osm_node_id {
            let claimed_row = tx
                .fetch_optional(
                    "SELECT merchant_pubkey FROM verified_merchant_storefronts WHERE osm_node_id = ?1 LIMIT 1",
                    &[BindParam::I64(nid)],
                )
                .await
                .map_err(|_| RedeemInviteError::DbUnavailable)?;
            if claimed_row.is_some() {
                return Err(RedeemInviteError::ShopAlreadyClaimed);
            }
        }

        Some((
            osm_node_id,
            shop_name,
            shop_category,
            public_shop_lat_e5,
            public_shop_lon_e5,
            landmark_label,
        ))
    } else {
        None
    };

    // 5. Record claim row
    tx.execute(
        "INSERT INTO admission_invite_claims (code_sha256, claimant_pubkey, claimed_at_unix) \
         VALUES (?1, ?2, ?3)",
        &[
            BindParam::Text(code_sha256),
            BindParam::Text(claimant_pubkey),
            BindParam::I64(now_unix),
        ],
    )
    .await
    .map_err(|_| RedeemInviteError::DbUnavailable)?;

    // 6. Merge-upsert `community_members` preserving cohorts, payout pins & delegated_shop_pubkey (`SEC-M22B-SPEC-03`)
    let (merged_roles, enrolled_cohorts) = match existing_parsed {
        Some((existing_roles, existing_cohorts)) => {
            let merged = merge_admitted_roles(&existing_roles, target_role);
            let merged_json =
                serde_json::to_string(&merged).map_err(|_| RedeemInviteError::DbUnavailable)?;
            let affected = tx
                .execute(
                    "UPDATE community_members \
                     SET roles_json = ?1, updated_at_unix = ?2 \
                     WHERE pubkey_hex64 = ?3 AND is_banned = 0",
                    &[
                        BindParam::Text(&merged_json),
                        BindParam::I64(now_unix),
                        BindParam::Text(claimant_pubkey),
                    ],
                )
                .await
                .map_err(|_| RedeemInviteError::DbUnavailable)?;
            if affected != 1 {
                return Err(RedeemInviteError::Invalid);
            }
            (merged, existing_cohorts)
        }
        None => {
            let initial_roles = vec![target_role];
            let roles_json = serde_json::to_string(&initial_roles)
                .map_err(|_| RedeemInviteError::DbUnavailable)?;
            tx.execute(
                "INSERT INTO community_members \
                 (pubkey_hex64, roles_json, enrolled_cohorts_json, admitted_at_unix, updated_at_unix, is_banned) \
                 VALUES (?1, ?2, '[]', ?3, ?3, 0)",
                &[
                    BindParam::Text(claimant_pubkey),
                    BindParam::Text(&roles_json),
                    BindParam::I64(now_unix),
                ],
            )
            .await
            .map_err(|_| RedeemInviteError::DbUnavailable)?;
            (initial_roles, Vec::new())
        }
    };

    // 6b. Atomically insert `verified_merchant_storefronts` if shop-linked (`ADR-0007` §10.2;
    //     plain INSERT guarantees zero silent storefront overwrite or `osm_node_id` detachment, `SEC-SF-02`)
    let is_shop_linked = if let Some((
        osm_node_id,
        shop_name,
        shop_category,
        public_shop_lat_e5,
        public_shop_lon_e5,
        landmark_label,
    )) = shop_link
    {
        if let Err(err) = tx
            .execute(
                "INSERT INTO verified_merchant_storefronts \
                 (merchant_pubkey, community_slug, public_shop_lat_e5, public_shop_lon_e5, \
                  landmark_label, shop_name, shop_category, publish_public_pin, osm_node_id, \
                  osm_sync_consent, updated_at_unix) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, 0, ?9)",
                &[
                    BindParam::Text(claimant_pubkey),
                    BindParam::Text(community_slug),
                    BindParam::I32(public_shop_lat_e5),
                    BindParam::I32(public_shop_lon_e5),
                    BindParam::Text(&landmark_label),
                    BindParam::Text(&shop_name),
                    BindParam::Text(&shop_category),
                    BindParam::OptI64(osm_node_id),
                    BindParam::I64(now_unix),
                ],
            )
            .await
        {
            let lower = err.to_string().to_ascii_lowercase();
            if lower.contains("unique")
                || lower.contains("duplicate")
                || lower.contains("primary key")
            {
                return Err(RedeemInviteError::ShopAlreadyClaimed);
            }
            return Err(RedeemInviteError::DbUnavailable);
        }
        true
    } else {
        false
    };

    // 7. Append hash-chained `moderation_audit_log` (`NEG-12`, `ADR-0007` §10.2)
    let target_ref = format!("member:{claimant_pubkey}:invite:{}", &code_sha256[..12]);
    let reason_code = format!("ADMITTED_ROLE_{}", role_to_audit_upper(target_role));
    let audit_action = if is_shop_linked {
        "INVITE_REDEEMED_SHOP_LINKED"
    } else {
        "INVITE_REDEEMED"
    };
    append_audit_log_in_tx(
        tx,
        &issued_by_pubkey,
        audit_action,
        &target_ref,
        &reason_code,
        now_unix,
        trace_id,
    )
    .await
    .map_err(|_| RedeemInviteError::DbUnavailable)?;

    Ok(RedeemedMemberUpdate {
        target_role,
        merged_roles,
        enrolled_cohorts,
    })
}

/// Atomically revokes an active invite inside an active write tx, enforcing Moderator hierarchy
/// and idempotent `WHERE revoked = 0` (`0` duplicate `INVITE_REVOKED` audit rows!).
pub async fn revoke_invite_in_tx(
    tx: &mut RelayDbTx<'_>,
    caller_pubkey: &str,
    caller_roles: &[CommunityRole],
    code_sha256: &str,
    now_unix: i64,
    trace_id: &str,
) -> Result<(), RevokeInviteError> {
    revoke_invite_in_tx_with_reason(
        tx,
        caller_pubkey,
        caller_roles,
        code_sha256,
        "STEWARD_INVITE_REVOKED",
        now_unix,
        trace_id,
    )
    .await
}

/// Atomically revokes an active invite inside an active write tx with an explicit audit `reason_code`.
pub async fn revoke_invite_in_tx_with_reason(
    tx: &mut RelayDbTx<'_>,
    caller_pubkey: &str,
    caller_roles: &[CommunityRole],
    code_sha256: &str,
    reason_code: &str,
    now_unix: i64,
    trace_id: &str,
) -> Result<(), RevokeInviteError> {
    let Some(invite_row) = tx
        .fetch_optional(
            "SELECT issued_by_pubkey, revoked FROM admission_invites \
             WHERE code_sha256 = ?1 LIMIT 1",
            &[BindParam::Text(code_sha256)],
        )
        .await
        .map_err(|_| RevokeInviteError::DbUnavailable)?
    else {
        return Err(RevokeInviteError::NotFoundOrAlreadyRevoked);
    };

    let revoked_flag = invite_row
        .try_get_i32("revoked")
        .map_err(|_| RevokeInviteError::DbUnavailable)?;
    if revoked_flag != 0 {
        return Err(RevokeInviteError::NotFoundOrAlreadyRevoked);
    }

    let issued_by_pubkey = invite_row
        .try_get_string("issued_by_pubkey")
        .map_err(|_| RevokeInviteError::DbUnavailable)?;

    if !caller_roles
        .iter()
        .any(|r| matches!(r, CommunityRole::Owner | CommunityRole::BoardAdmin))
    {
        let issuer_roles_opt = if caller_pubkey == issued_by_pubkey {
            None
        } else {
            let issuer_row = tx
                .fetch_optional(
                    "SELECT roles_json FROM community_members WHERE pubkey_hex64 = ?1 LIMIT 1",
                    &[BindParam::Text(&issued_by_pubkey)],
                )
                .await
                .map_err(|_| RevokeInviteError::DbUnavailable)?;
            match issuer_row {
                Some(r) => {
                    let json = r
                        .try_get_string("roles_json")
                        .map_err(|_| RevokeInviteError::DbUnavailable)?;
                    serde_json::from_str::<Vec<CommunityRole>>(&json).ok()
                }
                None => None,
            }
        };
        if !steward_can_revoke_invite(
            caller_pubkey,
            caller_roles,
            &issued_by_pubkey,
            issuer_roles_opt.as_deref(),
        ) {
            return Err(RevokeInviteError::Forbidden);
        }
    }

    let affected = tx
        .execute(
            "UPDATE admission_invites SET revoked = 1 WHERE code_sha256 = ?1 AND revoked = 0",
            &[BindParam::Text(code_sha256)],
        )
        .await
        .map_err(|_| RevokeInviteError::DbUnavailable)?;
    if affected == 0 {
        return Err(RevokeInviteError::NotFoundOrAlreadyRevoked);
    }

    let target_ref = format!("invite:{}", &code_sha256[..12]);
    append_audit_log_in_tx(
        tx,
        caller_pubkey,
        "INVITE_REVOKED",
        &target_ref,
        reason_code,
        now_unix,
        trace_id,
    )
    .await
    .map_err(|_| RevokeInviteError::DbUnavailable)?;

    Ok(())
}

/// Validated, redacted configuration for the `FROM scratch` CLI `relay-server --issue-invite` subcommand
/// (`ARCH-M2S2B-001` §2.4, `SEC-M22B-SPEC-04`, `QA-M22B-05`).
pub struct IssueInviteCliConfig {
    database_url: Zeroizing<String>,
    pub owner_pubkey: String,
    pub canonical_wss_url: String,
    pub relay_host: String,
    pub target_role: CommunityRole,
    pub max_uses: u32,
    pub ttl_seconds: u64,
}

impl IssueInviteCliConfig {
    #[must_use]
    pub fn database_url(&self) -> &str {
        self.database_url.as_str()
    }
}

impl fmt::Debug for IssueInviteCliConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssueInviteCliConfig")
            .field("database_url", &"<REDACTED_DATABASE_URL>")
            .field("owner_pubkey", &self.owner_pubkey)
            .field("canonical_wss_url", &self.canonical_wss_url)
            .field("relay_host", &self.relay_host)
            .field("target_role", &self.target_role)
            .field("max_uses", &self.max_uses)
            .field("ttl_seconds", &self.ttl_seconds)
            .finish()
    }
}

fn cli_cfg_err(code: ErrorCode, detail: &'static str) -> DomainError {
    DomainError::new(code, "relay-server::cli_issue_invite", "cli-issue-invite").with_detail(detail)
}

fn parse_canonical_owner_pubkey(raw: &str) -> Result<String, DomainError> {
    if raw.contains('\u{FFFD}')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(cli_cfg_err(
            ErrorCode::RelayFailClosedMisconfigured,
            "OWNER_PUBKEY contains forbidden control or non-UTF-8 characters",
        ));
    }
    let normalized = raw.trim().to_ascii_lowercase();
    if !is_canonical_hex64(&normalized) {
        return Err(cli_cfg_err(
            ErrorCode::RelayFailClosedMisconfigured,
            "OWNER_PUBKEY must be canonical 64-char hex",
        ));
    }
    Ok(normalized)
}

fn parse_canonical_relay_url_and_host(raw: &str) -> Result<(String, String), DomainError> {
    if raw.is_empty()
        || raw != raw.trim()
        || !raw.is_ascii()
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(cli_cfg_err(
            ErrorCode::RelayFailClosedMisconfigured,
            "canonical relay wss:// URL failed whitespace/ASCII hygiene",
        ));
    }
    let lowered = raw.to_ascii_lowercase();
    let canonical = canonicalize_wss_relay_url(&lowered, "cli-issue-invite").map_err(|_| {
        cli_cfg_err(
            ErrorCode::RelayFailClosedMisconfigured,
            "canonical relay URL must be a valid wss:// origin",
        )
    })?;
    let host = extract_strict_origin_host(&canonical, "wss://", "cli-issue-invite").map_err(|_| {
        cli_cfg_err(
            ErrorCode::RelayFailClosedMisconfigured,
            "canonical relay URL host must be a valid bare public FQDN",
        )
    })?;
    Ok((format!("wss://{host}"), host))
}

/// Pure injectable CLI parser for `relay-server --issue-invite` (`ARCH-M2S2B-001` §2.4).
/// - Returns `Ok(None)` if `--issue-invite` is absent (unless conflicting flags such as `--role` are passed!).
/// - Rejects `--healthcheck` combined with `--issue-invite`, unknown/duplicate flags, non-grantable roles,
///   out-of-bounds `max_uses`/`ttl_seconds`, missing/conflicting env vars, and LNURL pubkey collisions
///   with ZERO raw argument, env value, or DSN echo!
pub fn parse_issue_invite_cli<F: Fn(&str) -> Option<String>>(
    args: &[String],
    get_env: F,
) -> Result<Option<IssueInviteCliConfig>, DomainError> {
    let has_issue_flag = args.iter().any(|a| a == "--issue-invite");
    let has_healthcheck_flag = args.iter().any(|a| a == "--healthcheck");

    if has_issue_flag && has_healthcheck_flag {
        return Err(cli_cfg_err(
            ErrorCode::RelayFailClosedMisconfigured,
            "conflicting CLI flags: --issue-invite and --healthcheck cannot be combined",
        ));
    }

    if !has_issue_flag {
        if args
            .iter()
            .any(|a| matches!(a.as_str(), "--role" | "--max-uses" | "--ttl-seconds"))
        {
            return Err(cli_cfg_err(
                ErrorCode::RelayFailClosedMisconfigured,
                "invite option flags require --issue-invite",
            ));
        }
        return Ok(None);
    }

    let mut seen_issue_invite = false;
    let mut target_role: Option<CommunityRole> = None;
    let mut max_uses: Option<u32> = None;
    let mut ttl_seconds: Option<u64> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--issue-invite" => {
                if seen_issue_invite {
                    return Err(cli_cfg_err(
                        ErrorCode::RelayFailClosedMisconfigured,
                        "duplicate --issue-invite flag",
                    ));
                }
                seen_issue_invite = true;
                idx += 1;
            }
            "--role" => {
                if target_role.is_some() {
                    return Err(cli_cfg_err(
                        ErrorCode::RelayFailClosedMisconfigured,
                        "duplicate --role flag",
                    ));
                }
                let val = args.get(idx + 1).ok_or_else(|| {
                    cli_cfg_err(
                        ErrorCode::AdmissionInviteMalformed,
                        "--role flag requires a value",
                    )
                })?;
                let parsed = parse_grantable_role_str(val).ok_or_else(|| {
                    cli_cfg_err(
                        ErrorCode::AdmissionInviteMalformed,
                        "--role must be one of probation_member, neighbor, program_member, verified_merchant, educator",
                    )
                })?;
                target_role = Some(parsed);
                idx += 2;
            }
            "--max-uses" => {
                if max_uses.is_some() {
                    return Err(cli_cfg_err(
                        ErrorCode::RelayFailClosedMisconfigured,
                        "duplicate --max-uses flag",
                    ));
                }
                let val = args.get(idx + 1).ok_or_else(|| {
                    cli_cfg_err(
                        ErrorCode::AdmissionInviteMalformed,
                        "--max-uses flag requires an integer value",
                    )
                })?;
                let parsed = val.parse::<u32>().map_err(|_| {
                    cli_cfg_err(
                        ErrorCode::AdmissionInviteMalformed,
                        "--max-uses must be an integer within 1..=100",
                    )
                })?;
                if !(1..=MAX_ADMISSION_INVITE_USES).contains(&parsed) {
                    return Err(cli_cfg_err(
                        ErrorCode::AdmissionInviteMalformed,
                        "--max-uses must be within 1..=100",
                    ));
                }
                max_uses = Some(parsed);
                idx += 2;
            }
            "--ttl-seconds" => {
                if ttl_seconds.is_some() {
                    return Err(cli_cfg_err(
                        ErrorCode::RelayFailClosedMisconfigured,
                        "duplicate --ttl-seconds flag",
                    ));
                }
                let val = args.get(idx + 1).ok_or_else(|| {
                    cli_cfg_err(
                        ErrorCode::AdmissionInviteMalformed,
                        "--ttl-seconds flag requires an integer value",
                    )
                })?;
                let parsed = val.parse::<u64>().map_err(|_| {
                    cli_cfg_err(
                        ErrorCode::AdmissionInviteMalformed,
                        "--ttl-seconds must be an integer within 300..=604800",
                    )
                })?;
                if !(MIN_ADMISSION_INVITE_TTL_SECONDS..=MAX_ADMISSION_INVITE_TTL_SECONDS)
                    .contains(&parsed)
                {
                    return Err(cli_cfg_err(
                        ErrorCode::AdmissionInviteMalformed,
                        "--ttl-seconds must be within 300..=604800",
                    ));
                }
                ttl_seconds = Some(parsed);
                idx += 2;
            }
            _ => {
                return Err(cli_cfg_err(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "unknown or unexpected CLI flag for --issue-invite",
                ));
            }
        }
    }

    // Validate PCA_DATABASE_URL strictly via validate_database_url_policy (zero raw echo!)
    let db_url = get_env("PCA_DATABASE_URL").ok_or_else(|| {
        cli_cfg_err(
            ErrorCode::RelayFailClosedMisconfigured,
            "PCA_DATABASE_URL is required for --issue-invite",
        )
    })?;
    validate_database_url_policy(&db_url, "cli-issue-invite")?;

    // Validate OWNER_PUBKEY / PCA_OWNER_PUBKEY (accept either, or both when canonically equal!)
    let owner_a = get_env("OWNER_PUBKEY");
    let owner_b = get_env("PCA_OWNER_PUBKEY");
    let owner_pubkey = match (owner_a, owner_b) {
        (Some(a), Some(b)) => {
            let ca = parse_canonical_owner_pubkey(&a)?;
            let cb = parse_canonical_owner_pubkey(&b)?;
            if ca != cb {
                return Err(cli_cfg_err(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "conflicting OWNER_PUBKEY and PCA_OWNER_PUBKEY environment variables",
                ));
            }
            ca
        }
        (Some(a), None) => parse_canonical_owner_pubkey(&a)?,
        (None, Some(b)) => parse_canonical_owner_pubkey(&b)?,
        (None, None) => {
            return Err(cli_cfg_err(
                ErrorCode::RelayFailClosedMisconfigured,
                "OWNER_PUBKEY or PCA_OWNER_PUBKEY is required for --issue-invite",
            ));
        }
    };

    // Fail closed on malformed PCA_LNURL_* OR collision between OWNER_PUBKEY and LNURL service keys (`SEC-P4S6-SPEC-06`, `SEC-M23-03`)
    let parsed_lnurl = parse_lnurl_env_config(&get_env, "cli-issue-invite")?;
    if parsed_lnurl.platform_lnurl_nostr_pubkey.as_deref() == Some(owner_pubkey.as_str()) {
        return Err(cli_cfg_err(
            ErrorCode::RelayFailClosedMisconfigured,
            "OWNER_PUBKEY must not collide with configured PCA_PLATFORM_LNURL_NOSTR_PUBKEY",
        ));
    }
    if let Some(ref lp) = parsed_lnurl.profile {
        if lp.authoritative_lnurl_nostr_pubkey == owner_pubkey
            || lp.zap_receipt_publisher_pubkey.as_deref() == Some(owner_pubkey.as_str())
        {
            return Err(cli_cfg_err(
                ErrorCode::RelayFailClosedMisconfigured,
                "OWNER_PUBKEY must not collide with configured PCA_LNURL_* service pubkey",
            ));
        }
    }

    // Validate PCA_CANONICAL_WSS_URL / PCA_RELAY_URL (accept either, or both when canonically identical!)
    let wss_a = get_env("PCA_CANONICAL_WSS_URL");
    let wss_b = get_env("PCA_RELAY_URL");
    let (canonical_wss_url, relay_host) = match (wss_a, wss_b) {
        (Some(a), Some(b)) => {
            let (ca, ha) = parse_canonical_relay_url_and_host(&a)?;
            let (cb, _hb) = parse_canonical_relay_url_and_host(&b)?;
            if ca != cb {
                return Err(cli_cfg_err(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "conflicting PCA_CANONICAL_WSS_URL and PCA_RELAY_URL environment variables",
                ));
            }
            (ca, ha)
        }
        (Some(a), None) => parse_canonical_relay_url_and_host(&a)?,
        (None, Some(b)) => parse_canonical_relay_url_and_host(&b)?,
        (None, None) => {
            return Err(cli_cfg_err(
                ErrorCode::RelayFailClosedMisconfigured,
                "PCA_CANONICAL_WSS_URL or PCA_RELAY_URL is required for --issue-invite",
            ));
        }
    };

    Ok(Some(IssueInviteCliConfig {
        database_url: Zeroizing::new(db_url),
        owner_pubkey,
        canonical_wss_url,
        relay_host,
        target_role: target_role.unwrap_or(CommunityRole::Neighbor),
        max_uses: max_uses.unwrap_or(DEFAULT_ADMISSION_INVITE_MAX_USES),
        ttl_seconds: ttl_seconds.unwrap_or(DEFAULT_ADMISSION_INVITE_TTL_SECONDS),
    }))
}

/// Executes `relay-server --issue-invite` inside a serialized write transaction (`begin_write_tx`):
/// - Bootstraps `cfg.owner_pubkey` as `[Owner]` ONLY when `community_members` is completely empty.
/// - Otherwise strictly requires `cfg.owner_pubkey` to exist in `community_members` with `is_banned == 0`
///   and `Owner` role (fails closed if a different Owner exists or `owner_pubkey` is banned/non-Owner!).
/// - Enforces `MAX_ACTIVE_ADMISSION_INVITES = 1_000`, inserts SHA-256 hash, appends `INVITE_ISSUED`
///   (`CLI_INVITE_ISSUED`) to `moderation_audit_log`, commits, and returns `IssuedInviteOutput`.
pub async fn run_issue_invite(
    pool: &RelayDbPool,
    cfg: &IssueInviteCliConfig,
    clock: &dyn ClockPort,
    entropy: &dyn EntropyPort,
    trace_id: &str,
) -> Result<IssuedInviteOutput, DomainError> {
    let now = clock.now_unix();
    let mut tx = pool.begin_write_tx().await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed starting serialized write transaction for --issue-invite")
    })?;

    let member_count = tx
        .fetch_scalar_i64("SELECT COUNT(*) FROM community_members", &[])
        .await
        .map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed counting community_members")
        })?;

    if member_count == 0 {
        let owner_roles_json =
            serde_json::to_string(&[CommunityRole::Owner]).map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            })?;
        tx.execute(
            "INSERT INTO community_members \
             (pubkey_hex64, roles_json, enrolled_cohorts_json, admitted_at_unix, updated_at_unix, is_banned) \
             VALUES (?1, ?2, '[]', ?3, ?3, 0)",
            &[
                BindParam::Text(&cfg.owner_pubkey),
                BindParam::Text(&owner_roles_json),
                BindParam::I64(now),
            ],
        )
        .await
        .map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed bootstrapping Owner row in empty community_members table")
        })?;
    } else {
        let Some(owner_row) = tx
            .fetch_optional(
                "SELECT roles_json, is_banned FROM community_members WHERE pubkey_hex64 = ?1 LIMIT 1",
                &[BindParam::Text(&cfg.owner_pubkey)],
            )
            .await
            .map_err(|_| {
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed verifying Owner in community_members")
            })?
        else {
            let _ = tx.rollback().await;
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("configured OWNER_PUBKEY is not present in non-empty community_members"));
        };
        let is_banned = owner_row.try_get_i32("is_banned").map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
        })?;
        let roles_json = owner_row.try_get_string("roles_json").map_err(|_| {
            DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
        })?;
        let roles: Vec<CommunityRole> = serde_json::from_str(&roles_json).unwrap_or_default();
        if is_banned != 0 || !roles.contains(&CommunityRole::Owner) {
            let _ = tx.rollback().await;
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("configured OWNER_PUBKEY is banned or lacks Owner role"));
        }
    }

    let issued = match issue_invite_in_tx(
        &mut tx,
        &cfg.owner_pubkey,
        &cfg.relay_host,
        cfg.target_role,
        cfg.max_uses,
        cfg.ttl_seconds,
        "CLI_INVITE_ISSUED",
        now,
        entropy,
        trace_id,
    )
    .await
    {
        Ok(out) => out,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    tx.commit().await.map_err(|_| {
        DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
            .with_detail("failed committing --issue-invite write transaction")
    })?;

    Ok(issued)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn grantable_roles_and_rbac_matrix_enforce_zero_escalation() {
        for ok in [
            CommunityRole::ProbationMember,
            CommunityRole::Neighbor,
            CommunityRole::ProgramMember,
            CommunityRole::VerifiedMerchant,
            CommunityRole::Educator,
        ] {
            assert!(is_grantable_invite_role(ok));
            let s = grantable_role_to_db_str(ok).unwrap();
            assert_eq!(parse_grantable_role_str(s), Some(ok));
            assert!(steward_can_issue_role(&[CommunityRole::Owner], ok));
            assert!(steward_can_issue_role(&[CommunityRole::BoardAdmin], ok));
        }

        for forbidden in [
            CommunityRole::Owner,
            CommunityRole::BoardAdmin,
            CommunityRole::Moderator,
            CommunityRole::ShopManager,
            CommunityRole::CashierPos,
            CommunityRole::Tourist,
        ] {
            assert!(!is_grantable_invite_role(forbidden));
            assert!(grantable_role_to_db_str(forbidden).is_none());
            assert!(!steward_can_issue_role(&[CommunityRole::Owner], forbidden));
            assert!(!steward_can_issue_role(&[CommunityRole::BoardAdmin], forbidden));
            assert!(!steward_can_issue_role(&[CommunityRole::Moderator], forbidden));
        }
        assert!(parse_grantable_role_str("tourist").is_none());
        assert_eq!(role_to_audit_upper(CommunityRole::Tourist), "TOURIST");

        // Moderator strictly restricted to probation_member | neighbor
        assert!(steward_can_issue_role(
            &[CommunityRole::Moderator],
            CommunityRole::ProbationMember
        ));
        assert!(steward_can_issue_role(
            &[CommunityRole::Moderator],
            CommunityRole::Neighbor
        ));
        for blocked_for_mod in [
            CommunityRole::ProgramMember,
            CommunityRole::VerifiedMerchant,
            CommunityRole::Educator,
        ] {
            assert!(!steward_can_issue_role(
                &[CommunityRole::Moderator],
                blocked_for_mod
            ));
        }
    }

    #[test]
    fn merge_admitted_roles_strips_probation_on_promotion_and_never_downgrades() {
        assert_eq!(
            merge_admitted_roles(&[CommunityRole::ProbationMember], CommunityRole::Neighbor),
            vec![CommunityRole::Neighbor]
        );
        assert_eq!(
            merge_admitted_roles(
                &[CommunityRole::ProbationMember],
                CommunityRole::VerifiedMerchant
            ),
            vec![CommunityRole::VerifiedMerchant]
        );
        assert_eq!(
            merge_admitted_roles(&[CommunityRole::Owner], CommunityRole::Educator),
            vec![CommunityRole::Owner, CommunityRole::Educator]
        );
        // Never downgrade a Neighbor or Owner to ProbationMember!
        assert_eq!(
            merge_admitted_roles(&[CommunityRole::Neighbor], CommunityRole::ProbationMember),
            vec![CommunityRole::Neighbor]
        );
        assert_eq!(
            merge_admitted_roles(&[CommunityRole::Owner], CommunityRole::ProbationMember),
            vec![CommunityRole::Owner]
        );
    }

    #[test]
    fn rate_limiter_is_dual_keyed_backward_clock_drift_safe_and_recovers_after_901s() {
        let mut lim = AdmissionClaimRateLimiter::new();
        let t0 = 1_700_000_000i64;
        for i in 0..5 {
            assert!(lim.check_ip_allowed("198.51.100.1", t0 + i));
            assert!(lim.check_actor_allowed("actor_a", t0 + i));
            lim.record_dual_failure("actor_a", "198.51.100.1", t0 + i);
        }
        assert!(!lim.check_ip_allowed("198.51.100.1", t0 + 5));
        assert!(!lim.check_actor_allowed("actor_a", t0 + 5));
        // Backward clock drift must NEVER clear failures early!
        assert!(!lim.check_actor_allowed("actor_a", t0 - 100));
        assert!(!lim.check_ip_allowed("198.51.100.1", t0 - 100));
        // Independent IP / actor remain unaffected
        assert!(lim.check_ip_allowed("198.51.100.2", t0 + 5));
        assert!(lim.check_actor_allowed("actor_b", t0 + 5));
        // Still blocked at +900s from last failure (`t0 + 4 + 900`)
        assert!(!lim.check_actor_allowed("actor_a", t0 + 900));
        // Recovers cleanly at +901s after all failures (`t0 + 4 + 901`)
        assert!(lim.check_actor_allowed("actor_a", t0 + 905));
        assert!(lim.check_ip_allowed("198.51.100.1", t0 + 905));
    }
}
