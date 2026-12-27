//! Tier-1 Self-Hosted Kijiji Community Admin Dashboard API (`services/relay-server/src/admin_api/mod.rs`,
//! `ADR-0006` §4.3 & §12 Amendment 5, `ADR-0007` §9 Amendment 1).
//!
//! Security & Privacy Invariants:
//! - Zero cookies, zero passwords, zero `nsec` custody (`SEC-P2-001`, `OQ-008`).
//! - Dual passwordless login: `NIP-07` (`window.nostr` + fresh per-mutation `NIP-98`) AND
//!   Same-Relay Kijiji App Workshop QR Login (`qr-challenge` -> `qr-resolve` -> `qr-approve` -> `qr-poll`).
//! - `poll_secret` NEVER appears inside `qr_uri` or `short_code` (`ADR-0006` §12.1).
//! - Volatile RAM sessions (`<= 256` active, `300 s` idle / `900 s` absolute TTL via `ClockPort`)
//!   keyed strictly by `SHA-256(adm_<32lowerhex>)` and compared in constant time (`subtle::ConstantTimeEq`).
//! - Live `community_members` RBAC & non-banned re-check on EVERY request; immediate session
//!   eviction + synchronous `live_revocation` WS `CLOSED` teardown on ban or role downgrade.
//! - Strict `FF_ADMIN_API_WRITES_ENABLED` kill switch (`503`), zero query params (`400`),
//!   strict `Origin` + `Sec-Fetch-Site: same-origin` CSRF check (`403`), `Cache-Control: no-store`,
//!   `X-Content-Type-Options: nosniff`, and hash-chained `moderation_audit_log` on every mutation.

mod avatars;
mod chats;
mod classroom;
mod governance_sign;
mod merchant_claims;
mod profile;
mod townsquare;

pub(crate) use classroom::canonicalize_pinned_classroom_cover_url;
pub(crate) use profile::{
    validate_bcp47_language_tag, validate_currency_code, validate_profile_text_field,
};
pub use classroom::{
    ADMIN_SIGN_REQUEST_TTL_SECONDS, CLASSROOM_ADMIN_MAX_BODY_BYTES, CLASSROOM_COVER_MAX_BYTES,
    CLASSROOM_MEDIA_AUDIO_MAX_BYTES, CLASSROOM_MEDIA_IMAGE_MAX_BYTES,
    CLASSROOM_MEDIA_UPLOAD_MAX_INFLIGHT, CLASSROOM_MEDIA_UPLOAD_MAX_PER_MIN,
    MAX_GLOBAL_CLASSROOM_DELETE_SIGN_REQUESTS, MAX_PENDING_SIGN_REQUESTS_PER_PUBKEY,
};
pub use governance_sign::{
    GOVERNANCE_ADMIN_MAX_BODY_BYTES, GOVERNANCE_SIGN_REQUEST_TTL_SECONDS,
    MAX_PENDING_GOV_SIGN_REQUESTS_PER_PUBKEY,
};
pub use profile::{EffectiveCommunityProfileConfig, ADMIN_PROFILE_MEDIA_MAX_BYTES};
pub use townsquare::{
    townsquare_report_signal_post_handler, MAX_TOWNSQUARE_REPORTS_PER_24H,
    TOWNSQUARE_REPORT_SIGNAL_MAX_BODY_BYTES,
};

use crate::{
    admission::{
        append_audit_log_in_tx, issue_invite_in_tx, parse_grantable_role_str,
        revoke_invite_in_tx_with_reason, RevokeInviteError, DEFAULT_ADMISSION_INVITE_MAX_USES,
        DEFAULT_ADMISSION_INVITE_TTL_SECONDS, MAX_ADMISSION_INVITE_TTL_SECONDS,
        MAX_ADMISSION_INVITE_USES, MIN_ADMISSION_INVITE_TTL_SECONDS,
    },
    auth_nip98::{verify_nip98_envelope_for_allowed_origins, Nip98ReplayCache},
    db::BindParam,
    map_merchants::{
        percent_encode_form_value, sync_osm_merchants_for_active_bbox, validate_plain_text_field,
        validate_shop_category,
    },
    map_tiles::{bbox_and_zoom_for_radius, AllowedMapRadius, EffectiveMapConfig},
    ws_transport::{extract_public_discovery_ip_key, RelayAppState},
};
use axum::{
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Extension, Json, Router,
};
use core_ports::EntropyPort;
use core_protocol_engine::{
    handles_and_profiles::is_canonical_hex64, moderation_and_blossom::sha256_hex,
};
use core_types::{CommunityRole, DomainError, ErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MODULE_BOUNDARY: &str = "relay-server::admin_api";

/// Maximum concurrent active volatile RAM admin sessions (`ADR-0006` §4.3, §12.1).
pub const MAX_ADMIN_ACTIVE_SESSIONS: usize = 256;
/// Server-enforced sliding idle timeout (`300 s`, via `ClockPort`).
pub const ADMIN_SESSION_IDLE_TTL_SECONDS: i64 = 300;
/// Server-enforced absolute session TTL (`900 s`, via `ClockPort`).
pub const ADMIN_SESSION_ABSOLUTE_TTL_SECONDS: i64 = 900;
/// Maximum concurrent pending Workshop QR login challenges (`<= 32`, overflow -> `429`).
pub const MAX_ADMIN_QR_CHALLENGES: usize = 32;
/// Workshop QR login challenge TTL (`90 s`, via `ClockPort`).
pub const ADMIN_QR_CHALLENGE_TTL_SECONDS: i64 = 90;
/// Maximum concurrent pending NIP-07 login challenges (`<= 64`, overflow -> `429`).
pub const MAX_ADMIN_NIP07_CHALLENGES: usize = 64;
/// NIP-07 login challenge TTL (`90 s`, via `ClockPort`).
pub const ADMIN_NIP07_CHALLENGE_TTL_SECONDS: i64 = 90;
/// Maximum HTTP request body bytes for `/api/v1/admin/*` endpoints (`16 KiB`).
pub const ADMIN_API_MAX_BODY_BYTES: usize = 16 * 1024;
/// Isolated admin NIP-98 replay cache capacity (`4_096` entries, `120 s` TTL).
pub const ADMIN_NIP98_REPLAY_MAX_ENTRIES: usize = 4_096;

const ADMIN_QR_IP_MAX_CHALLENGE_PER_MIN: usize = 30;
const ADMIN_QR_IP_MAX_POLL_PER_MIN: usize = 120;
const ADMIN_QR_IP_MAX_ENTRIES: usize = 4_096;
const ADMIN_QR_IP_ENTRY_TTL_SECONDS: i64 = 86_400;

/// Maximum failed 4-digit SAS verification attempts per QR challenge before auto-revocation (`SEC-SE-09`).
const MAX_ADMIN_QR_SAS_ATTEMPTS: u8 = 5;

/// Unambiguous 32-character alphabet (no `0/O/1/I`) for 8-char manual fallback `short_code`.
const SHORT_CODE_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Authentication provenance recorded in session state and hash-chained `moderation_audit_log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminAuthMethod {
    Nip07,
    QrApp,
}

impl AdminAuthMethod {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nip07 => "nip07",
            Self::QrApp => "qr_app",
        }
    }

    #[must_use]
    pub const fn audit_suffix(self) -> &'static str {
        match self {
            Self::Nip07 => "AUTH_METHOD_NIP07",
            Self::QrApp => "AUTH_METHOD_QR_APP",
        }
    }
}

/// Per-module capability flags derived live from active `community_members` roles (`ADR-0006` §4.3, §13.1, §15.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminCapabilities {
    pub map_read: bool,
    pub map_write: bool,
    pub osm_sync: bool,
    pub merchants_read: bool,
    pub merchants_write: bool,
    pub members_read: bool,
    pub members_manage_roles: bool,
    pub members_ban: bool,
    pub invites_read: bool,
    pub invites_write: bool,
    pub audit_log_read: bool,
    #[serde(default)]
    pub classroom_read: bool,
    #[serde(default)]
    pub classroom_write: bool,
    #[serde(default)]
    pub profile_read: bool,
    #[serde(default)]
    pub profile_write: bool,
    #[serde(default)]
    pub townsquare_read: bool,
    #[serde(default)]
    pub townsquare_moderate: bool,
    #[serde(default)]
    pub townsquare_announcements: bool,
    #[serde(default)]
    pub chats_read: bool,
    #[serde(default)]
    pub chats_moderate: bool,
    #[serde(default)]
    pub chats_manage: bool,
}

/// Returns `true` strictly for the 4 Admin Dashboard eligible roles (`ADR-0006` §4.3, §12.3).
#[must_use]
pub fn is_admin_dashboard_eligible(roles: &[CommunityRole]) -> bool {
    roles.iter().any(|r| {
        matches!(
            r,
            CommunityRole::Owner
                | CommunityRole::BoardAdmin
                | CommunityRole::Moderator
                | CommunityRole::Educator
        )
    })
}

#[must_use]
pub fn is_owner_or_board(roles: &[CommunityRole]) -> bool {
    roles
        .iter()
        .any(|r| matches!(r, CommunityRole::Owner | CommunityRole::BoardAdmin))
}

#[must_use]
pub fn capabilities_for_roles(roles: &[CommunityRole]) -> AdminCapabilities {
    let owner_or_board = is_owner_or_board(roles);
    let moderator = roles.contains(&CommunityRole::Moderator);
    let educator = roles.contains(&CommunityRole::Educator);
    let eligible = is_admin_dashboard_eligible(roles);
    let classroom_eligible = owner_or_board || educator;
    AdminCapabilities {
        map_read: eligible,
        map_write: owner_or_board,
        osm_sync: owner_or_board,
        merchants_read: eligible,
        merchants_write: owner_or_board,
        members_read: owner_or_board || moderator,
        members_manage_roles: owner_or_board,
        members_ban: owner_or_board || moderator,
        invites_read: owner_or_board || moderator,
        invites_write: owner_or_board,
        audit_log_read: owner_or_board || moderator,
        classroom_read: classroom_eligible,
        classroom_write: classroom_eligible,
        profile_read: eligible,
        profile_write: owner_or_board,
        townsquare_read: owner_or_board || moderator,
        townsquare_moderate: owner_or_board || moderator,
        townsquare_announcements: owner_or_board,
        chats_read: owner_or_board || moderator,
        chats_moderate: owner_or_board || moderator,
        chats_manage: owner_or_board,
    }
}

/// Volatile RAM session record keyed strictly by `SHA-256(session_token)`.
struct AdminSessionRecord {
    pubkey: String,
    csrf_token_hash: [u8; 32],
    auth_method: AdminAuthMethod,
    #[allow(dead_code)]
    created_at_unix: i64,
    last_seen_at_unix: i64,
    expires_at_unix: i64,
}

impl Drop for AdminSessionRecord {
    fn drop(&mut self) {
        self.csrf_token_hash.zeroize();
    }
}

/// One-time consumable payload returned strictly ONCE by `POST /api/v1/admin/auth/qr-poll`.
#[derive(Zeroize, ZeroizeOnDrop)]
struct ApprovedQrSessionPayload {
    session_token: String,
    csrf_token: String,
    pubkey: String,
    #[zeroize(skip)]
    roles: Vec<CommunityRole>,
    #[zeroize(skip)]
    capabilities: AdminCapabilities,
    #[zeroize(skip)]
    expires_at_unix: i64,
}

enum AdminQrChallengeState {
    Pending,
    Approving,
    Approved(ApprovedQrSessionPayload),
}

struct AdminQrChallengeRecord {
    challenge_id: String,
    short_code: String,
    poll_secret_hash: [u8; 32],
    sas_code: String,
    sas_attempts: u8,
    expires_at_unix: i64,
    state: AdminQrChallengeState,
}

impl Drop for AdminQrChallengeRecord {
    fn drop(&mut self) {
        self.poll_secret_hash.zeroize();
        self.sas_code.zeroize();
    }
}

struct AdminNip07ChallengeRecord {
    expires_at_unix: i64,
}

#[derive(Default)]
struct AdminIpRateLimiter {
    entries: HashMap<String, (i64, Vec<i64>)>,
}

impl AdminIpRateLimiter {
    fn try_consume(&mut self, ip_key: &str, now_unix: i64, max_per_min: usize) -> bool {
        if self.entries.len() >= ADMIN_QR_IP_MAX_ENTRIES && !self.entries.contains_key(ip_key) {
            self.entries.retain(|_, (last_seen, _)| {
                now_unix.saturating_sub(*last_seen) < ADMIN_QR_IP_ENTRY_TTL_SECONDS
            });
            if self.entries.len() >= ADMIN_QR_IP_MAX_ENTRIES {
                return false;
            }
        }
        let (last_seen, window) = self
            .entries
            .entry(ip_key.to_string())
            .or_insert_with(|| (now_unix, Vec::new()));
        *last_seen = now_unix;
        window.retain(|&ts| now_unix.saturating_sub(ts) < 60);
        if window.len() >= max_per_min {
            return false;
        }
        window.push(now_unix);
        true
    }
}

/// Volatile RAM state for Tier-1 Admin Dashboard API, owned by `RelayAppState`.
pub struct AdminApiState {
    sessions: Mutex<HashMap<[u8; 32], AdminSessionRecord>>,
    qr_challenges: Mutex<HashMap<String, AdminQrChallengeRecord>>,
    nip07_challenges: Mutex<HashMap<String, AdminNip07ChallengeRecord>>,
    nip98_replay: Mutex<Nip98ReplayCache>,
    qr_challenge_ip_limiter: Mutex<AdminIpRateLimiter>,
    qr_poll_ip_limiter: Mutex<AdminIpRateLimiter>,
    townsquare_report_limiter: Mutex<townsquare::TownsquareReportRateLimiter>,
    /// Bounded volatile RAM queue for `kind:5` permanent delete phone-sign requests (`ADR-0006` §17.2, `SEC-FB-03`).
    classroom_delete_sign_requests:
        Mutex<HashMap<String, classroom::PendingClassroomDeleteSignRequest>>,
    /// Bounded in-flight streaming upload concurrency guard (`Semaphore(2)`, `SEC-FB-01`).
    classroom_media_upload_semaphore: Arc<tokio::sync::Semaphore>,
    /// Volatile per-pubkey Classroom media upload rate limiter (`<= 20` uploads / `60 s`, `SEC-FB-01`).
    classroom_media_upload_rate_limiter: Mutex<classroom::ClassroomMediaUploadRateLimiter>,
    extra_allowed_origins: Vec<String>,
}

impl Default for AdminApiState {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

struct TouchedAdminSession {
    pubkey: String,
    auth_method: AdminAuthMethod,
    expires_at_unix: i64,
    session_hash_key: [u8; 32],
}

struct MintedAdminSession {
    session_token: Zeroizing<String>,
    csrf_token: Zeroizing<String>,
    expires_at_unix: i64,
}

impl AdminApiState {
    #[must_use]
    pub fn new(extra_allowed_origins: Vec<String>) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            qr_challenges: Mutex::new(HashMap::new()),
            nip07_challenges: Mutex::new(HashMap::new()),
            nip98_replay: Mutex::new(Nip98ReplayCache::new(ADMIN_NIP98_REPLAY_MAX_ENTRIES)),
            qr_challenge_ip_limiter: Mutex::new(AdminIpRateLimiter::default()),
            qr_poll_ip_limiter: Mutex::new(AdminIpRateLimiter::default()),
            townsquare_report_limiter: Mutex::new(townsquare::TownsquareReportRateLimiter::default()),
            classroom_delete_sign_requests: Mutex::new(HashMap::new()),
            classroom_media_upload_semaphore: Arc::new(tokio::sync::Semaphore::new(
                classroom::CLASSROOM_MEDIA_UPLOAD_MAX_INFLIGHT,
            )),
            classroom_media_upload_rate_limiter: Mutex::new(
                classroom::ClassroomMediaUploadRateLimiter::default(),
            ),
            extra_allowed_origins,
        }
    }

    /// Immediately evicts ALL active volatile RAM admin sessions AND pending RAM Classroom
    /// delete sign requests for `pubkey` (called on logout, ban, or role demotion — `SEC-FB-03`).
    pub fn evict_sessions_for_pubkey(&self, pubkey: &str) -> usize {
        if let Ok(mut del_map) = self.classroom_delete_sign_requests.lock() {
            del_map.retain(|_, rec| rec.author_pubkey != pubkey);
        }
        let Ok(mut map) = self.sessions.lock() else {
            return 0;
        };
        let before = map.len();
        map.retain(|_, rec| rec.pubkey != pubkey);
        before.saturating_sub(map.len())
    }

    /// Returns count of currently pending volatile RAM `kind:5` delete sign requests (for deterministic tests).
    #[must_use]
    pub fn pending_classroom_delete_sign_request_count(&self) -> usize {
        self.classroom_delete_sign_requests
            .lock()
            .map(|g| g.len())
            .unwrap_or(0)
    }

    /// Returns count of currently stored active sessions (for deterministic tests).
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.sessions.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Returns count of currently pending QR challenges (for deterministic tests).
    #[must_use]
    pub fn pending_qr_challenge_count(&self) -> usize {
        self.qr_challenges.lock().map(|g| g.len()).unwrap_or(0)
    }

    fn prune_sessions(map: &mut HashMap<[u8; 32], AdminSessionRecord>, now_unix: i64) {
        map.retain(|_, rec| {
            now_unix < rec.expires_at_unix
                && now_unix.saturating_sub(rec.last_seen_at_unix) < ADMIN_SESSION_IDLE_TTL_SECONDS
        });
    }

    fn prune_qr_challenges(map: &mut HashMap<String, AdminQrChallengeRecord>, now_unix: i64) {
        map.retain(|_, ch| now_unix < ch.expires_at_unix);
    }

    fn prune_nip07_challenges(map: &mut HashMap<String, AdminNip07ChallengeRecord>, now_unix: i64) {
        map.retain(|_, ch| now_unix < ch.expires_at_unix);
    }

    /// Constant-time lookup across the bounded (`<= 256`) session map by `SHA-256(token)`.
    fn lookup_and_touch_session(
        &self,
        raw_token: &str,
        now_unix: i64,
        required_csrf: Option<&str>,
        require_qr_app: bool,
    ) -> Result<TouchedAdminSession, (StatusCode, &'static str)> {
        if !is_valid_admin_bearer_token_shape(raw_token) {
            return Err((StatusCode::UNAUTHORIZED, "ADMIN_SESSION_INVALID"));
        }
        let target_hash = sha256_bytes(raw_token.as_bytes());
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;
        Self::prune_sessions(&mut guard, now_unix);

        let mut matched_key: Option<[u8; 32]> = None;
        for &k in guard.keys() {
            if bool::from(k.ct_eq(&target_hash)) {
                matched_key = Some(k);
            }
        }
        let Some(key) = matched_key else {
            return Err((StatusCode::UNAUTHORIZED, "ADMIN_SESSION_INVALID"));
        };
        let Some(rec) = guard.get_mut(&key) else {
            return Err((StatusCode::UNAUTHORIZED, "ADMIN_SESSION_INVALID"));
        };

        if require_qr_app && rec.auth_method != AdminAuthMethod::QrApp {
            return Err((StatusCode::UNAUTHORIZED, "ADMIN_NIP98_REQUIRED"));
        }

        if let Some(csrf_hdr) = required_csrf {
            if csrf_hdr.is_empty() || csrf_hdr.len() > 128 {
                return Err((StatusCode::FORBIDDEN, "ADMIN_CSRF_INVALID"));
            }
            let csrf_hash = sha256_bytes(csrf_hdr.as_bytes());
            if !bool::from(rec.csrf_token_hash.ct_eq(&csrf_hash)) {
                return Err((StatusCode::FORBIDDEN, "ADMIN_CSRF_INVALID"));
            }
        }

        rec.last_seen_at_unix = now_unix;
        Ok(TouchedAdminSession {
            pubkey: rec.pubkey.clone(),
            auth_method: rec.auth_method,
            expires_at_unix: rec.expires_at_unix,
            session_hash_key: key,
        })
    }

    fn insert_new_session(
        &self,
        pubkey: &str,
        auth_method: AdminAuthMethod,
        now_unix: i64,
        entropy: &dyn EntropyPort,
    ) -> Result<MintedAdminSession, (StatusCode, &'static str)> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"))?;
        Self::prune_sessions(&mut guard, now_unix);
        if guard.len() >= MAX_ADMIN_ACTIVE_SESSIONS {
            return Err((StatusCode::TOO_MANY_REQUESTS, "ADMIN_SESSION_LIMIT_REACHED"));
        }
        let session_token = mint_admin_session_token(entropy);
        let csrf_token = mint_hex128_token(entropy);
        let token_hash = sha256_bytes(session_token.as_bytes());
        let csrf_hash = sha256_bytes(csrf_token.as_bytes());
        let expires_at_unix = now_unix.saturating_add(ADMIN_SESSION_ABSOLUTE_TTL_SECONDS);

        guard.insert(
            token_hash,
            AdminSessionRecord {
                pubkey: pubkey.to_string(),
                csrf_token_hash: csrf_hash,
                auth_method,
                created_at_unix: now_unix,
                last_seen_at_unix: now_unix,
                expires_at_unix,
            },
        );
        Ok(MintedAdminSession {
            session_token,
            csrf_token,
            expires_at_unix,
        })
    }
}

/// Parses optional `FF_ADMIN_API_WRITES_ENABLED` (default `true`, fail-closed on malformed values).
pub fn parse_admin_api_writes_enabled_env<F: Fn(&str) -> Option<String>>(
    get_env: F,
    trace_id: &str,
) -> Result<bool, DomainError> {
    match get_env("FF_ADMIN_API_WRITES_ENABLED") {
        None => Ok(true),
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("FF_ADMIN_API_WRITES_ENABLED must be strictly 'true' or 'false'")),
        },
    }
}

/// Parses optional comma-separated `PCA_ADMIN_EXTRA_ORIGINS` strictly allowing `.local`, `.onion`,
/// or loopback dev origins (zero wildcards, zero public third-party domains).
pub fn parse_admin_extra_origins_env<F: Fn(&str) -> Option<String>>(
    get_env: F,
    trace_id: &str,
) -> Result<Vec<String>, DomainError> {
    let Some(raw) = get_env("PCA_ADMIN_EXTRA_ORIGINS") else {
        return Ok(Vec::new());
    };
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in raw.split(',') {
        let origin = part.trim().trim_end_matches('/').to_ascii_lowercase();
        if origin.is_empty()
            || origin.contains('*')
            || origin.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("PCA_ADMIN_EXTRA_ORIGINS contains malformed or wildcard origin"));
        }
        let Some(authority) = origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
        else {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("PCA_ADMIN_EXTRA_ORIGINS must use http:// or https:// scheme"));
        };
        if authority.contains('/') || authority.contains('?') || authority.contains('#') || authority.contains('@') {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("PCA_ADMIN_EXTRA_ORIGINS must be bare origin without path/query/userinfo"));
        }
        let host = extract_host_from_authority(authority).unwrap_or("");
        let allowed_suffix = host.ends_with(".local")
            || host.ends_with(".onion")
            || is_loopback_host(host);
        if !allowed_suffix {
            return Err(DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("PCA_ADMIN_EXTRA_ORIGINS permits only .local, .onion, or loopback origins"));
        }
        if !out.contains(&origin) {
            out.push(origin);
        }
    }
    Ok(out)
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

fn mint_hex128_token(entropy: &dyn EntropyPort) -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 16]);
    entropy.fill_bytes(&mut raw[..]);
    Zeroizing::new(hex::encode(*raw))
}

fn mint_admin_session_token(entropy: &dyn EntropyPort) -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 16]);
    entropy.fill_bytes(&mut raw[..]);
    Zeroizing::new(format!("adm_{}", hex::encode(*raw)))
}

fn mint_qr_challenge_id(entropy: &dyn EntropyPort) -> String {
    let mut raw = [0u8; 12];
    entropy.fill_bytes(&mut raw);
    format!("qch_{}", hex::encode(raw))
}

fn mint_qr_poll_secret(entropy: &dyn EntropyPort) -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 16]);
    entropy.fill_bytes(&mut raw[..]);
    Zeroizing::new(format!("qps_{}", hex::encode(*raw)))
}

fn mint_qr_short_code(entropy: &dyn EntropyPort) -> String {
    let mut raw = [0u8; 8];
    entropy.fill_bytes(&mut raw);
    raw.iter()
        .map(|&b| char::from(SHORT_CODE_ALPHABET[usize::from(b & 0x1F)]))
        .collect()
}

fn mint_qr_sas_code(entropy: &dyn EntropyPort) -> String {
    let mut raw = [0u8; 4];
    entropy.fill_bytes(&mut raw);
    let num = u32::from_be_bytes(raw) % 10_000;
    format!("{num:04}")
}

fn is_valid_admin_bearer_token_shape(token: &str) -> bool {
    let Some(hex_part) = token.strip_prefix("adm_") else {
        return false;
    };
    hex_part.len() == 32
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let mut iter = headers.get_all(header::AUTHORIZATION).iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    let val = first.to_str().ok()?;
    let tok = val.strip_prefix("Bearer ")?.trim();
    if tok.is_empty() || tok.len() > 128 {
        return None;
    }
    Some(tok.to_string())
}

fn has_nip98_auth_header(headers: &HeaderMap) -> bool {
    if headers.contains_key("x-nostr-auth") {
        return true;
    }
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.starts_with("Nostr "))
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1")
}

fn extract_host_from_authority(authority: &str) -> Option<&str> {
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        let suffix = &authority[close + 1..];
        if !suffix.is_empty() {
            let port_str = suffix.strip_prefix(':')?;
            if port_str.parse::<u16>().is_err() {
                return None;
            }
        }
        return Some(&authority[..=close]);
    }
    if let Some((h, port_str)) = authority.rsplit_once(':') {
        if port_str.parse::<u16>().is_err() {
            return None;
        }
        Some(h)
    } else {
        Some(authority)
    }
}

/// Computes the exact list of allowed origins for the incoming admin request:
/// - Always includes `state.relay_https_origin` and configured `extra_allowed_origins`
/// - Strictly when the server itself is configured for local dev (`state.relay_https_origin`'s host
///   is loopback or `.local`), also allows the matching loopback `Host` (`http://` / `https://`) so
///   `Caddyfile.local` works seamlessly without ever permitting spoofed `Host: localhost` on public VPS!
fn allowed_admin_origins_for_request(state: &RelayAppState, headers: &HeaderMap) -> Vec<String> {
    let mut origins = Vec::with_capacity(2 + state.admin_api.extra_allowed_origins.len());
    let canonical_lower = state.relay_https_origin.to_ascii_lowercase();
    origins.push(canonical_lower.clone());
    for extra in &state.admin_api.extra_allowed_origins {
        if !origins.contains(extra) {
            origins.push(extra.clone());
        }
    }

    let relay_is_local_dev = canonical_lower
        .strip_prefix("https://")
        .or_else(|| canonical_lower.strip_prefix("http://"))
        .and_then(extract_host_from_authority)
        .is_some_and(|h| is_loopback_host(h) || h.ends_with(".local"));

    if relay_is_local_dev {
        if let Some(host_val) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
            let trimmed = host_val.trim().to_ascii_lowercase();
            if !trimmed.is_empty()
                && !trimmed
                    .bytes()
                    .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'@')
            {
                if let Some(bare_host) = extract_host_from_authority(&trimmed) {
                    if is_loopback_host(bare_host) {
                        let dev_http = format!("http://{trimmed}");
                        if !origins.contains(&dev_http) {
                            origins.push(dev_http);
                        }
                        let dev_https = format!("https://{trimmed}");
                        if !origins.contains(&dev_https) {
                            origins.push(dev_https);
                        }
                    }
                }
            }
        }
    }
    origins
}

/// Rejects any non-empty query string on mutating endpoints (`ADR-0006` §4.3, §12.1 -> `400`).
fn reject_non_empty_query(uri: &Uri) -> Result<(), Response> {
    if uri.query().is_some_and(|q| !q.is_empty()) {
        return Err(admin_json_err(
            StatusCode::BAD_REQUEST,
            "ADMIN_QUERY_PARAMS_FORBIDDEN",
        ));
    }
    Ok(())
}

/// Strictly enforces `Origin` == allowed origin AND `Sec-Fetch-Site: same-origin` (`403` if missing
/// or cross-site when `required == true`; if `required == false`, validates when headers are present).
fn verify_admin_csrf_headers(
    state: &RelayAppState,
    headers: &HeaderMap,
    required: bool,
) -> Result<(), Response> {
    let allowed_origins = allowed_admin_origins_for_request(state, headers);

    let mut origin_iter = headers.get_all(header::ORIGIN).iter();
    let origin_opt = match (origin_iter.next(), origin_iter.next()) {
        (Some(_), Some(_)) => {
            return Err(admin_json_err(
                StatusCode::FORBIDDEN,
                "ADMIN_CSRF_ORIGIN_FORBIDDEN",
            ));
        }
        (Some(v), None) => Some(
            v.to_str()
                .map_err(|_| admin_json_err(StatusCode::FORBIDDEN, "ADMIN_CSRF_ORIGIN_FORBIDDEN"))?
                .trim()
                .trim_end_matches('/')
                .to_ascii_lowercase(),
        ),
        (None, _) => None,
    };

    if let Some(origin) = origin_opt {
        if !allowed_origins.iter().any(|allowed| allowed == &origin) {
            return Err(admin_json_err(
                StatusCode::FORBIDDEN,
                "ADMIN_CSRF_ORIGIN_FORBIDDEN",
            ));
        }
    } else if required {
        return Err(admin_json_err(
            StatusCode::FORBIDDEN,
            "ADMIN_CSRF_ORIGIN_FORBIDDEN",
        ));
    }

    let mut sfs_iter = headers.get_all("sec-fetch-site").iter();
    let sfs_opt = match (sfs_iter.next(), sfs_iter.next()) {
        (Some(_), Some(_)) => {
            return Err(admin_json_err(
                StatusCode::FORBIDDEN,
                "ADMIN_CSRF_FETCH_SITE_FORBIDDEN",
            ));
        }
        (Some(v), None) => Some(
            v.to_str()
                .map_err(|_| {
                    admin_json_err(StatusCode::FORBIDDEN, "ADMIN_CSRF_FETCH_SITE_FORBIDDEN")
                })?
                .trim()
                .to_ascii_lowercase(),
        ),
        (None, _) => None,
    };

    if let Some(sfs) = sfs_opt {
        if sfs != "same-origin" {
            return Err(admin_json_err(
                StatusCode::FORBIDDEN,
                "ADMIN_CSRF_FETCH_SITE_FORBIDDEN",
            ));
        }
    } else if required {
        return Err(admin_json_err(
            StatusCode::FORBIDDEN,
            "ADMIN_CSRF_FETCH_SITE_FORBIDDEN",
        ));
    }

    Ok(())
}

fn admin_json_ok<T: Serialize>(status: StatusCode, body: &T) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(body),
    )
        .into_response()
}

fn admin_json_err(status: StatusCode, code: &'static str) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(serde_json::json!({ "error": code })),
    )
        .into_response()
}

struct AuthenticatedAdmin {
    pubkey: String,
    roles: Vec<CommunityRole>,
    capabilities: AdminCapabilities,
    auth_method: AdminAuthMethod,
    expires_at_unix: i64,
    session_hash_key: Option<[u8; 32]>,
}

/// Live DB check against `community_members` executed on EVERY authenticated admin request.
/// Immediately evicts all RAM sessions for `pubkey` if banned, missing, or demoted below Admin roles!
async fn load_live_admin_member(
    state: &RelayAppState,
    pubkey: &str,
) -> Result<Vec<CommunityRole>, Response> {
    let row_opt = state
        .pool
        .fetch_optional(
            "SELECT roles_json, is_banned FROM community_members WHERE pubkey_hex64 = ?1 LIMIT 1",
            &[BindParam::Text(pubkey)],
        )
        .await
        .map_err(|_| {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::RelayUnreachable);
            admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE")
        })?;

    let Some(row) = row_opt else {
        state.admin_api.evict_sessions_for_pubkey(pubkey);
        return Err(admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN"));
    };
    let is_banned = row.try_get_i32("is_banned").unwrap_or(1);
    if is_banned != 0 {
        state.admin_api.evict_sessions_for_pubkey(pubkey);
        return Err(admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN"));
    }
    let roles_json = row.try_get_string("roles_json").unwrap_or_default();
    let roles: Vec<CommunityRole> = serde_json::from_str(&roles_json).unwrap_or_default();
    if !is_admin_dashboard_eligible(&roles) {
        state.admin_api.evict_sessions_for_pubkey(pubkey);
        return Err(admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN"));
    }
    Ok(roles)
}

/// Authenticates a single-use `NIP-98` request against allowed admin origins + live DB RBAC.
async fn authenticate_admin_nip98_only(
    state: &RelayAppState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body_sha256: Option<&str>,
) -> Result<AuthenticatedAdmin, Response> {
    let now = state.clock.now_unix();
    let owned_origins = allowed_admin_origins_for_request(state, headers);
    let origin_refs: Vec<&str> = owned_origins.iter().map(String::as_str).collect();
    let ev = verify_nip98_envelope_for_allowed_origins(
        headers,
        now,
        &origin_refs,
        method,
        path,
        body_sha256,
        ErrorCode::RelayAuthChallengeFailed,
    )
    .map_err(|(status, _)| {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::RelayAuthChallengeFailed);
        admin_json_err(status, "RELAY_AUTH_CHALLENGE_FAILED")
    })?;

    // Check live DB RBAC BEFORE inserting into replay cache so non-admins cannot pollute it!
    let roles = load_live_admin_member(state, &ev.pubkey).await?;

    let recorded = state
        .admin_api
        .nip98_replay
        .lock()
        .is_ok_and(|mut cache| cache.try_record(&ev.id, now));
    if !recorded {
        state
            .metrics
            .record_error(MODULE_BOUNDARY, ErrorCode::RelayAuthChallengeFailed);
        return Err(admin_json_err(
            StatusCode::UNAUTHORIZED,
            "RELAY_AUTH_CHALLENGE_FAILED",
        ));
    }

    let capabilities = capabilities_for_roles(&roles);
    Ok(AuthenticatedAdmin {
        pubkey: ev.pubkey,
        roles,
        capabilities,
        auth_method: AdminAuthMethod::Nip07,
        expires_at_unix: now.saturating_add(ADMIN_SESSION_ABSOLUTE_TTL_SECONDS),
        session_hash_key: None,
    })
}

/// Authenticates a READ-ONLY `/api/v1/admin/*` request (`GET`):
/// accepts `Authorization: Bearer adm_...` OR fresh single-use `NIP-98`, plus live DB RBAC check.
async fn authenticate_admin_read(
    state: &RelayAppState,
    headers: &HeaderMap,
    path: &str,
) -> Result<AuthenticatedAdmin, Response> {
    // Reject cross-site Origin / Sec-Fetch-Site if sent on GET requests
    verify_admin_csrf_headers(state, headers, false)?;
    let now = state.clock.now_unix();

    if let Some(bearer) = extract_bearer_token(headers) {
        let touched = state
            .admin_api
            .lookup_and_touch_session(&bearer, now, None, false)
            .map_err(|(st, code)| admin_json_err(st, code))?;
        let roles = load_live_admin_member(state, &touched.pubkey).await?;
        let capabilities = capabilities_for_roles(&roles);
        return Ok(AuthenticatedAdmin {
            pubkey: touched.pubkey,
            roles,
            capabilities,
            auth_method: touched.auth_method,
            expires_at_unix: touched.expires_at_unix,
            session_hash_key: Some(touched.session_hash_key),
        });
    }

    if has_nip98_auth_header(headers) {
        return authenticate_admin_nip98_only(state, headers, "GET", path, None).await;
    }

    Err(admin_json_err(
        StatusCode::UNAUTHORIZED,
        "ADMIN_AUTH_REQUIRED",
    ))
}

/// Authenticates a MUTATING `/api/v1/admin/*` request (`POST`/`PUT`/`DELETE`):
/// - Checks `FF_ADMIN_API_WRITES_ENABLED` (`503` when disabled, unless `check_writes_flag == false` e.g. logout)
/// - Rejects non-empty query string (`400`)
/// - Enforces strict `Origin` + `Sec-Fetch-Site: same-origin` (`403`)
/// - Accepts EITHER fresh single-use `NIP-98` (body SHA-256 bound -> `auth_method = "nip07"`)
///   OR active `Authorization: Bearer adm_...` + matching `X-Kijiji-Csrf` (`auth_method = "qr_app"` for data writes;
///   either session type for logout)
/// - Live re-checks `community_members` RBAC & non-banned standing!
#[allow(clippy::too_many_arguments)]
async fn authenticate_admin_mutation(
    state: &RelayAppState,
    uri: &Uri,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body_sha256: Option<&str>,
    check_writes_flag: bool,
    allow_nip07_bearer_csrf: bool,
) -> Result<AuthenticatedAdmin, Response> {
    if check_writes_flag && !state.admin_api_writes_enabled() {
        return Err(admin_json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "ADMIN_API_WRITES_DISABLED",
        ));
    }
    reject_non_empty_query(uri)?;
    verify_admin_csrf_headers(state, headers, true)?;

    let now = state.clock.now_unix();
    if has_nip98_auth_header(headers) {
        return authenticate_admin_nip98_only(state, headers, method, path, body_sha256).await;
    }

    if let Some(bearer) = extract_bearer_token(headers) {
        let mut csrf_iter = headers.get_all("x-kijiji-csrf").iter();
        let csrf_hdr = match (csrf_iter.next(), csrf_iter.next()) {
            (Some(_), Some(_)) => {
                return Err(admin_json_err(StatusCode::FORBIDDEN, "ADMIN_CSRF_INVALID"));
            }
            (Some(v), None) => v.to_str().map(str::trim).unwrap_or(""),
            (None, _) => "",
        };
        let touched = state
            .admin_api
            .lookup_and_touch_session(&bearer, now, Some(csrf_hdr), !allow_nip07_bearer_csrf)
            .map_err(|(st, code)| admin_json_err(st, code))?;
        let roles = load_live_admin_member(state, &touched.pubkey).await?;
        let capabilities = capabilities_for_roles(&roles);
        return Ok(AuthenticatedAdmin {
            pubkey: touched.pubkey,
            roles,
            capabilities,
            auth_method: touched.auth_method,
            expires_at_unix: touched.expires_at_unix,
            session_hash_key: Some(touched.session_hash_key),
        });
    }

    Err(admin_json_err(
        StatusCode::UNAUTHORIZED,
        "ADMIN_AUTH_REQUIRED",
    ))
}

// ============================================================================
// 1. Auth & Session Endpoints (8 routes)
// ============================================================================

/// `POST /api/v1/admin/auth/challenge` — issues a `90 s` volatile NIP-07 login challenge.
async fn admin_auth_challenge_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    if let Err(resp) = reject_non_empty_query(&uri) {
        return resp;
    }
    if let Err(resp) = verify_admin_csrf_headers(&state, &headers, true) {
        return resp;
    }
    let ip_key = extract_public_discovery_ip_key(
        &headers,
        connect_info.map(|Extension(ci)| ci),
        state.trusted_proxy_ip,
    );
    let now = state.clock.now_unix();
    let allowed = state
        .admin_api
        .qr_challenge_ip_limiter
        .lock()
        .is_ok_and(|mut lim| lim.try_consume(&ip_key, now, ADMIN_QR_IP_MAX_CHALLENGE_PER_MIN));
    if !allowed {
        return admin_json_err(StatusCode::TOO_MANY_REQUESTS, "RELAY_RATE_LIMITED");
    }

    let Ok(mut map) = state.admin_api.nip07_challenges.lock() else {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };
    AdminApiState::prune_nip07_challenges(&mut map, now);
    if map.len() >= MAX_ADMIN_NIP07_CHALLENGES {
        return admin_json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "ADMIN_CHALLENGE_LIMIT_REACHED",
        );
    }

    let challenge_id = format!("n07_{}", mint_hex128_token(state.entropy.as_ref()).as_str());
    let challenge_val = mint_hex128_token(state.entropy.as_ref());
    let expires_at_unix = now.saturating_add(ADMIN_NIP07_CHALLENGE_TTL_SECONDS);
    map.insert(
        challenge_id.clone(),
        AdminNip07ChallengeRecord { expires_at_unix },
    );

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "challenge_id": challenge_id,
            "challenge": challenge_val.as_str(),
            "relay_origin": state.relay_https_origin,
            "expires_at_unix": expires_at_unix,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminNip07LoginRequest {
    #[serde(default)]
    challenge_id: Option<String>,
}

/// `POST /api/v1/admin/auth/login` — verifies NIP-98 signed `kind:27235` + live Admin RBAC and
/// issues a SHA-256-hashed volatile RAM session (`auth_method = "nip07"`).
async fn admin_auth_login_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = reject_non_empty_query(&uri) {
        return resp;
    }
    if let Err(resp) = verify_admin_csrf_headers(&state, &headers, false) {
        return resp;
    }

    let req_opt: Option<AdminNip07LoginRequest> = if body.is_empty() {
        None
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => Some(parsed),
            Err(_) => {
                return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
            }
        }
    };

    let body_sha = if body.is_empty() {
        None
    } else {
        Some(sha256_hex(&body))
    };

    let admin = match authenticate_admin_nip98_only(
        &state,
        &headers,
        "POST",
        "/api/v1/admin/auth/login",
        body_sha.as_deref(),
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let now = state.clock.now_unix();
    if let Some(cid) = req_opt.and_then(|r| r.challenge_id) {
        let Ok(mut map) = state.admin_api.nip07_challenges.lock() else {
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        };
        AdminApiState::prune_nip07_challenges(&mut map, now);
        if map.remove(&cid).is_none() {
            return admin_json_err(StatusCode::UNAUTHORIZED, "ADMIN_CHALLENGE_INVALID");
        }
    }

    let MintedAdminSession {
        session_token,
        csrf_token,
        expires_at_unix,
    } = match state.admin_api.insert_new_session(
        &admin.pubkey,
        AdminAuthMethod::Nip07,
        now,
        state.entropy.as_ref(),
    ) {
        Ok(ok) => ok,
        Err((st, code)) => return admin_json_err(st, code),
    };

    let minted_token_hash = sha256_bytes(session_token.as_bytes());
    let rollback_login_session = |state: &RelayAppState, token_hash: &[u8; 32]| {
        if let Ok(mut smap) = state.admin_api.sessions.lock() {
            smap.remove(token_hash);
        }
    };

    // Fail-closed audit commit (`SEC-SE-05`): roll back minted session and return 503 on DB error!
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            rollback_login_session(&state, &minted_token_hash);
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    let target_ref = format!("admin_session:{}", &admin.pubkey[..12]);
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_SESSION_LOGIN",
        &target_ref,
        AdminAuthMethod::Nip07.audit_suffix(),
        now,
        "admin-login",
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        rollback_login_session(&state, &minted_token_hash);
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    if tx.commit().await.is_err() {
        rollback_login_session(&state, &minted_token_hash);
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    let resp = admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "session_token": session_token.as_str(),
            "csrf_token": csrf_token.as_str(),
            "auth_method": AdminAuthMethod::Nip07.as_str(),
            "pubkey": admin.pubkey,
            "roles": admin.roles,
            "capabilities": admin.capabilities,
            "expires_at_unix": expires_at_unix,
        }),
    );
    drop(session_token);
    drop(csrf_token);
    resp
}

/// `POST /api/v1/admin/auth/qr-challenge` — creates a `90 s` Workshop QR login challenge (`<= 32` cap).
/// Non-negotiable: `poll_secret` NEVER appears in `qr_uri` or `short_code` (`ADR-0006` §12.1)!
async fn admin_auth_qr_challenge_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    if let Err(resp) = reject_non_empty_query(&uri) {
        return resp;
    }
    if let Err(resp) = verify_admin_csrf_headers(&state, &headers, true) {
        return resp;
    }
    let ip_key = extract_public_discovery_ip_key(
        &headers,
        connect_info.map(|Extension(ci)| ci),
        state.trusted_proxy_ip,
    );
    let now = state.clock.now_unix();
    let allowed = state
        .admin_api
        .qr_challenge_ip_limiter
        .lock()
        .is_ok_and(|mut lim| lim.try_consume(&ip_key, now, ADMIN_QR_IP_MAX_CHALLENGE_PER_MIN));
    if !allowed {
        return admin_json_err(StatusCode::TOO_MANY_REQUESTS, "RELAY_RATE_LIMITED");
    }

    let Ok(mut map) = state.admin_api.qr_challenges.lock() else {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };
    AdminApiState::prune_qr_challenges(&mut map, now);
    if map.len() >= MAX_ADMIN_QR_CHALLENGES {
        return admin_json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "ADMIN_QR_CHALLENGE_LIMIT_REACHED",
        );
    }

    let challenge_id = mint_qr_challenge_id(state.entropy.as_ref());
    let short_code = mint_qr_short_code(state.entropy.as_ref());
    let poll_secret = mint_qr_poll_secret(state.entropy.as_ref());
    let poll_secret_hash = sha256_bytes(poll_secret.as_bytes());
    let sas_code = mint_qr_sas_code(state.entropy.as_ref());
    let expires_at_unix = now.saturating_add(ADMIN_QR_CHALLENGE_TTL_SECONDS);

    let qr_uri = format!(
        "kijiji-admin-login://v1?relay={}&challenge={}&code={}",
        percent_encode_form_value(&state.relay_https_origin),
        challenge_id,
        sas_code
    );

    map.insert(
        challenge_id.clone(),
        AdminQrChallengeRecord {
            challenge_id: challenge_id.clone(),
            short_code: short_code.clone(),
            poll_secret_hash,
            sas_code: sas_code.clone(),
            sas_attempts: 0,
            expires_at_unix,
            state: AdminQrChallengeState::Pending,
        },
    );

    let resp = admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "challenge_id": challenge_id,
            "short_code": short_code,
            "poll_secret": poll_secret.as_str(),
            "sas_code": sas_code,
            "qr_uri": qr_uri,
            "relay_origin": state.relay_https_origin,
            "expires_at_unix": expires_at_unix,
        }),
    );
    drop(poll_secret);
    resp
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminQrResolveRequest {
    #[serde(default)]
    challenge_id: Option<String>,
    #[serde(default)]
    short_code: Option<String>,
}

fn normalize_short_code(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .collect::<String>()
        .to_ascii_uppercase()
}

fn find_qr_challenge_key_any_state(
    map: &HashMap<String, AdminQrChallengeRecord>,
    challenge_id: Option<&str>,
    short_code: Option<&str>,
) -> Option<String> {
    if let Some(cid) = challenge_id.map(str::trim).filter(|s| !s.is_empty()) {
        return map.get(cid).map(|rec| rec.challenge_id.clone());
    }
    if let Some(sc_raw) = short_code.filter(|s| !s.trim().is_empty()) {
        let norm = normalize_short_code(sc_raw);
        if norm.len() == 8 {
            for rec in map.values() {
                if rec.short_code.len() == norm.len()
                    && bool::from(rec.short_code.as_bytes().ct_eq(norm.as_bytes()))
                {
                    return Some(rec.challenge_id.clone());
                }
            }
        }
    }
    None
}

fn find_pending_qr_challenge_key(
    map: &HashMap<String, AdminQrChallengeRecord>,
    challenge_id: Option<&str>,
    short_code: Option<&str>,
) -> Option<String> {
    let key = find_qr_challenge_key_any_state(map, challenge_id, short_code)?;
    let rec = map.get(&key)?;
    if matches!(rec.state, AdminQrChallengeState::Pending) {
        Some(key)
    } else {
        None
    }
}

/// `POST /api/v1/admin/auth/qr-resolve` — authenticated via fresh `NIP-98` from Workshop mobile/desktop;
/// resolves `short_code` OR `challenge_id` to preview the 4-digit `sas_code` before approval (NEVER exposes `poll_secret`).
async fn admin_auth_qr_resolve_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = reject_non_empty_query(&uri) {
        return resp;
    }
    if let Err(resp) = verify_admin_csrf_headers(&state, &headers, false) {
        return resp;
    }
    let body_sha = sha256_hex(&body);
    let _admin = match authenticate_admin_nip98_only(
        &state,
        &headers,
        "POST",
        "/api/v1/admin/auth/qr-resolve",
        Some(&body_sha),
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let Ok(req) = serde_json::from_slice::<AdminQrResolveRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };
    let now = state.clock.now_unix();
    let Ok(mut map) = state.admin_api.qr_challenges.lock() else {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };
    AdminApiState::prune_qr_challenges(&mut map, now);
    let Some(key) = find_pending_qr_challenge_key(
        &map,
        req.challenge_id.as_deref(),
        req.short_code.as_deref(),
    ) else {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_QR_CHALLENGE_NOT_FOUND");
    };
    let Some(rec) = map.get(&key) else {
        return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_QR_CHALLENGE_NOT_FOUND");
    };

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "challenge_id": rec.challenge_id,
            "short_code": rec.short_code,
            "sas_code": rec.sas_code,
            "relay_origin": state.relay_https_origin,
            "expires_at_unix": rec.expires_at_unix,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminQrApproveRequest {
    #[serde(default)]
    challenge_id: Option<String>,
    #[serde(default)]
    short_code: Option<String>,
    sas_code: String,
}

/// `POST /api/v1/admin/auth/qr-approve` — fresh `NIP-98` approval from Kijiji App Workshop.
/// Verifies `sas_code` in constant time, binds hashed RAM session + `csrf_token`, and appends
/// `ADMIN_SESSION_APPROVED_QR` to `moderation_audit_log`.
async fn admin_auth_qr_approve_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = reject_non_empty_query(&uri) {
        return resp;
    }
    if let Err(resp) = verify_admin_csrf_headers(&state, &headers, false) {
        return resp;
    }
    let body_sha = sha256_hex(&body);
    let admin = match authenticate_admin_nip98_only(
        &state,
        &headers,
        "POST",
        "/api/v1/admin/auth/qr-approve",
        Some(&body_sha),
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let Ok(req) = serde_json::from_slice::<AdminQrApproveRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };
    let supplied_sas = req.sas_code.trim();
    if supplied_sas.len() != 4 || !supplied_sas.bytes().all(|b| b.is_ascii_digit()) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_QR_SAS_INVALID");
    }

    let now = state.clock.now_unix();
    // Phase 1 (`SEC-SE-01` + `SEC-SE-09` #3): atomically validate SAS & transition Pending -> Approving
    // BEFORE persisting audit log or minting any session (zero TOCTOU window!).
    let challenge_key = {
        let Ok(mut map) = state.admin_api.qr_challenges.lock() else {
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        };
        AdminApiState::prune_qr_challenges(&mut map, now);
        let Some(key) = find_qr_challenge_key_any_state(
            &map,
            req.challenge_id.as_deref(),
            req.short_code.as_deref(),
        ) else {
            return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_QR_CHALLENGE_NOT_FOUND");
        };
        let Some(rec) = map.get_mut(&key) else {
            return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_QR_CHALLENGE_NOT_FOUND");
        };
        if !matches!(rec.state, AdminQrChallengeState::Pending) {
            return admin_json_err(StatusCode::CONFLICT, "ADMIN_QR_CHALLENGE_ALREADY_APPROVED");
        }
        if !bool::from(rec.sas_code.as_bytes().ct_eq(supplied_sas.as_bytes())) {
            rec.sas_attempts = rec.sas_attempts.saturating_add(1);
            if rec.sas_attempts >= MAX_ADMIN_QR_SAS_ATTEMPTS {
                map.remove(&key);
                return admin_json_err(
                    StatusCode::TOO_MANY_REQUESTS,
                    "ADMIN_QR_SAS_ATTEMPTS_EXCEEDED",
                );
            }
            return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_QR_SAS_MISMATCH");
        }
        rec.state = AdminQrChallengeState::Approving;
        key
    };

    let reset_approving_to_pending = |state: &RelayAppState, key: &str, now_ts: i64| {
        if let Ok(mut qmap) = state.admin_api.qr_challenges.lock() {
            AdminApiState::prune_qr_challenges(&mut qmap, now_ts);
            if let Some(rec) = qmap.get_mut(key) {
                if matches!(rec.state, AdminQrChallengeState::Approving) {
                    rec.state = AdminQrChallengeState::Pending;
                }
            }
        }
    };

    // Phase 2 (`SEC-SE-01`): commit durable hash-chained `ADMIN_SESSION_APPROVED_QR` FIRST!
    // `qr-poll` can NEVER observe an un-audited session!
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            reset_approving_to_pending(&state, &challenge_key, now);
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    let target_ref = format!("qr_challenge:{challenge_key}");
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_SESSION_APPROVED_QR",
        &target_ref,
        AdminAuthMethod::QrApp.audit_suffix(),
        now,
        "admin-qr-approve",
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        reset_approving_to_pending(&state, &challenge_key, now);
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    if tx.commit().await.is_err() {
        reset_approving_to_pending(&state, &challenge_key, now);
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    // Phase 3 (`SEC-SE-01`): ONLY AFTER audit commit succeeds, mint & bind volatile RAM session!
    let MintedAdminSession {
        session_token,
        csrf_token,
        expires_at_unix,
    } = match state.admin_api.insert_new_session(
        &admin.pubkey,
        AdminAuthMethod::QrApp,
        now,
        state.entropy.as_ref(),
    ) {
        Ok(ok) => ok,
        Err((st, code)) => {
            if let Ok(mut qmap) = state.admin_api.qr_challenges.lock() {
                qmap.remove(&challenge_key);
            }
            return admin_json_err(st, code);
        }
    };

    let minted_token_hash = sha256_bytes(session_token.as_bytes());
    {
        let Ok(mut map) = state.admin_api.qr_challenges.lock() else {
            if let Ok(mut smap) = state.admin_api.sessions.lock() {
                smap.remove(&minted_token_hash);
            }
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        };
        AdminApiState::prune_qr_challenges(&mut map, now);
        let Some(rec) = map.get_mut(&challenge_key) else {
            // Challenge expired while committing audit log; revoke minted session immediately
            if let Ok(mut smap) = state.admin_api.sessions.lock() {
                smap.remove(&minted_token_hash);
            }
            return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_QR_CHALLENGE_NOT_FOUND");
        };
        if !matches!(rec.state, AdminQrChallengeState::Approving) {
            if let Ok(mut smap) = state.admin_api.sessions.lock() {
                smap.remove(&minted_token_hash);
            }
            return admin_json_err(StatusCode::CONFLICT, "ADMIN_QR_CHALLENGE_ALREADY_APPROVED");
        }
        rec.state = AdminQrChallengeState::Approved(ApprovedQrSessionPayload {
            session_token: session_token.as_str().to_string(),
            csrf_token: csrf_token.as_str().to_string(),
            pubkey: admin.pubkey.clone(),
            roles: admin.roles.clone(),
            capabilities: admin.capabilities,
            expires_at_unix,
        });
    }
    drop(session_token);
    drop(csrf_token);

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "approved": true,
            "challenge_id": challenge_key,
            "pubkey": admin.pubkey,
            "roles": admin.roles,
            "expires_at_unix": expires_at_unix,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminQrPollRequest {
    challenge_id: String,
    poll_secret: String,
}

/// `POST /api/v1/admin/auth/qr-poll` — validates `{ challenge_id, poll_secret }` in constant time;
/// returns `{ status: "pending" }` or once-only `{ status: "approved", session_token, csrf_token, ... }`
/// while atomically consuming the challenge so it can never be replayed!
async fn admin_auth_qr_poll_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    body: Bytes,
) -> Response {
    if let Err(resp) = reject_non_empty_query(&uri) {
        return resp;
    }
    if let Err(resp) = verify_admin_csrf_headers(&state, &headers, true) {
        return resp;
    }
    let ip_key = extract_public_discovery_ip_key(
        &headers,
        connect_info.map(|Extension(ci)| ci),
        state.trusted_proxy_ip,
    );
    let now = state.clock.now_unix();
    let allowed = state
        .admin_api
        .qr_poll_ip_limiter
        .lock()
        .is_ok_and(|mut lim| lim.try_consume(&ip_key, now, ADMIN_QR_IP_MAX_POLL_PER_MIN));
    if !allowed {
        return admin_json_err(StatusCode::TOO_MANY_REQUESTS, "RELAY_RATE_LIMITED");
    }

    let Ok(req) = serde_json::from_slice::<AdminQrPollRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };
    let secret_hash = sha256_bytes(req.poll_secret.as_bytes());

    let Ok(mut map) = state.admin_api.qr_challenges.lock() else {
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    };
    AdminApiState::prune_qr_challenges(&mut map, now);

    let Some(rec) = map.get(&req.challenge_id) else {
        return admin_json_err(StatusCode::UNAUTHORIZED, "ADMIN_QR_POLL_INVALID");
    };
    if !bool::from(rec.poll_secret_hash.ct_eq(&secret_hash)) {
        return admin_json_err(StatusCode::UNAUTHORIZED, "ADMIN_QR_POLL_INVALID");
    }
    if !matches!(rec.state, AdminQrChallengeState::Approved(_)) {
        return admin_json_ok(
            StatusCode::OK,
            &serde_json::json!({
                "status": "pending",
                "expires_at_unix": rec.expires_at_unix,
            }),
        );
    }

    // Approved -> atomically remove & consume challenge (strictly single-use!)
    let Some(mut consumed) = map.remove(&req.challenge_id) else {
        return admin_json_err(StatusCode::UNAUTHORIZED, "ADMIN_QR_POLL_INVALID");
    };
    let AdminQrChallengeState::Approved(payload) =
        std::mem::replace(&mut consumed.state, AdminQrChallengeState::Pending)
    else {
        return admin_json_err(StatusCode::UNAUTHORIZED, "ADMIN_QR_POLL_INVALID");
    };

    let resp = admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "status": "approved",
            "session_token": payload.session_token.as_str(),
            "csrf_token": payload.csrf_token.as_str(),
            "auth_method": AdminAuthMethod::QrApp.as_str(),
            "pubkey": payload.pubkey.as_str(),
            "roles": payload.roles,
            "capabilities": payload.capabilities,
            "expires_at_unix": payload.expires_at_unix,
        }),
    );
    drop(payload);
    resp
}

/// `POST /api/v1/admin/auth/logout` — immediately removes and zeroizes the caller's volatile RAM session(s).
async fn admin_auth_logout_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let admin = match authenticate_admin_mutation(
        &state,
        &uri,
        &headers,
        "POST",
        "/api/v1/admin/auth/logout",
        None,
        false,
        true,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if let Some(key) = admin.session_hash_key {
        if let Ok(mut map) = state.admin_api.sessions.lock() {
            map.remove(&key);
        }
    } else {
        state.admin_api.evict_sessions_for_pubkey(&admin.pubkey);
    }

    admin_json_ok(StatusCode::OK, &serde_json::json!({ "logged_out": true }))
}

/// `GET /api/v1/admin/me` — returns live verified admin identity, roles, module capabilities,
/// and sanitized `kind:0` profile/handle enrichment (`ADR-0006` §16.1).
async fn admin_me_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let admin = match authenticate_admin_read(&state, &headers, "/api/v1/admin/me").await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let pubkeys = [admin.pubkey.clone()];
    let profiles = match avatars::load_admin_profiles_for_pubkeys(&state, &pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    let handles = match avatars::load_admin_handles_for_pubkeys(&state, &pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    let profile = profiles.get(&admin.pubkey);
    let primary_handle = handles.get(&admin.pubkey).map(String::as_str);

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "pubkey": admin.pubkey,
            "roles": admin.roles,
            "capabilities": admin.capabilities,
            "auth_method": admin.auth_method.as_str(),
            "community_slug": state.config.community_slug,
            "community_name": state.effective_community_profile_snapshot().display_name,
            "relay_origin": state.relay_https_origin,
            "expires_at_unix": admin.expires_at_unix,
            "display_name": profile.and_then(|p| p.display_name.as_deref()),
            "nip05": profile.and_then(|p| p.nip05.as_deref()),
            "avatar_sha256": profile.and_then(|p| p.avatar_sha256.as_deref()),
            "primary_handle": primary_handle,
        }),
    )
}

// ============================================================================
// 2. Map & OpenStreetMap Sync Endpoints (3 routes)
// ============================================================================

fn map_config_response_json(effective: &EffectiveMapConfig) -> Value {
    serde_json::json!({
        "configured_in_db": effective.configured_in_db,
        "center_lat_e5": effective.center_lat_e5,
        "center_lon_e5": effective.center_lon_e5,
        "radius_meters": effective.radius_meters,
        "min_zoom": effective.min_zoom,
        "default_zoom": effective.default_zoom,
        "max_zoom": effective.max_zoom,
        "bbox": effective.to_bbox_dto(),
        "tile_proxy_enabled": effective.tile_proxy_enabled,
        "osm_sync_enabled": effective.osm_sync_enabled,
        "last_osm_sync_unix": effective.last_osm_sync_unix,
        "updated_at_unix": effective.updated_at_unix,
        "updated_by_pubkey": effective.updated_by_pubkey,
        "allowed_radii": AllowedMapRadius::ALL_METERS,
    })
}

/// `GET /api/v1/admin/map/config` — Admin-eligible read of dynamic community map configuration.
async fn admin_map_config_get_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let _admin = match authenticate_admin_read(&state, &headers, "/api/v1/admin/map/config").await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let effective = state.effective_map_config_snapshot();
    admin_json_ok(StatusCode::OK, &map_config_response_json(&effective))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminMapConfigPutRequest {
    center_lat_e5: i32,
    center_lon_e5: i32,
    radius_meters: u32,
    tile_proxy_enabled: bool,
    osm_sync_enabled: bool,
}

/// `PUT /api/v1/admin/map/config` — `Owner`/`BoardAdmin` ONLY. Persists singleton `community_map_config`,
/// appends audit entry, and atomically updates `RelayAppState::effective_map_config` live!
async fn admin_map_config_put_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body_sha = sha256_hex(&body);
    let admin = match authenticate_admin_mutation(
        &state,
        &uri,
        &headers,
        "PUT",
        "/api/v1/admin/map/config",
        Some(&body_sha),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if !admin.capabilities.map_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminMapConfigPutRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_MAP_CONFIG_INVALID");
    };
    if bbox_and_zoom_for_radius(
        req.center_lat_e5,
        req.center_lon_e5,
        req.radius_meters,
        "admin-map-config",
    )
    .is_err()
    {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_MAP_CONFIG_INVALID");
    }

    let now = state.clock.now_unix();
    let prev_last_sync = state.effective_map_config_snapshot().last_osm_sync_unix;
    let Ok(next_effective) = EffectiveMapConfig::from_db_row(
        req.center_lat_e5,
        req.center_lon_e5,
        req.radius_meters,
        req.tile_proxy_enabled,
        req.osm_sync_enabled,
        prev_last_sync,
        now,
        admin.pubkey.clone(),
        "admin-map-config",
    ) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_MAP_CONFIG_INVALID");
    };

    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    if tx
        .execute(
            "INSERT INTO community_map_config \
             (id, center_lat_e5, center_lon_e5, radius_meters, tile_proxy_enabled, osm_sync_enabled, \
              last_osm_sync_unix, updated_at_unix, updated_by_pubkey) \
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT(id) DO UPDATE SET \
             center_lat_e5 = excluded.center_lat_e5, \
             center_lon_e5 = excluded.center_lon_e5, \
             radius_meters = excluded.radius_meters, \
             tile_proxy_enabled = excluded.tile_proxy_enabled, \
             osm_sync_enabled = excluded.osm_sync_enabled, \
             updated_at_unix = excluded.updated_at_unix, \
             updated_by_pubkey = excluded.updated_by_pubkey",
            &[
                BindParam::I32(req.center_lat_e5),
                BindParam::I32(req.center_lon_e5),
                BindParam::I32(req.radius_meters as i32),
                BindParam::I32(i32::from(req.tile_proxy_enabled)),
                BindParam::I32(i32::from(req.osm_sync_enabled)),
                BindParam::OptI64(prev_last_sync),
                BindParam::I64(now),
                BindParam::Text(&admin.pubkey),
            ],
        )
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    let reason = format!(
        "RADIUS_{}:{}",
        req.radius_meters,
        admin.auth_method.audit_suffix()
    );
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_MAP_CONFIG_UPDATED",
        "community_map_config:1",
        &reason,
        now,
        "admin-map-config",
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    state.set_effective_map_config(next_effective.clone());
    drop(_write_guard);

    admin_json_ok(StatusCode::OK, &map_config_response_json(&next_effective))
}

/// `POST /api/v1/admin/map/osm-sync` — `Owner`/`BoardAdmin` ONLY. Triggers pure OpenStreetMap
/// Overpass API sync strictly against the community's active bounding box and audits the run.
async fn admin_map_osm_sync_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body_sha = if body.is_empty() {
        None
    } else {
        Some(sha256_hex(&body))
    };
    let admin = match authenticate_admin_mutation(
        &state,
        &uri,
        &headers,
        "POST",
        "/api/v1/admin/map/osm-sync",
        body_sha.as_deref(),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if !admin.capabilities.osm_sync {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let effective = state.effective_map_config_snapshot();
    if !effective.osm_sync_enabled {
        return admin_json_err(StatusCode::CONFLICT, "ADMIN_OSM_SYNC_DISABLED");
    }
    if effective.bbox.is_none() {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_BBOX_NOT_CONFIGURED");
    }

    let outcome = match sync_osm_merchants_for_active_bbox(&state, "admin-osm-sync").await {
        Ok(o) => o,
        Err(err) => {
            state.metrics.record_error(MODULE_BOUNDARY, err.code);
            let status = match err.code {
                ErrorCode::RelayFailClosedMisconfigured => StatusCode::BAD_REQUEST,
                ErrorCode::RelayRateLimited => StatusCode::TOO_MANY_REQUESTS,
                ErrorCode::BlossomQuotaExceeded => StatusCode::BAD_GATEWAY,
                _ => StatusCode::BAD_GATEWAY,
            };
            return admin_json_err(status, err.code.as_str());
        }
    };

    // Fail-closed audit commit (`SEC-SE-05`): return 503 if audit persistence fails!
    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };
    let reason = format!(
        "SYNCED_{}:{}",
        outcome.synced_count,
        admin.auth_method.audit_suffix()
    );
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_MAP_OSM_SYNC",
        "regional_btcmap_merchants",
        &reason,
        now,
        "admin-osm-sync",
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    admin_json_ok(StatusCode::OK, &outcome)
}

// ============================================================================
// 3. Merchants & OSM Node Linking Endpoints (3 routes)
// ============================================================================

/// `GET /api/v1/admin/merchants` — lists active `VerifiedMerchant` members + storefronts AND
/// external OpenStreetMap cached merchants with `linked_to_merchant_pubkey` deduplication indicator.
async fn admin_merchants_list_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let _admin = match authenticate_admin_read(&state, &headers, "/api/v1/admin/merchants").await {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let member_rows = match state
        .pool
        .fetch_all(
            "SELECT m.pubkey_hex64, m.roles_json, \
                    s.public_shop_lat_e5, s.public_shop_lon_e5, s.landmark_label, \
                    s.shop_name, s.shop_category, s.publish_public_pin, s.osm_node_id, \
                    s.osm_sync_consent, s.updated_at_unix \
             FROM community_members m \
             LEFT JOIN verified_merchant_storefronts s \
               ON s.merchant_pubkey = m.pubkey_hex64 AND s.community_slug = ?1 \
             WHERE m.is_banned = 0 \
             ORDER BY m.pubkey_hex64 ASC",
            &[BindParam::Text(&state.config.community_slug)],
        )
        .await
    {
        Ok(r) => r,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    struct RawVerifiedMerchant {
        merchant_pubkey: String,
        lat_e5: Option<i32>,
        lon_e5: Option<i32>,
        landmark_label: Option<String>,
        shop_name: Option<String>,
        shop_category: Option<String>,
        publish_public_pin: bool,
        osm_node_id: Option<i64>,
        osm_sync_consent: bool,
        updated_at_unix: Option<i64>,
    }

    let mut raw_merchants: Vec<RawVerifiedMerchant> = Vec::new();
    let mut merchant_pubkeys: Vec<String> = Vec::new();
    let mut linked_osm_map: HashMap<i64, String> = HashMap::new();

    for row in member_rows {
        let Ok(roles_json) = row.try_get_string("roles_json") else {
            continue;
        };
        let Ok(roles) = serde_json::from_str::<Vec<CommunityRole>>(&roles_json) else {
            continue;
        };
        if !roles.contains(&CommunityRole::VerifiedMerchant) {
            continue;
        }
        let Ok(pubkey) = row.try_get_string("pubkey_hex64") else {
            continue;
        };
        let lat_e5 = row.try_get_i32("public_shop_lat_e5").ok();
        let lon_e5 = row.try_get_i32("public_shop_lon_e5").ok();
        let landmark_label = row.try_get_opt_string("landmark_label").ok().flatten();
        let shop_name = row.try_get_opt_string("shop_name").ok().flatten();
        let shop_category = row.try_get_opt_string("shop_category").ok().flatten();
        let publish_public_pin = row
            .try_get_i32("publish_public_pin")
            .ok()
            .is_some_and(|v| v != 0);
        let osm_node_id = row.try_get_opt_i64("osm_node_id").ok().flatten();
        let osm_sync_consent = row
            .try_get_i32("osm_sync_consent")
            .ok()
            .is_some_and(|v| v != 0);
        let updated_at_unix = row.try_get_opt_i64("updated_at_unix").ok().flatten();

        if let Some(nid) = osm_node_id {
            linked_osm_map.insert(nid, pubkey.clone());
        }

        merchant_pubkeys.push(pubkey.clone());
        raw_merchants.push(RawVerifiedMerchant {
            merchant_pubkey: pubkey,
            lat_e5,
            lon_e5,
            landmark_label,
            shop_name,
            shop_category,
            publish_public_pin,
            osm_node_id,
            osm_sync_consent,
            updated_at_unix,
        });
    }

    let profiles = match avatars::load_admin_profiles_for_pubkeys(&state, &merchant_pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    let handles = match avatars::load_admin_handles_for_pubkeys(&state, &merchant_pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let mut verified_merchants = Vec::with_capacity(raw_merchants.len());
    for m in raw_merchants {
        let profile = profiles.get(&m.merchant_pubkey);
        let primary_handle = handles.get(&m.merchant_pubkey).map(String::as_str);
        verified_merchants.push(serde_json::json!({
            "merchant_pubkey": m.merchant_pubkey,
            "has_storefront": m.lat_e5.is_some() && m.lon_e5.is_some(),
            "public_shop_lat_e5": m.lat_e5,
            "public_shop_lon_e5": m.lon_e5,
            "landmark_label": m.landmark_label,
            "shop_name": m.shop_name,
            "shop_category": m.shop_category,
            "publish_public_pin": m.publish_public_pin,
            "osm_node_id": m.osm_node_id,
            "osm_sync_consent": m.osm_sync_consent,
            "updated_at_unix": m.updated_at_unix,
            "primary_handle": primary_handle,
            "display_name": profile.and_then(|p| p.display_name.as_deref()),
            "nip05": profile.and_then(|p| p.nip05.as_deref()),
            "avatar_sha256": profile.and_then(|p| p.avatar_sha256.as_deref()),
        }));
    }

    let osm_rows = match state
        .pool
        .fetch_all(
            "SELECT btcmap_id, name, category, lat_e5, lon_e5, osm_node_id, synced_at_unix, \
                    neighborhood, opening_hours, accepts_lightning, accepts_onchain \
             FROM regional_btcmap_merchants \
             ORDER BY name ASC \
             LIMIT 500",
            &[],
        )
        .await
    {
        Ok(r) => r,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let mut external_osm_merchants = Vec::new();
    for row in osm_rows {
        let Ok(btcmap_id) = row.try_get_string("btcmap_id") else {
            continue;
        };
        let Ok(name) = row.try_get_string("name") else {
            continue;
        };
        let category = row
            .try_get_string("category")
            .unwrap_or_else(|_| "merchant".to_string());
        let Ok(lat_e5) = row.try_get_i32("lat_e5") else {
            continue;
        };
        let Ok(lon_e5) = row.try_get_i32("lon_e5") else {
            continue;
        };
        let osm_node_id = row.try_get_opt_i64("osm_node_id").ok().flatten();
        let linked_to = osm_node_id.and_then(|nid| linked_osm_map.get(&nid).cloned());
        external_osm_merchants.push(serde_json::json!({
            "id": btcmap_id,
            "name": name,
            "category": category,
            "neighborhood": row.try_get_string("neighborhood").unwrap_or_default(),
            "opening_hours": row.try_get_string("opening_hours").unwrap_or_default(),
            "accepts_lightning": row.try_get_i32("accepts_lightning").unwrap_or(0) != 0,
            "accepts_onchain": row.try_get_i32("accepts_onchain").unwrap_or(0) != 0,
            "lat_e5": lat_e5,
            "lon_e5": lon_e5,
            "osm_node_id": osm_node_id,
            "synced_at_unix": row.try_get_i64("synced_at_unix").unwrap_or(0),
            "linked_to_merchant_pubkey": linked_to,
        }));
    }

    let effective = state.effective_map_config_snapshot();
    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "verified_merchants": verified_merchants,
            "external_osm_merchants": external_osm_merchants,
            "last_osm_sync_unix": effective.last_osm_sync_unix,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminMerchantStorefrontPutRequest {
    public_shop_lat_e5: i32,
    public_shop_lon_e5: i32,
    landmark_label: String,
    #[serde(default)]
    shop_name: Option<String>,
    #[serde(default)]
    shop_category: Option<String>,
    #[serde(default = "default_true")]
    publish_public_pin: bool,
    #[serde(default)]
    osm_sync_consent: bool,
    #[serde(default)]
    osm_node_id: Option<i64>,
}

const fn default_true() -> bool {
    true
}

/// `PUT /api/v1/admin/map/merchants/{shop_pubkey}` — `Owner`/`BoardAdmin` ONLY.
/// Requires target to hold active `VerifiedMerchant` role, strictly rejects out-of-bbox coordinates
/// (`400`, zero clamping!), and supports linking `osm_node_id` for automatic OSM deduplication.
async fn admin_merchant_storefront_put_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(shop_pubkey): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_canonical_hex64(&shop_pubkey) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PUBKEY");
    }
    let path = format!("/api/v1/admin/map/merchants/{shop_pubkey}");
    let body_sha = sha256_hex(&body);
    let admin = match authenticate_admin_mutation(
        &state,
        &uri,
        &headers,
        "PUT",
        &path,
        Some(&body_sha),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if !admin.capabilities.merchants_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let Ok(req) = serde_json::from_slice::<AdminMerchantStorefrontPutRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_PAYLOAD");
    };

    // Strict out-of-bbox rejection (400, zero clamping!)
    let effective = state.effective_map_config_snapshot();
    let Some(bbox) = effective.bbox else {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
    };
    if !bbox.contains_e5(req.public_shop_lat_e5, req.public_shop_lon_e5) {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_TILE_OUT_OF_BOUNDS");
    }

    let Some(landmark_label) = validate_plain_text_field(&req.landmark_label, 1, 96, true) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_LABEL");
    };
    let shop_name = match req.shop_name.as_deref() {
        None | Some("") => String::new(),
        Some(raw) => match validate_plain_text_field(raw, 1, 64, true) {
            Some(clean) => clean,
            None => return admin_json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_NAME"),
        },
    };
    let Some(shop_category) = validate_shop_category(req.shop_category.as_deref()) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_INVALID_CATEGORY");
    };
    if let Some(nid) = req.osm_node_id {
        if nid <= 0 {
            return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_OSM_NODE_ID");
        }
    }

    // Target MUST hold active non-banned VerifiedMerchant standing (`ADR-0007` §4.3)
    let target_row = match state
        .pool
        .fetch_optional(
            "SELECT roles_json, is_banned FROM community_members WHERE pubkey_hex64 = ?1 LIMIT 1",
            &[BindParam::Text(&shop_pubkey)],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_MEMBER_NOT_FOUND"),
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    if target_row.try_get_i32("is_banned").unwrap_or(1) != 0 {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_ROLE_FORBIDDEN");
    }
    let target_roles: Vec<CommunityRole> = target_row
        .try_get_string("roles_json")
        .ok()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();
    if !target_roles.contains(&CommunityRole::VerifiedMerchant) {
        return admin_json_err(StatusCode::BAD_REQUEST, "MAP_STOREFRONT_ROLE_FORBIDDEN");
    }

    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    if let Some(nid) = req.osm_node_id {
        let already_owner = match tx
            .fetch_optional(
                "SELECT merchant_pubkey FROM verified_merchant_storefronts WHERE osm_node_id = ?1 LIMIT 1",
                &[BindParam::I64(nid)],
            )
            .await
        {
            Ok(opt) => opt.and_then(|r| r.try_get_string("merchant_pubkey").ok()),
            Err(_) => {
                let _ = tx.rollback().await;
                drop(_write_guard);
                return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
            }
        };
        if let Some(owner_pk) = already_owner {
            if owner_pk != shop_pubkey {
                let _ = tx.rollback().await;
                drop(_write_guard);
                state
                    .metrics
                    .record_error(MODULE_BOUNDARY, ErrorCode::MerchantShopAlreadyClaimed);
                return admin_json_err(
                    StatusCode::CONFLICT,
                    ErrorCode::MerchantShopAlreadyClaimed.as_str(),
                );
            }
        }
    }

    if let Err(err) = tx
        .execute(
            "INSERT INTO verified_merchant_storefronts \
             (merchant_pubkey, community_slug, public_shop_lat_e5, public_shop_lon_e5, \
              landmark_label, shop_name, shop_category, publish_public_pin, osm_node_id, \
              osm_sync_consent, updated_at_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
             ON CONFLICT(merchant_pubkey) DO UPDATE SET \
             community_slug = excluded.community_slug, \
             public_shop_lat_e5 = excluded.public_shop_lat_e5, \
             public_shop_lon_e5 = excluded.public_shop_lon_e5, \
             landmark_label = excluded.landmark_label, \
             shop_name = excluded.shop_name, \
             shop_category = excluded.shop_category, \
             publish_public_pin = excluded.publish_public_pin, \
             osm_node_id = excluded.osm_node_id, \
             osm_sync_consent = excluded.osm_sync_consent, \
             updated_at_unix = excluded.updated_at_unix",
            &[
                BindParam::Text(&shop_pubkey),
                BindParam::Text(&state.config.community_slug),
                BindParam::I32(req.public_shop_lat_e5),
                BindParam::I32(req.public_shop_lon_e5),
                BindParam::Text(&landmark_label),
                BindParam::Text(&shop_name),
                BindParam::Text(&shop_category),
                BindParam::I32(i32::from(req.publish_public_pin)),
                BindParam::OptI64(req.osm_node_id),
                BindParam::I32(i32::from(req.osm_sync_consent)),
                BindParam::I64(now),
            ],
        )
        .await
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        let lower = err.to_string().to_ascii_lowercase();
        if lower.contains("unique") || lower.contains("duplicate") {
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::MerchantShopAlreadyClaimed);
            return admin_json_err(
                StatusCode::CONFLICT,
                ErrorCode::MerchantShopAlreadyClaimed.as_str(),
            );
        }
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    let target_ref = format!("merchant:{shop_pubkey}");
    let reason = format!(
        "STOREFRONT_UPDATED:{}",
        admin.auth_method.audit_suffix()
    );
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_MERCHANT_STOREFRONT_UPDATED",
        &target_ref,
        &reason,
        now,
        "admin-merchant-put",
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "merchant_pubkey": shop_pubkey,
            "community_slug": state.config.community_slug,
            "public_shop_lat_e5": req.public_shop_lat_e5,
            "public_shop_lon_e5": req.public_shop_lon_e5,
            "landmark_label": landmark_label,
            "shop_name": shop_name,
            "shop_category": shop_category,
            "publish_public_pin": req.publish_public_pin,
            "osm_sync_consent": req.osm_sync_consent,
            "osm_node_id": req.osm_node_id,
            "updated_at_unix": now,
        }),
    )
}

/// `DELETE /api/v1/admin/map/merchants/{shop_pubkey}` — `Owner`/`BoardAdmin` ONLY.
async fn admin_merchant_storefront_delete_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(shop_pubkey): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if !is_canonical_hex64(&shop_pubkey) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PUBKEY");
    }
    let path = format!("/api/v1/admin/map/merchants/{shop_pubkey}");
    let admin = match authenticate_admin_mutation(
        &state,
        &uri,
        &headers,
        "DELETE",
        &path,
        None,
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if !admin.capabilities.merchants_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let affected = match tx
        .execute(
            "DELETE FROM verified_merchant_storefronts WHERE merchant_pubkey = ?1",
            &[BindParam::Text(&shop_pubkey)],
        )
        .await
    {
        Ok(n) => n,
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let target_ref = format!("merchant:{shop_pubkey}");
    let reason = format!("STOREFRONT_DELETED:{}", admin.auth_method.audit_suffix());
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_MERCHANT_STOREFRONT_DELETED",
        &target_ref,
        &reason,
        now,
        "admin-merchant-delete",
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "deleted": affected > 0,
            "shop_pubkey": shop_pubkey,
        }),
    )
}

// ============================================================================
// 4. Members & Invites Endpoints (6 routes)
// ============================================================================

/// `GET /api/v1/admin/members` — `Owner`/`BoardAdmin`/`Moderator` ONLY (`Educator` -> `403`).
async fn admin_members_list_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let admin = match authenticate_admin_read(&state, &headers, "/api/v1/admin/members").await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.members_read {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let rows = match state
        .pool
        .fetch_all(
            "SELECT m.pubkey_hex64, m.roles_json, m.enrolled_cohorts_json, \
                    m.admitted_at_unix, m.updated_at_unix, m.is_banned \
             FROM community_members m \
             ORDER BY m.admitted_at_unix ASC, m.pubkey_hex64 ASC \
             LIMIT 500",
            &[],
        )
        .await
    {
        Ok(r) => r,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    struct RawMemberRow {
        pubkey_hex64: String,
        roles: Vec<CommunityRole>,
        enrolled_cohorts: Vec<String>,
        admitted_at_unix: i64,
        updated_at_unix: i64,
        is_banned: bool,
    }

    let mut raw_members = Vec::with_capacity(rows.len());
    let mut member_pubkeys = Vec::with_capacity(rows.len());
    for row in rows {
        let Ok(pubkey_hex64) = row.try_get_string("pubkey_hex64") else {
            continue;
        };
        let roles: Vec<CommunityRole> = row
            .try_get_string("roles_json")
            .ok()
            .and_then(|j| serde_json::from_str(&j).ok())
            .unwrap_or_default();
        let enrolled_cohorts: Vec<String> = row
            .try_get_string("enrolled_cohorts_json")
            .ok()
            .and_then(|j| serde_json::from_str(&j).ok())
            .unwrap_or_default();
        let admitted_at_unix = row.try_get_i64("admitted_at_unix").unwrap_or(0);
        let updated_at_unix = row.try_get_i64("updated_at_unix").unwrap_or(0);
        let is_banned = row.try_get_i32("is_banned").unwrap_or(0) != 0;
        member_pubkeys.push(pubkey_hex64.clone());
        raw_members.push(RawMemberRow {
            pubkey_hex64,
            roles,
            enrolled_cohorts,
            admitted_at_unix,
            updated_at_unix,
            is_banned,
        });
    }

    let profiles = match avatars::load_admin_profiles_for_pubkeys(&state, &member_pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    let handles = match avatars::load_admin_handles_for_pubkeys(&state, &member_pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let mut members = Vec::with_capacity(raw_members.len());
    for m in raw_members {
        let profile = profiles.get(&m.pubkey_hex64);
        let primary_handle = handles.get(&m.pubkey_hex64).map(String::as_str);
        members.push(serde_json::json!({
            "pubkey_hex64": m.pubkey_hex64,
            "roles": m.roles,
            "enrolled_cohorts": m.enrolled_cohorts,
            "admitted_at_unix": m.admitted_at_unix,
            "updated_at_unix": m.updated_at_unix,
            "is_banned": m.is_banned,
            "primary_handle": primary_handle,
            "display_name": profile.and_then(|p| p.display_name.as_deref()),
            "nip05": profile.and_then(|p| p.nip05.as_deref()),
            "avatar_sha256": profile.and_then(|p| p.avatar_sha256.as_deref()),
        }));
    }

    admin_json_ok(StatusCode::OK, &serde_json::json!({ "members": members }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminMemberRolesPutRequest {
    roles: Vec<CommunityRole>,
    #[serde(default)]
    enrolled_cohorts: Option<Vec<String>>,
}

async fn count_active_owners_in_tx(tx: &mut crate::db::RelayDbTx<'_>) -> Result<usize, ()> {
    let rows = tx
        .fetch_all(
            "SELECT roles_json FROM community_members WHERE is_banned = 0",
            &[],
        )
        .await
        .map_err(|_| ())?;
    let mut owners = 0usize;
    for row in rows {
        if let Ok(json) = row.try_get_string("roles_json") {
            if let Ok(roles) = serde_json::from_str::<Vec<CommunityRole>>(&json) {
                if roles.contains(&CommunityRole::Owner) {
                    owners = owners.saturating_add(1);
                }
            }
        }
    }
    Ok(owners)
}

/// `PUT /api/v1/admin/members/{pubkey}/roles` — `Owner`/`BoardAdmin` ONLY (`Moderator`/`Educator` -> `403`).
/// Enforces: `BoardAdmin` cannot grant/revoke `Owner`; NEVER removes last active `Owner` (`409 MODERATION_LAST_OWNER_BLOCKED`);
/// triggers synchronous `live_revocation` WS `CLOSED` teardown AND evicts admin RAM sessions on demotion!
async fn admin_member_roles_put_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(target_pubkey): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_canonical_hex64(&target_pubkey) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PUBKEY");
    }
    let path = format!("/api/v1/admin/members/{target_pubkey}/roles");
    let body_sha = sha256_hex(&body);
    let admin = match authenticate_admin_mutation(
        &state,
        &uri,
        &headers,
        "PUT",
        &path,
        Some(&body_sha),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if !admin.capabilities.members_manage_roles {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    if state.is_configured_lnurl_service_pubkey_pub(&target_pubkey) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PUBKEY");
    }

    let Ok(req) = serde_json::from_slice::<AdminMemberRolesPutRequest>(&body) else {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
    };
    if req.roles.is_empty() || req.roles.len() > 11 {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_ROLES");
    }
    let mut dedup_roles: Vec<CommunityRole> = Vec::with_capacity(req.roles.len());
    for r in req.roles {
        if !dedup_roles.contains(&r) {
            dedup_roles.push(r);
        }
    }

    let caller_is_owner = admin.roles.contains(&CommunityRole::Owner);
    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let existing_row = match tx
        .fetch_optional(
            "SELECT roles_json, enrolled_cohorts_json, is_banned FROM community_members \
             WHERE pubkey_hex64 = ?1 LIMIT 1",
            &[BindParam::Text(&target_pubkey)],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_MEMBER_NOT_FOUND");
        }
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let existing_roles: Vec<CommunityRole> = existing_row
        .try_get_string("roles_json")
        .ok()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();
    let existing_cohorts: Vec<String> = existing_row
        .try_get_string("enrolled_cohorts_json")
        .ok()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();
    let is_banned = existing_row.try_get_i32("is_banned").unwrap_or(0) != 0;

    let was_owner = existing_roles.contains(&CommunityRole::Owner);
    let will_be_owner = dedup_roles.contains(&CommunityRole::Owner);

    // Hierarchy: BoardAdmin can NEVER grant or revoke Owner (`ADR-0006` §4.3, §12.3)!
    if (was_owner || will_be_owner) && !caller_is_owner {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_OWNER_ROLE_FORBIDDEN");
    }

    // Last-owner guard (`MODERATION_LAST_OWNER_BLOCKED`)
    if was_owner && !will_be_owner && !is_banned {
        let Ok(active_owners) = count_active_owners_in_tx(&mut tx).await else {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        };
        if active_owners <= 1 {
            let _ = tx.rollback().await;
            drop(_write_guard);
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::ModerationLastOwnerBlocked);
            return admin_json_err(StatusCode::CONFLICT, "MODERATION_LAST_OWNER_BLOCKED");
        }
    }

    let next_cohorts = match req.enrolled_cohorts {
        None => existing_cohorts,
        Some(raw_cohorts) => {
            if raw_cohorts.len() > 32 {
                let _ = tx.rollback().await;
                drop(_write_guard);
                return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
            }
            let mut clean_cohorts = Vec::with_capacity(raw_cohorts.len());
            for c in raw_cohorts {
                let Some(clean) = validate_plain_text_field(&c, 1, 64, true) else {
                    let _ = tx.rollback().await;
                    drop(_write_guard);
                    return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD");
                };
                if !clean_cohorts.contains(&clean) {
                    clean_cohorts.push(clean);
                }
            }
            clean_cohorts
        }
    };
    let Ok(roles_json) = serde_json::to_string(&dedup_roles) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
    };
    let Ok(cohorts_json) = serde_json::to_string(&next_cohorts) else {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::INTERNAL_SERVER_ERROR, "RELAY_UNREACHABLE");
    };

    if tx
        .execute(
            "UPDATE community_members \
             SET roles_json = ?1, enrolled_cohorts_json = ?2, updated_at_unix = ?3 \
             WHERE pubkey_hex64 = ?4",
            &[
                BindParam::Text(&roles_json),
                BindParam::Text(&cohorts_json),
                BindParam::I64(now),
                BindParam::Text(&target_pubkey),
            ],
        )
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    let target_ref = format!("member:{target_pubkey}");
    let reason = format!("ROLES_UPDATED:{}", admin.auth_method.audit_suffix());
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        "ADMIN_MEMBER_ROLES_UPDATED",
        &target_ref,
        &reason,
        now,
        "admin-member-roles",
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    // Synchronous live revocation + immediate RAM session eviction on downgrade!
    let next_acl = if is_banned || dedup_roles.is_empty() {
        None
    } else {
        Some((
            dedup_roles.clone(),
            state.build_member_channel_acl_policy_pub(
                &target_pubkey,
                &dedup_roles,
                next_cohorts.clone(),
            ),
        ))
    };
    let ws_closed_count = state.subscriptions.apply_member_acl_update(
        &state.config.community_slug,
        &target_pubkey,
        next_acl,
        None,
    );
    // Evict active volatile RAM admin sessions on full demotion OR any partial admin role downgrade (`SEC-SE-09`)
    let any_admin_role_removed = existing_roles.iter().any(|r| {
        matches!(
            r,
            CommunityRole::Owner
                | CommunityRole::BoardAdmin
                | CommunityRole::Moderator
                | CommunityRole::Educator
        ) && !dedup_roles.contains(r)
    });
    if !is_admin_dashboard_eligible(&dedup_roles) || any_admin_role_removed {
        state.admin_api.evict_sessions_for_pubkey(&target_pubkey);
    }
    if !dedup_roles.contains(&CommunityRole::Tourist) {
        state.revoke_tourist(&target_pubkey);
    }
    if let Err(err) = state
        .refresh_classroom_lesson_acl_index_locked("admin-member-roles")
        .await
    {
        drop(_write_guard);
        state.metrics.record_error(MODULE_BOUNDARY, err.code);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "pubkey_hex64": target_pubkey,
            "roles": dedup_roles,
            "enrolled_cohorts": next_cohorts,
            "ws_closed_count": ws_closed_count,
            "updated_at_unix": now,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminMemberBanRequest {
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    unban: bool,
}

/// `POST /api/v1/admin/members/{pubkey}/ban` — `Owner`/`BoardAdmin`/`Moderator` (`Educator` -> `403`).
/// Enforces: `Moderator` cannot ban `Owner`/`BoardAdmin`/`Moderator`; `BoardAdmin` cannot ban `Owner`;
/// NEVER bans last active `Owner` (`409 MODERATION_LAST_OWNER_BLOCKED`); triggers synchronous WS `CLOSED`
/// teardown AND evicts all active admin RAM sessions!
async fn admin_member_ban_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(target_pubkey): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_canonical_hex64(&target_pubkey) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PUBKEY");
    }
    let path = format!("/api/v1/admin/members/{target_pubkey}/ban");
    let body_sha = if body.is_empty() {
        None
    } else {
        Some(sha256_hex(&body))
    };
    let admin = match authenticate_admin_mutation(
        &state,
        &uri,
        &headers,
        "POST",
        &path,
        body_sha.as_deref(),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if !admin.capabilities.members_ban {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let req = if body.is_empty() {
        AdminMemberBanRequest {
            reason: None,
            unban: false,
        }
    } else {
        match serde_json::from_slice::<AdminMemberBanRequest>(&body) {
            Ok(parsed) => parsed,
            Err(_) => return admin_json_err(StatusCode::BAD_REQUEST, "ADMIN_INVALID_PAYLOAD"),
        }
    };

    let caller_is_owner = admin.roles.contains(&CommunityRole::Owner);
    let caller_is_board = admin.roles.contains(&CommunityRole::BoardAdmin);

    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let existing_row = match tx
        .fetch_optional(
            "SELECT roles_json, enrolled_cohorts_json, is_banned FROM community_members \
             WHERE pubkey_hex64 = ?1 LIMIT 1",
            &[BindParam::Text(&target_pubkey)],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::NOT_FOUND, "ADMIN_MEMBER_NOT_FOUND");
        }
        Err(_) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let target_roles: Vec<CommunityRole> = existing_row
        .try_get_string("roles_json")
        .ok()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();
    let target_cohorts: Vec<String> = existing_row
        .try_get_string("enrolled_cohorts_json")
        .ok()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();
    let currently_banned = existing_row.try_get_i32("is_banned").unwrap_or(0) != 0;

    let target_is_owner = target_roles.contains(&CommunityRole::Owner);
    let target_is_steward = target_roles.iter().any(|r| r.is_steward());

    if !caller_is_owner && !caller_is_board && target_is_steward {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_HIERARCHY_FORBIDDEN");
    }
    if !caller_is_owner && target_is_owner {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_OWNER_ROLE_FORBIDDEN");
    }

    let next_banned = !req.unban;
    if next_banned && target_is_owner && !currently_banned {
        let Ok(active_owners) = count_active_owners_in_tx(&mut tx).await else {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        };
        if active_owners <= 1 {
            let _ = tx.rollback().await;
            drop(_write_guard);
            state
                .metrics
                .record_error(MODULE_BOUNDARY, ErrorCode::ModerationLastOwnerBlocked);
            return admin_json_err(StatusCode::CONFLICT, "MODERATION_LAST_OWNER_BLOCKED");
        }
    }

    if tx
        .execute(
            "UPDATE community_members SET is_banned = ?1, updated_at_unix = ?2 WHERE pubkey_hex64 = ?3",
            &[
                BindParam::I32(i32::from(next_banned)),
                BindParam::I64(now),
                BindParam::Text(&target_pubkey),
            ],
        )
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    let clean_reason_tag = req
        .reason
        .as_deref()
        .and_then(|r| validate_plain_text_field(r, 1, 32, true))
        .map(|s| {
            s.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_uppercase()
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
        })
        .unwrap_or_else(|| {
            if next_banned {
                "MODERATION_BAN".to_string()
            } else {
                "MODERATION_UNBAN".to_string()
            }
        });
    let action = if next_banned {
        "ADMIN_MEMBER_BANNED"
    } else {
        "ADMIN_MEMBER_UNBANNED"
    };
    let reason_code = format!("{clean_reason_tag}:{}", admin.auth_method.audit_suffix());
    let target_ref = format!("member:{target_pubkey}");
    if append_audit_log_in_tx(
        &mut tx,
        &admin.pubkey,
        action,
        &target_ref,
        &reason_code,
        now,
        "admin-member-ban",
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }

    let next_acl = if next_banned || target_roles.is_empty() {
        None
    } else {
        Some((
            target_roles.clone(),
            state.build_member_channel_acl_policy_pub(
                &target_pubkey,
                &target_roles,
                target_cohorts,
            ),
        ))
    };
    let ws_closed_count = state.subscriptions.apply_member_acl_update(
        &state.config.community_slug,
        &target_pubkey,
        next_acl,
        None,
    );
    if next_banned {
        state.admin_api.evict_sessions_for_pubkey(&target_pubkey);
        state.revoke_tourist(&target_pubkey);
    }
    if let Err(err) = state
        .refresh_classroom_lesson_acl_index_locked("admin-member-ban")
        .await
    {
        drop(_write_guard);
        state.metrics.record_error(MODULE_BOUNDARY, err.code);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "pubkey_hex64": target_pubkey,
            "is_banned": next_banned,
            "ws_closed_count": ws_closed_count,
            "updated_at_unix": now,
        }),
    )
}

/// `GET /api/v1/admin/invites` — `Owner`/`BoardAdmin`/`Moderator` (`Educator` -> `403`).
/// Returns hashed invite metadata ONLY (raw codes are never persisted in DB).
async fn admin_invites_list_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let admin = match authenticate_admin_read(&state, &headers, "/api/v1/admin/invites").await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.invites_read {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let rows = match state
        .pool
        .fetch_all(
            "SELECT code_sha256, target_role, issued_by_pubkey, issued_at_unix, \
                    expires_at_unix, max_uses, uses, revoked \
             FROM admission_invites \
             ORDER BY issued_at_unix DESC \
             LIMIT 100",
            &[],
        )
        .await
    {
        Ok(r) => r,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let mut invites = Vec::with_capacity(rows.len());
    for row in rows {
        let Ok(code_sha256) = row.try_get_string("code_sha256") else {
            continue;
        };
        invites.push(serde_json::json!({
            "code_sha256": code_sha256,
            "role": row.try_get_string("target_role").unwrap_or_default(),
            "issued_by_pubkey": row.try_get_string("issued_by_pubkey").unwrap_or_default(),
            "issued_at_unix": row.try_get_i64("issued_at_unix").unwrap_or(0),
            "expires_at_unix": row.try_get_i64("expires_at_unix").unwrap_or(0),
            "max_uses": row.try_get_i32("max_uses").unwrap_or(0),
            "uses": row.try_get_i32("uses").unwrap_or(0),
            "revoked": row.try_get_i32("revoked").unwrap_or(0) != 0,
        }));
    }

    admin_json_ok(StatusCode::OK, &serde_json::json!({ "invites": invites }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminCreateInviteRequest {
    #[serde(default, alias = "target_role")]
    role: Option<String>,
    #[serde(default)]
    max_uses: Option<u32>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

/// `POST /api/v1/admin/invites` — `Owner`/`BoardAdmin` ONLY (`Moderator`/`Educator` -> `403`).
/// Reuses Tier-1 `admission::issue_invite_in_tx` and returns once-only `{ invite_code, invite_uri, code_sha256, role, max_uses, expires_at_unix }`.
async fn admin_invites_create_handler(
    State(state): State<Arc<RelayAppState>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body_sha = if body.is_empty() {
        None
    } else {
        Some(sha256_hex(&body))
    };
    let admin = match authenticate_admin_mutation(
        &state,
        &uri,
        &headers,
        "POST",
        "/api/v1/admin/invites",
        body_sha.as_deref(),
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if !admin.capabilities.invites_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let req = if body.is_empty() {
        AdminCreateInviteRequest {
            role: None,
            max_uses: None,
            ttl_seconds: None,
        }
    } else {
        match serde_json::from_slice::<AdminCreateInviteRequest>(&body) {
            Ok(parsed) => parsed,
            Err(_) => return admin_json_err(StatusCode::BAD_REQUEST, "ADMISSION_INVITE_MALFORMED"),
        }
    };

    let target_role = match req.role.as_deref() {
        None => CommunityRole::Neighbor,
        Some(raw) => match parse_grantable_role_str(raw.trim()) {
            Some(r) => r,
            None => return admin_json_err(StatusCode::BAD_REQUEST, "ADMISSION_INVITE_MALFORMED"),
        },
    };
    let max_uses = req.max_uses.unwrap_or(DEFAULT_ADMISSION_INVITE_MAX_USES);
    let ttl_seconds = req
        .ttl_seconds
        .unwrap_or(DEFAULT_ADMISSION_INVITE_TTL_SECONDS);
    if !(1..=MAX_ADMISSION_INVITE_USES).contains(&max_uses)
        || !(MIN_ADMISSION_INVITE_TTL_SECONDS..=MAX_ADMISSION_INVITE_TTL_SECONDS)
            .contains(&ttl_seconds)
    {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMISSION_INVITE_MALFORMED");
    }

    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let reason_code = format!("ADMIN_INVITE_ISSUED:{}", admin.auth_method.audit_suffix());
    let issued = match issue_invite_in_tx(
        &mut tx,
        &admin.pubkey,
        &state.relay_host,
        target_role,
        max_uses,
        ttl_seconds,
        &reason_code,
        now,
        state.entropy.as_ref(),
        "admin-invite-create",
    )
    .await
    {
        Ok(out) => out,
        Err(err) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            let status = match err.code {
                ErrorCode::AdmissionInviteMalformed => StatusCode::BAD_REQUEST,
                ErrorCode::RelayRateLimited => StatusCode::TOO_MANY_REQUESTS,
                ErrorCode::RelayMembershipDenied | ErrorCode::RelayChannelAclDenied => {
                    StatusCode::FORBIDDEN
                }
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            return admin_json_err(status, err.code.as_str());
        }
    };

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
    }
    drop(_write_guard);

    let resp = admin_json_ok(
        StatusCode::CREATED,
        &serde_json::json!({
            "invite_code": issued.invite_code.as_str(),
            "invite_uri": issued.invite_uri.as_str(),
            "code_sha256": issued.code_sha256.as_str(),
            "role": issued.target_role,
            "max_uses": issued.max_uses,
            "expires_at_unix": issued.expires_at_unix,
        }),
    );
    drop(issued);
    resp
}

/// `DELETE /api/v1/admin/invites/{code_sha256}` — `Owner`/`BoardAdmin` ONLY (`Moderator`/`Educator` -> `403`).
async fn admin_invites_delete_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(code_sha256): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if !is_canonical_hex64(&code_sha256) {
        return admin_json_err(StatusCode::BAD_REQUEST, "ADMISSION_INVITE_MALFORMED");
    }
    let path = format!("/api/v1/admin/invites/{code_sha256}");
    let admin = match authenticate_admin_mutation(
        &state,
        &uri,
        &headers,
        "DELETE",
        &path,
        None,
        true,
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if !admin.capabilities.invites_write {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
        }
    };

    let revoke_reason = format!("ADMIN_INVITE_REVOKED:{}", admin.auth_method.audit_suffix());
    match revoke_invite_in_tx_with_reason(
        &mut tx,
        &admin.pubkey,
        &admin.roles,
        &code_sha256,
        &revoke_reason,
        now,
        "admin-invite-revoke",
    )
    .await
    {
        Ok(()) => {
            if tx.commit().await.is_err() {
                drop(_write_guard);
                return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE");
            }
            drop(_write_guard);
            admin_json_ok(
                StatusCode::OK,
                &serde_json::json!({
                    "revoked": true,
                    "code_sha256": code_sha256,
                }),
            )
        }
        Err(RevokeInviteError::NotFoundOrAlreadyRevoked) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            admin_json_err(StatusCode::NOT_FOUND, "ADMISSION_INVITE_INVALID")
        }
        Err(RevokeInviteError::Forbidden) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN")
        }
        Err(RevokeInviteError::DbUnavailable) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE")
        }
    }
}

// ============================================================================
// 5. Audit Log Endpoint (1 route)
// ============================================================================

/// `GET /api/v1/admin/audit-log` — `Owner`/`BoardAdmin`/`Moderator` ONLY (`Educator` -> `403`).
/// Returns the latest 100 hash-chained rows from `moderation_audit_log`.
async fn admin_audit_log_get_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let admin = match authenticate_admin_read(&state, &headers, "/api/v1/admin/audit-log").await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if !admin.capabilities.audit_log_read {
        return admin_json_err(StatusCode::FORBIDDEN, "ADMIN_ROLE_FORBIDDEN");
    }

    let rows = match state
        .pool
        .fetch_all(
            "SELECT seq, prev_hash, steward_pubkey, action, target_ref, reason_code, \
                    timestamp_unix, entry_hash \
             FROM moderation_audit_log \
             ORDER BY seq DESC \
             LIMIT 100",
            &[],
        )
        .await
    {
        Ok(r) => r,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    struct RawAuditEntry {
        seq: i64,
        prev_hash: String,
        steward_pubkey: String,
        action: String,
        target_ref: String,
        reason_code: String,
        timestamp_unix: i64,
        entry_hash: String,
    }

    let mut raw_entries = Vec::with_capacity(rows.len());
    let mut steward_pubkeys = Vec::with_capacity(rows.len());
    for row in rows {
        let steward_pubkey = row.try_get_string("steward_pubkey").unwrap_or_default();
        steward_pubkeys.push(steward_pubkey.clone());
        raw_entries.push(RawAuditEntry {
            seq: row.try_get_i64("seq").unwrap_or(0),
            prev_hash: row.try_get_string("prev_hash").unwrap_or_default(),
            steward_pubkey,
            action: row.try_get_string("action").unwrap_or_default(),
            target_ref: row.try_get_string("target_ref").unwrap_or_default(),
            reason_code: row.try_get_string("reason_code").unwrap_or_default(),
            timestamp_unix: row.try_get_i64("timestamp_unix").unwrap_or(0),
            entry_hash: row.try_get_string("entry_hash").unwrap_or_default(),
        });
    }

    let profiles = match avatars::load_admin_profiles_for_pubkeys(&state, &steward_pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };
    let handles = match avatars::load_admin_handles_for_pubkeys(&state, &steward_pubkeys).await {
        Ok(m) => m,
        Err(_) => return admin_json_err(StatusCode::SERVICE_UNAVAILABLE, "RELAY_UNREACHABLE"),
    };

    let mut entries = Vec::with_capacity(raw_entries.len());
    for e in raw_entries {
        let profile = profiles.get(&e.steward_pubkey);
        let steward_handle = handles.get(&e.steward_pubkey).map(String::as_str);
        entries.push(serde_json::json!({
            "seq": e.seq,
            "prev_hash": e.prev_hash,
            "steward_pubkey": e.steward_pubkey,
            "action": e.action,
            "target_ref": e.target_ref,
            "reason_code": e.reason_code,
            "timestamp_unix": e.timestamp_unix,
            "entry_hash": e.entry_hash,
            "steward_display_name": profile.and_then(|p| p.display_name.as_deref()),
            "steward_handle": steward_handle,
            "steward_avatar_sha256": profile.and_then(|p| p.avatar_sha256.as_deref()),
        }));
    }

    admin_json_ok(StatusCode::OK, &serde_json::json!({ "entries": entries }))
}

/// Mounts all Slice-1, Slice-2 & Slice-3 `/api/v1/admin/*` routes (`16 KiB` default body limit;
/// route-scoped `64 KiB` for Classroom JSON endpoints; route-scoped `16 KiB` for Governance
/// phone-signing & other Admin JSON endpoints; route-scoped `2 MiB` strictly for
/// `POST /api/v1/admin/classroom/cover-upload` and `POST /api/v1/admin/profile/media-upload`).
pub fn mount_admin_routes(router: Router<Arc<RelayAppState>>) -> Router<Arc<RelayAppState>> {
    let limit = DefaultBodyLimit::max(ADMIN_API_MAX_BODY_BYTES);
    let classroom_limit = DefaultBodyLimit::max(CLASSROOM_ADMIN_MAX_BODY_BYTES);
    let classroom_cover_limit = DefaultBodyLimit::max(CLASSROOM_COVER_MAX_BYTES);
    let profile_media_limit = DefaultBodyLimit::max(ADMIN_PROFILE_MEDIA_MAX_BYTES);
    let governance_limit = DefaultBodyLimit::max(GOVERNANCE_ADMIN_MAX_BODY_BYTES);
    router
        .route(
            "/api/v1/admin/auth/challenge",
            post(admin_auth_challenge_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/auth/login",
            post(admin_auth_login_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/auth/qr-challenge",
            post(admin_auth_qr_challenge_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/auth/qr-resolve",
            post(admin_auth_qr_resolve_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/auth/qr-approve",
            post(admin_auth_qr_approve_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/auth/qr-poll",
            post(admin_auth_qr_poll_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/auth/logout",
            post(admin_auth_logout_handler).layer(limit),
        )
        .route("/api/v1/admin/me", get(admin_me_handler))
        .route(
            "/api/v1/admin/avatars/{pubkey}",
            get(avatars::admin_avatar_get_handler),
        )
        .route(
            "/api/v1/admin/map/config",
            get(admin_map_config_get_handler)
                .put(admin_map_config_put_handler)
                .layer(limit),
        )
        .route(
            "/api/v1/admin/map/osm-sync",
            post(admin_map_osm_sync_handler).layer(limit),
        )
        .route("/api/v1/admin/merchants", get(admin_merchants_list_handler))
        .route(
            "/api/v1/admin/merchants/shop-invite",
            post(merchant_claims::admin_merchant_shop_invite_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/merchants/claims",
            get(merchant_claims::admin_merchant_claims_list_handler),
        )
        .route(
            "/api/v1/admin/merchants/claims/{claim_id}/approve",
            post(merchant_claims::admin_merchant_claim_approve_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/merchants/claims/{claim_id}/reject",
            post(merchant_claims::admin_merchant_claim_reject_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/map/merchants/{shop_pubkey}",
            put(admin_merchant_storefront_put_handler)
                .delete(admin_merchant_storefront_delete_handler)
                .layer(limit),
        )
        .route("/api/v1/admin/members", get(admin_members_list_handler))
        .route(
            "/api/v1/admin/members/{pubkey}/roles",
            put(admin_member_roles_put_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/members/{pubkey}/ban",
            post(admin_member_ban_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/invites",
            get(admin_invites_list_handler)
                .post(admin_invites_create_handler)
                .layer(limit),
        )
        .route(
            "/api/v1/admin/invites/{code_sha256}",
            delete(admin_invites_delete_handler),
        )
        .route(
            "/api/v1/admin/audit-log",
            get(admin_audit_log_get_handler),
        )
        .route(
            "/api/v1/admin/classroom",
            get(classroom::admin_classroom_get_handler),
        )
        .route(
            "/api/v1/admin/classroom/publish",
            post(classroom::admin_classroom_publish_handler).layer(classroom_limit),
        )
        .route(
            "/api/v1/admin/classroom/delete",
            post(classroom::admin_classroom_delete_handler).layer(classroom_limit),
        )
        .route(
            "/api/v1/admin/classroom/sign-requests",
            post(classroom::admin_classroom_sign_request_create_handler).layer(classroom_limit),
        )
        .route(
            "/api/v1/admin/classroom/sign-requests/pending",
            get(classroom::admin_classroom_sign_requests_pending_handler),
        )
        .route(
            "/api/v1/admin/classroom/sign-requests/{req_id}/complete",
            post(classroom::admin_classroom_sign_request_complete_handler).layer(classroom_limit),
        )
        .route(
            "/api/v1/admin/classroom/sign-requests/{req_id}",
            delete(classroom::admin_classroom_sign_request_delete_handler),
        )
        .route(
            "/api/v1/admin/classroom/cover-upload",
            post(classroom::admin_classroom_cover_upload_handler).layer(classroom_cover_limit),
        )
        .route(
            "/api/v1/admin/classroom/covers/{sha256}",
            get(classroom::admin_classroom_cover_get_handler),
        )
        .route(
            "/api/v1/admin/classroom/media-upload",
            post(classroom::admin_classroom_media_upload_handler)
                .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/api/v1/admin/classroom/media/{sha256}",
            get(classroom::admin_classroom_media_get_handler),
        )
        .route(
            "/api/v1/admin/profile",
            get(profile::admin_profile_get_handler)
                .put(profile::admin_profile_put_handler)
                .layer(limit),
        )
        .route(
            "/api/v1/admin/profile/media-upload",
            post(profile::admin_profile_media_upload_handler).layer(profile_media_limit),
        )
        .route(
            "/api/v1/admin/profile/media/{sha256}",
            get(profile::admin_profile_media_get_handler),
        )
        .route(
            "/api/v1/admin/townsquare",
            get(townsquare::admin_townsquare_get_handler),
        )
        .route(
            "/api/v1/admin/townsquare/posts/{event_id}/remove",
            post(townsquare::admin_townsquare_post_remove_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/townsquare/reports/{event_id}/dismiss",
            post(townsquare::admin_townsquare_report_dismiss_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/townsquare/policy",
            put(townsquare::admin_townsquare_policy_put_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/townsquare/announcements/pins",
            put(townsquare::admin_townsquare_announcements_pins_put_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/townsquare/announcements/publish",
            post(townsquare::admin_townsquare_announcements_publish_handler).layer(limit),
        )
        .route("/api/v1/admin/chats", get(chats::admin_chats_get_handler))
        .route(
            "/api/v1/admin/chats/groups/publish",
            post(chats::admin_chats_groups_publish_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/chats/groups/{slug}/archive",
            post(chats::admin_chats_group_archive_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/chats/groups/{slug}/restore",
            post(chats::admin_chats_group_restore_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/chats/groups/{slug}/messages",
            get(chats::admin_chats_group_messages_get_handler),
        )
        .route(
            "/api/v1/admin/chats/messages/{event_id}/remove",
            post(chats::admin_chats_message_remove_handler).layer(limit),
        )
        .route(
            "/api/v1/admin/governance/sign-requests",
            post(governance_sign::admin_governance_sign_request_create_handler)
                .layer(governance_limit),
        )
        .route(
            "/api/v1/admin/governance/sign-requests/pending",
            get(governance_sign::admin_governance_sign_requests_pending_handler),
        )
        .route(
            "/api/v1/admin/governance/sign-requests/{req_id}/complete",
            post(governance_sign::admin_governance_sign_request_complete_handler)
                .layer(governance_limit),
        )
        .route(
            "/api/v1/admin/governance/sign-requests/{req_id}",
            delete(governance_sign::admin_governance_sign_request_delete_handler),
        )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{
        db::init_sqlite_pool,
        map_merchants::{MapMerchantsResponseDto, OsmOverpassSyncPort},
        map_tiles::{MapBoundingBox, RelayMapConfig},
        startup_preflight::{RelayFeatureFlagsConfig, RelayServerConfig},
        ws_transport::build_router,
    };
    use axum::{
        body::Body,
        http::{Method, Request},
    };
    use core_custody::SeparatedKeyVault;
    use core_ports::{ClockPort, TileUpstreamPort};
    use core_protocol_engine::{
        moderation_and_blossom::{verify_audit_chain, AuditLogEntry},
        nip42::RelayBootConfig,
    };
    use core_redaction::RedactionGate;
    use core_types::DirectoryCard7Fields;
    use http_body_util::BodyExt;
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use test_doubles::{SeededDeterministicRng, VirtualClock};
    use tower::ServiceExt;

    const TEST_ORIGIN: &str = "https://relay.kijiji-e1.example";
    const TEST_WSS: &str = "wss://relay.kijiji-e1.example";
    const TEST_MEDIA: &str = "https://media.kijiji-e1.example";

    struct MockTileUpstream {
        fetches: AtomicUsize,
    }

    impl MockTileUpstream {
        fn new() -> Self {
            Self {
                fetches: AtomicUsize::new(0),
            }
        }

        fn fetch_count(&self) -> usize {
            self.fetches.load(Ordering::SeqCst)
        }
    }

    impl TileUpstreamPort for MockTileUpstream {
        fn fetch_tile_png(
            &self,
            _z: u8,
            _x: u32,
            _y: u32,
            _trace_id: &str,
        ) -> Result<Vec<u8>, DomainError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            Ok(vec![
                0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H',
                b'D', b'R',
            ])
        }
    }

    struct MockOsmOverpassSync {
        payload: Vec<u8>,
    }

    impl OsmOverpassSyncPort for MockOsmOverpassSync {
        fn fetch_osm_bitcoin_merchants<'a>(
            &'a self,
            _bbox: MapBoundingBox,
            _trace_id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, DomainError>> + Send + 'a>> {
            let bytes = self.payload.clone();
            Box::pin(async move { Ok(bytes) })
        }
    }

    fn base64_encode_std(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
            let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
            if chunk.len() > 1 {
                out.push(char::from(TABLE[((n >> 6) & 0x3F) as usize]));
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(char::from(TABLE[(n & 0x3F) as usize]));
            } else {
                out.push('=');
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_nip98_bearer_header(
        vault: &SeparatedKeyVault,
        origin: &str,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        nonce: &str,
        created_at: i64,
    ) -> String {
        let mut tags = vec![
            vec!["method".to_string(), method.to_string()],
            vec!["u".to_string(), format!("{origin}{path}")],
            vec!["nonce".to_string(), nonce.to_string()],
        ];
        if let Some(b) = body {
            if !b.is_empty() {
                tags.push(vec!["payload".to_string(), sha256_hex(b)]);
            }
        }
        let ev = vault
            .sign_nostr_event(created_at, 27235, tags, String::new(), "t-admin-nip98")
            .unwrap();
        let json = serde_json::to_vec(&ev).unwrap();
        format!("Nostr {}", base64_encode_std(&json))
    }

    fn make_test_config(owner_pk: &str) -> RelayServerConfig {
        RelayServerConfig {
            community_slug: "kijiji-e1".to_string(),
            boot: RelayBootConfig {
                require_relay_membership: true,
                nip42_enforce_read: true,
                nip42_enforce_write: true,
                reject_legacy_nip04: true,
                canonical_wss_url: TEST_WSS.to_string(),
                rate_limiter_enabled: true,
                owner_pubkey_hex64: owner_pk.to_string(),
            },
            blossom_url: TEST_MEDIA.to_string(),
            max_connections_per_pubkey: 5,
            events_per_minute_per_pubkey: 60,
            pre_auth_timeout_secs: 15,
            enforce_blossom_host_header: false,
            allow_shop_manager_in_merchants: true,
            directory_card: DirectoryCard7Fields {
                name: "Kijiji Sprint E Test".to_string(),
                welcome_summary: "Closed Bitcoin community test relay.".to_string(),
                approx_member_count: 5,
                verified_merchant_count: 1,
                supported_languages: vec!["en".to_string()],
                local_currency: "KES".to_string(),
                public_classroom_preview_refs: vec![],
            },
            lnurl_profile: None,
            lnurl_min_sendable_msats: 1_000,
            lnurl_max_sendable_msats: 10_000_000_000,
            platform_lnurl_nostr_pubkey: None,
        }
    }

    fn assert_admin_security_headers(resp: &axum::response::Response) {
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "every /api/v1/admin/* response MUST emit Cache-Control: no-store"
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff"),
            "every /api/v1/admin/* response MUST emit X-Content-Type-Options: nosniff"
        );
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_admin_req(
        app: &Router,
        method: Method,
        uri: &str,
        auth_header: Option<&str>,
        csrf_header: Option<&str>,
        origin: Option<&str>,
        sec_fetch_site: Option<&str>,
        body: &str,
        peer_ip: IpAddr,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(SocketAddr::new(peer_ip, 51234)));
        if let Some(a) = auth_header {
            builder = builder.header(header::AUTHORIZATION, a);
        }
        if let Some(c) = csrf_header {
            builder = builder.header("x-kijiji-csrf", c);
        }
        if let Some(o) = origin {
            builder = builder.header(header::ORIGIN, o);
        }
        if let Some(s) = sec_fetch_site {
            builder = builder.header("sec-fetch-site", s);
        }
        let resp = app
            .clone()
            .oneshot(builder.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        assert_admin_security_headers(&resp);
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    }

    async fn build_sprint_e_harness(
        osm_payload: Value,
    ) -> (
        Arc<RelayAppState>,
        Router,
        Arc<VirtualClock>,
        Arc<SeededDeterministicRng>,
        Arc<MockTileUpstream>,
        SeparatedKeyVault,
        SeparatedKeyVault,
        SeparatedKeyVault,
        SeparatedKeyVault,
        SeparatedKeyVault,
        SeparatedKeyVault,
        SeparatedKeyVault,
    ) {
        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let clock = Arc::new(VirtualClock::new(1_701_000_000));
        let rng = Arc::new(SeededDeterministicRng::new(9001));

        let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-own").unwrap();
        let board = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-ba").unwrap();
        let moderator = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-mod").unwrap();
        let educator = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-edu").unwrap();
        let merchant = SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-mer").unwrap();
        let neighbor = SeparatedKeyVault::generate_new(rng.as_ref(), "666666", "t-nei").unwrap();
        let banned = SeparatedKeyVault::generate_new(rng.as_ref(), "777777", "t-ban").unwrap();

        let tile_dir = std::env::temp_dir().join(format!(
            "pca_admin_e1_tiles_{}_{}",
            std::process::id(),
            rng.next_u64_test()
        ));
        let _ = std::fs::create_dir_all(&tile_dir);

        let map_cfg = RelayMapConfig {
            tile_cache_dir: Some(tile_dir),
            osm_sync_enabled: true,
            ..Default::default()
        };

        let mock_tiles = Arc::new(MockTileUpstream::new());
        let mock_osm: Arc<dyn OsmOverpassSyncPort> = Arc::new(MockOsmOverpassSync {
            payload: serde_json::to_vec(&osm_payload).unwrap(),
        });

        let state = RelayAppState::try_new_with_ops_map_and_admin(
            pool,
            make_test_config(owner.nostr_pubkey_hex64()),
            RelayFeatureFlagsConfig::default(),
            None,
            Arc::new(RedactionGate::new()),
            clock.clone(),
            rng.clone(),
            map_cfg,
            mock_tiles.clone(),
            mock_osm,
            true,
            Vec::new(),
            "t-e1-boot",
        )
        .await
        .unwrap();

        state
            .upsert_member(board.nostr_pubkey_hex64(), &[CommunityRole::BoardAdmin], &[], false, "t")
            .await
            .unwrap();
        state
            .upsert_member(moderator.nostr_pubkey_hex64(), &[CommunityRole::Moderator], &[], false, "t")
            .await
            .unwrap();
        state
            .upsert_member(educator.nostr_pubkey_hex64(), &[CommunityRole::Educator], &[], false, "t")
            .await
            .unwrap();
        state
            .upsert_member(merchant.nostr_pubkey_hex64(), &[CommunityRole::VerifiedMerchant], &[], false, "t")
            .await
            .unwrap();
        state
            .upsert_member(neighbor.nostr_pubkey_hex64(), &[CommunityRole::Neighbor], &[], false, "t")
            .await
            .unwrap();
        state
            .upsert_member(banned.nostr_pubkey_hex64(), &[CommunityRole::BoardAdmin], &[], true, "t")
            .await
            .unwrap();

        let app = build_router(state.clone());
        (
            state, app, clock, rng, mock_tiles, owner, board, moderator, educator, merchant,
            neighbor, banned,
        )
    }

    trait RngNextU64 {
        fn next_u64_test(&self) -> u64;
    }

    impl RngNextU64 for SeededDeterministicRng {
        fn next_u64_test(&self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }
    }

    async fn qr_login_helper(
        app: &Router,
        clock: &VirtualClock,
        vault: &SeparatedKeyVault,
        nonce_prefix: &str,
        ip: IpAddr,
    ) -> (String, String, Value) {
        let (st_ch, ch) = send_admin_req(
            app,
            Method::POST,
            "/api/v1/admin/auth/qr-challenge",
            None,
            None,
            Some(TEST_ORIGIN),
            Some("same-origin"),
            "",
            ip,
        )
        .await;
        assert_eq!(st_ch, StatusCode::OK);
        let challenge_id = ch["challenge_id"].as_str().unwrap().to_string();
        let short_code = ch["short_code"].as_str().unwrap().to_string();
        let poll_secret = ch["poll_secret"].as_str().unwrap().to_string();
        let sas_code = ch["sas_code"].as_str().unwrap().to_string();
        let qr_uri = ch["qr_uri"].as_str().unwrap().to_string();
        assert!(!qr_uri.contains(&poll_secret), "poll_secret MUST NEVER appear in qr_uri!");
        assert!(!short_code.contains(&poll_secret));
        assert!(qr_uri.starts_with("kijiji-admin-login://v1?relay="));

        // Approve using short_code + SAS
        let approve_body = serde_json::json!({
            "short_code": short_code,
            "sas_code": sas_code,
        })
        .to_string();
        let auth = sign_nip98_bearer_header(
            vault,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admin/auth/qr-approve",
            Some(approve_body.as_bytes()),
            &format!("{nonce_prefix}-approve"),
            clock.now_unix(),
        );
        let (st_ap, _) = send_admin_req(
            app,
            Method::POST,
            "/api/v1/admin/auth/qr-approve",
            Some(&auth),
            None,
            None,
            None,
            &approve_body,
            ip,
        )
        .await;
        assert_eq!(st_ap, StatusCode::OK);

        // Poll once -> receives session_token + csrf_token
        let poll_body = serde_json::json!({
            "challenge_id": challenge_id,
            "poll_secret": poll_secret,
        })
        .to_string();
        let (st_poll, poll_json) = send_admin_req(
            app,
            Method::POST,
            "/api/v1/admin/auth/qr-poll",
            None,
            None,
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &poll_body,
            ip,
        )
        .await;
        assert_eq!(st_poll, StatusCode::OK);
        assert_eq!(poll_json["status"], "approved");
        let tok = poll_json["session_token"].as_str().unwrap().to_string();
        let csrf = poll_json["csrf_token"].as_str().unwrap().to_string();
        assert!(tok.starts_with("adm_") && tok.len() == 36);
        (tok, csrf, poll_json)
    }

    #[tokio::test]
    async fn sprint_e_qr_and_nip07_auth_lifecycle_ttl_caps_and_csrf_guards() {
        let (state, app, clock, _rng, _tiles, owner, _board, _mod, _edu, merchant, neighbor, banned) =
            build_sprint_e_harness(serde_json::json!({ "elements": [] })).await;
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

        // 1. QR challenge -> pending poll -> qr-resolve (short_code + challenge_id) -> bad SAS 403 -> approve -> single-use poll
        let (st_ch, ch) = send_admin_req(
            &app,
            Method::POST,
            "/api/v1/admin/auth/qr-challenge",
            None,
            None,
            Some(TEST_ORIGIN),
            Some("same-origin"),
            "",
            ip,
        )
        .await;
        assert_eq!(st_ch, StatusCode::OK);
        let cid = ch["challenge_id"].as_str().unwrap();
        let sc = ch["short_code"].as_str().unwrap();
        let poll_secret = ch["poll_secret"].as_str().unwrap();
        let sas = ch["sas_code"].as_str().unwrap();
        assert!(!ch["qr_uri"].as_str().unwrap().contains(poll_secret));

        // SEC-SE-06: Missing Origin / Sec-Fetch-Site MUST fail 403 on challenge, qr-challenge, and qr-poll!
        assert_eq!(send_admin_req(&app, Method::POST, "/api/v1/admin/auth/challenge", None, None, None, None, "", ip).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-challenge", None, None, None, None, "", ip).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-poll", None, None, None, None, "{}", ip).await.0, StatusCode::FORBIDDEN);

        // Poll with wrong secret -> 401
        let bad_poll = serde_json::json!({ "challenge_id": cid, "poll_secret": "qps_00000000000000000000000000000000" }).to_string();
        let (st_bp, _) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-poll", None, None, Some(TEST_ORIGIN), Some("same-origin"), &bad_poll, ip).await;
        assert_eq!(st_bp, StatusCode::UNAUTHORIZED);

        // Poll while pending -> 200 pending
        let ok_poll = serde_json::json!({ "challenge_id": cid, "poll_secret": poll_secret }).to_string();
        let (st_p1, j_p1) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-poll", None, None, Some(TEST_ORIGIN), Some("same-origin"), &ok_poll, ip).await;
        assert_eq!(st_p1, StatusCode::OK);
        assert_eq!(j_p1["status"], "pending");

        // qr-resolve by short_code (with hyphen/lowercase tolerance) returns sas_code and NEVER poll_secret
        let resolve_body = serde_json::json!({ "short_code": format!("{}-{}", &sc[..4].to_ascii_lowercase(), &sc[4..]) }).to_string();
        let resolve_auth = sign_nip98_bearer_header(
            &owner,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admin/auth/qr-resolve",
            Some(resolve_body.as_bytes()),
            "res-1",
            clock.now_unix(),
        );
        let (st_res, j_res) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-resolve", Some(&resolve_auth), None, None, None, &resolve_body, ip).await;
        assert_eq!(st_res, StatusCode::OK);
        assert_eq!(j_res["sas_code"], sas);
        assert!(j_res.get("poll_secret").is_none());

        // Non-admin roles (Neighbor, VerifiedMerchant, banned BoardAdmin) DENIED 403 on qr-approve
        let bad_role_body = serde_json::json!({ "challenge_id": cid, "sas_code": sas }).to_string();
        for (idx, vault) in [&neighbor, &merchant, &banned].iter().enumerate() {
            let auth = sign_nip98_bearer_header(
                vault,
                TEST_ORIGIN,
                "POST",
                "/api/v1/admin/auth/qr-approve",
                Some(bad_role_body.as_bytes()),
                &format!("bad-role-{idx}"),
                clock.now_unix(),
            );
            let (st, _) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-approve", Some(&auth), None, None, None, &bad_role_body, ip).await;
            assert_eq!(st, StatusCode::FORBIDDEN);
        }

        // SAS mismatch -> 403
        let wrong_sas = if sas == "0000" { "9999" } else { "0000" };
        let wrong_sas_body = serde_json::json!({ "challenge_id": cid, "sas_code": wrong_sas }).to_string();
        let wrong_sas_auth = sign_nip98_bearer_header(
            &owner,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admin/auth/qr-approve",
            Some(wrong_sas_body.as_bytes()),
            "wrong-sas",
            clock.now_unix(),
        );
        let (st_ws, _) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-approve", Some(&wrong_sas_auth), None, None, None, &wrong_sas_body, ip).await;
        assert_eq!(st_ws, StatusCode::FORBIDDEN);

        // Valid Owner approval -> 200
        let ok_ap_auth = sign_nip98_bearer_header(
            &owner,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admin/auth/qr-approve",
            Some(bad_role_body.as_bytes()),
            "ok-ap",
            clock.now_unix(),
        );
        let (st_ap, _) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-approve", Some(&ok_ap_auth), None, None, None, &bad_role_body, ip).await;
        assert_eq!(st_ap, StatusCode::OK);

        // First poll consumes & returns session_token + csrf_token; second poll MUST fail 401!
        let (st_p2, j_p2) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-poll", None, None, Some(TEST_ORIGIN), Some("same-origin"), &ok_poll, ip).await;
        assert_eq!(st_p2, StatusCode::OK);
        assert_eq!(j_p2["status"], "approved");
        let qr_tok = j_p2["session_token"].as_str().unwrap().to_string();
        let qr_csrf = j_p2["csrf_token"].as_str().unwrap().to_string();

        let (st_p3, _) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-poll", None, None, Some(TEST_ORIGIN), Some("same-origin"), &ok_poll, ip).await;
        assert_eq!(st_p3, StatusCode::UNAUTHORIZED);

        // SEC-SE-09 #3: 5 failed SAS attempts destroy the challenge and return 429!
        let (st_sas_ch, j_sas_ch) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-challenge", None, None, Some(TEST_ORIGIN), Some("same-origin"), "", ip).await;
        assert_eq!(st_sas_ch, StatusCode::OK);
        let sas_cid = j_sas_ch["challenge_id"].as_str().unwrap();
        let sas_real = j_sas_ch["sas_code"].as_str().unwrap();
        let sas_ps = j_sas_ch["poll_secret"].as_str().unwrap();
        let bad_sas_val = if sas_real == "1111" { "2222" } else { "1111" };
        let bad_sas_body = serde_json::json!({ "challenge_id": sas_cid, "sas_code": bad_sas_val }).to_string();
        for attempt in 1..=5 {
            let auth = sign_nip98_bearer_header(
                &owner,
                TEST_ORIGIN,
                "POST",
                "/api/v1/admin/auth/qr-approve",
                Some(bad_sas_body.as_bytes()),
                &format!("sas-bruteforce-{attempt}"),
                clock.now_unix(),
            );
            let (st, j) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-approve", Some(&auth), None, None, None, &bad_sas_body, ip).await;
            if attempt < 5 {
                assert_eq!(st, StatusCode::FORBIDDEN);
                assert_eq!(j["error"], "ADMIN_QR_SAS_MISMATCH");
            } else {
                assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
                assert_eq!(j["error"], "ADMIN_QR_SAS_ATTEMPTS_EXCEEDED");
            }
        }
        // Destroyed challenge can no longer be polled
        let dead_poll = serde_json::json!({ "challenge_id": sas_cid, "poll_secret": sas_ps }).to_string();
        assert_eq!(send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-poll", None, None, Some(TEST_ORIGIN), Some("same-origin"), &dead_poll, ip).await.0, StatusCode::UNAUTHORIZED);

        // 2. Security controls on mutating endpoints
        let bearer = format!("Bearer {qr_tok}");
        let map_body = serde_json::json!({
            "center_lat_e5": -115_000,
            "center_lon_e5": 3_695_000,
            "radius_meters": 1000,
            "tile_proxy_enabled": true,
            "osm_sync_enabled": true
        })
        .to_string();

        // Query params forbidden -> 400
        let (st_q, _) = send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config?x=1", Some(&bearer), Some(&qr_csrf), Some(TEST_ORIGIN), Some("same-origin"), &map_body, ip).await;
        assert_eq!(st_q, StatusCode::BAD_REQUEST);

        // Missing Origin -> 403
        let (st_mo, _) = send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config", Some(&bearer), Some(&qr_csrf), None, Some("same-origin"), &map_body, ip).await;
        assert_eq!(st_mo, StatusCode::FORBIDDEN);

        // Cross-origin -> 403
        let (st_co, _) = send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config", Some(&bearer), Some(&qr_csrf), Some("https://evil.example"), Some("same-origin"), &map_body, ip).await;
        assert_eq!(st_co, StatusCode::FORBIDDEN);

        // Spoofed Host: localhost + Origin: http://localhost against public TEST_ORIGIN -> 403!
        let spoof_req = Request::builder()
            .method(Method::PUT)
            .uri("/api/v1/admin/map/config")
            .header(header::HOST, "localhost:8080")
            .header(header::ORIGIN, "http://localhost:8080")
            .header("sec-fetch-site", "same-origin")
            .header(header::AUTHORIZATION, &bearer)
            .header("x-kijiji-csrf", &qr_csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(SocketAddr::new(ip, 51234)))
            .body(Body::from(map_body.clone()))
            .unwrap();
        let spoof_resp = app.clone().oneshot(spoof_req).await.unwrap();
        assert_eq!(spoof_resp.status(), StatusCode::FORBIDDEN);

        // Cross-site Sec-Fetch-Site -> 403
        let (st_sfs, _) = send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config", Some(&bearer), Some(&qr_csrf), Some(TEST_ORIGIN), Some("cross-site"), &map_body, ip).await;
        assert_eq!(st_sfs, StatusCode::FORBIDDEN);

        // Wrong X-Kijiji-Csrf -> 403
        let (st_csrf, _) = send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config", Some(&bearer), Some("bad-csrf"), Some(TEST_ORIGIN), Some("same-origin"), &map_body, ip).await;
        assert_eq!(st_csrf, StatusCode::FORBIDDEN);

        // SEC-SE-09 #1: Duplicate X-Kijiji-Csrf headers MUST fail closed with 403!
        let dup_csrf_req = Request::builder()
            .method(Method::PUT)
            .uri("/api/v1/admin/map/config")
            .header(header::ORIGIN, TEST_ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header(header::AUTHORIZATION, &bearer)
            .header("x-kijiji-csrf", &qr_csrf)
            .header("x-kijiji-csrf", &qr_csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(SocketAddr::new(ip, 51234)))
            .body(Body::from(map_body.clone()))
            .unwrap();
        let dup_csrf_resp = app.clone().oneshot(dup_csrf_req).await.unwrap();
        assert_eq!(dup_csrf_resp.status(), StatusCode::FORBIDDEN);

        // FF_ADMIN_API_WRITES_ENABLED = false -> 503
        state.set_admin_api_writes_enabled(false);
        let (st_503, _) = send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config", Some(&bearer), Some(&qr_csrf), Some(TEST_ORIGIN), Some("same-origin"), &map_body, ip).await;
        assert_eq!(st_503, StatusCode::SERVICE_UNAVAILABLE);
        state.set_admin_api_writes_enabled(true);

        // 3. NIP-07 login: bearer is read-only for data writes (`401 ADMIN_NIP98_REQUIRED`), fresh NIP-98 succeeds!
        let (st_n07c, j_n07c) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/challenge", None, None, Some(TEST_ORIGIN), Some("same-origin"), "", ip).await;
        assert_eq!(st_n07c, StatusCode::OK);
        let n07_body = serde_json::json!({ "challenge_id": j_n07c["challenge_id"] }).to_string();
        let n07_auth = sign_nip98_bearer_header(
            &owner,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admin/auth/login",
            Some(n07_body.as_bytes()),
            "n07-login",
            clock.now_unix(),
        );
        let (st_n07l, j_n07l) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/login", Some(&n07_auth), None, Some(TEST_ORIGIN), Some("same-origin"), &n07_body, ip).await;
        assert_eq!(st_n07l, StatusCode::OK);
        assert_eq!(j_n07l["auth_method"], "nip07");
        let n07_bearer = format!("Bearer {}", j_n07l["session_token"].as_str().unwrap());
        let n07_csrf = j_n07l["csrf_token"].as_str().unwrap().to_string();

        // Read works with NIP-07 bearer
        let (st_me, j_me) = send_admin_req(&app, Method::GET, "/api/v1/admin/me", Some(&n07_bearer), None, None, None, "", ip).await;
        assert_eq!(st_me, StatusCode::OK);
        assert_eq!(j_me["auth_method"], "nip07");

        // Write with NIP-07 bearer (instead of fresh NIP-98) MUST fail 401 ADMIN_NIP98_REQUIRED
        let (st_ro, j_ro) = send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config", Some(&n07_bearer), Some(&n07_csrf), Some(TEST_ORIGIN), Some("same-origin"), &map_body, ip).await;
        assert_eq!(st_ro, StatusCode::UNAUTHORIZED);
        assert_eq!(j_ro["error"], "ADMIN_NIP98_REQUIRED");

        // Fresh NIP-98 write succeeds!
        let fresh_put_auth = sign_nip98_bearer_header(
            &owner,
            TEST_ORIGIN,
            "PUT",
            "/api/v1/admin/map/config",
            Some(map_body.as_bytes()),
            "n07-put-map",
            clock.now_unix(),
        );
        let (st_ok_put, _) = send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config", Some(&fresh_put_auth), None, Some(TEST_ORIGIN), Some("same-origin"), &map_body, ip).await;
        assert_eq!(st_ok_put, StatusCode::OK);

        // Logout evicts NIP-07 session
        let (st_lo, _) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/logout", Some(&n07_bearer), Some(&n07_csrf), Some(TEST_ORIGIN), Some("same-origin"), "", ip).await;
        assert_eq!(st_lo, StatusCode::OK);
        let (st_after_lo, _) = send_admin_req(&app, Method::GET, "/api/v1/admin/me", Some(&n07_bearer), None, None, None, "", ip).await;
        assert_eq!(st_after_lo, StatusCode::UNAUTHORIZED);

        // 4. Sliding idle timeout (300 s) + Absolute TTL (900 s) via VirtualClock
        clock.advance_seconds(200);
        let (st_touch1, _) = send_admin_req(&app, Method::GET, "/api/v1/admin/me", Some(&bearer), None, None, None, "", ip).await;
        assert_eq!(st_touch1, StatusCode::OK);
        clock.advance_seconds(301);
        let (st_idle, _) = send_admin_req(&app, Method::GET, "/api/v1/admin/me", Some(&bearer), None, None, None, "", ip).await;
        assert_eq!(st_idle, StatusCode::UNAUTHORIZED);

        // Absolute TTL test (even with frequent touches every 200 s, expires at 900 s!)
        let (qr2_tok, _qr2_csrf, _) = qr_login_helper(&app, &clock, &owner, "abs", ip).await;
        let qr2_bearer = format!("Bearer {qr2_tok}");
        for _ in 0..4 {
            clock.advance_seconds(200);
            let (st, _) = send_admin_req(&app, Method::GET, "/api/v1/admin/me", Some(&qr2_bearer), None, None, None, "", ip).await;
            assert_eq!(st, StatusCode::OK);
        }
        clock.advance_seconds(101); // total 901 s
        let (st_abs, _) = send_admin_req(&app, Method::GET, "/api/v1/admin/me", Some(&qr2_bearer), None, None, None, "", ip).await;
        assert_eq!(st_abs, StatusCode::UNAUTHORIZED);

        // 5. QR challenge cap <= 32 (33rd -> 429) and 90 s TTL recovery
        for i in 0..MAX_ADMIN_QR_CHALLENGES {
            let distinct_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 101, (i + 1) as u8));
            let (st, _) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-challenge", None, None, Some(TEST_ORIGIN), Some("same-origin"), "", distinct_ip).await;
            assert_eq!(st, StatusCode::OK);
        }
        let overflow_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 101, 200));
        let (st_cap, _) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-challenge", None, None, Some(TEST_ORIGIN), Some("same-origin"), "", overflow_ip).await;
        assert_eq!(st_cap, StatusCode::TOO_MANY_REQUESTS);
        clock.advance_seconds(91);
        let (st_rec, _) = send_admin_req(&app, Method::POST, "/api/v1/admin/auth/qr-challenge", None, None, Some(TEST_ORIGIN), Some("same-origin"), "", overflow_ip).await;
        assert_eq!(st_rec, StatusCode::OK);
    }

    #[tokio::test]
    async fn sprint_e_rbac_matrix_last_owner_live_eviction_map_osm_dedup_invites_and_audit_chain() {
        let osm_payload = serde_json::json!({
            "elements": [
                {
                    "type": "node",
                    "id": 77001,
                    "lat": -1.15010,
                    "lon": 36.95010,
                    "tags": {
                        "name": "Kimbo Coffee Co",
                        "amenity": "cafe",
                        "addr:street": "Kenyatta Ave",
                        "opening_hours": "Mo-Sa 07:00-18:00",
                        "payment:lightning": "yes",
                        "currency:XBT": "yes"
                    }
                },
                {
                    "type": "way",
                    "id": 77002,
                    "center": { "lat": -1.14980, "lon": 36.95040 },
                    "tags": {
                        "name": "Ruiru Sats Bakery",
                        "shop": "bakery",
                        "payment:onchain": "yes"
                    }
                },
                {
                    "type": "node",
                    "id": 77003,
                    "lat": -4.04347,
                    "lon": 39.66821,
                    "tags": { "name": "Out Of Bounds Shop", "payment:lightning": "yes" }
                }
            ]
        });

        let (state, app, clock, _rng, tiles, owner, board, moderator, educator, merchant, neighbor, _banned) =
            build_sprint_e_harness(osm_payload).await;
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));

        let (own_tok, own_csrf, _) = qr_login_helper(&app, &clock, &owner, "own", ip).await;
        let (ba_tok, ba_csrf, _) = qr_login_helper(&app, &clock, &board, "ba", ip).await;
        let (mod_tok, mod_csrf, _) = qr_login_helper(&app, &clock, &moderator, "mod", ip).await;
        let (edu_tok, edu_csrf, _) = qr_login_helper(&app, &clock, &educator, "edu", ip).await;

        let own_b = format!("Bearer {own_tok}");
        let ba_b = format!("Bearer {ba_tok}");
        let mod_b = format!("Bearer {mod_tok}");
        let edu_b = format!("Bearer {edu_tok}");

        // 1. Educator RBAC: can read map/config & merchants; DENIED 403 on members, invites, audit-log, and writes
        assert_eq!(send_admin_req(&app, Method::GET, "/api/v1/admin/map/config", Some(&edu_b), None, None, None, "", ip).await.0, StatusCode::OK);
        assert_eq!(send_admin_req(&app, Method::GET, "/api/v1/admin/merchants", Some(&edu_b), None, None, None, "", ip).await.0, StatusCode::OK);
        assert_eq!(send_admin_req(&app, Method::GET, "/api/v1/admin/members", Some(&edu_b), None, None, None, "", ip).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send_admin_req(&app, Method::GET, "/api/v1/admin/invites", Some(&edu_b), None, None, None, "", ip).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send_admin_req(&app, Method::GET, "/api/v1/admin/audit-log", Some(&edu_b), None, None, None, "", ip).await.0, StatusCode::FORBIDDEN);

        // 2. Moderator RBAC: can read members/invites/audit-log, CANNOT update map/roles/invites or ban stewards; CAN ban Neighbor
        assert_eq!(send_admin_req(&app, Method::GET, "/api/v1/admin/members", Some(&mod_b), None, None, None, "", ip).await.0, StatusCode::OK);
        assert_eq!(send_admin_req(&app, Method::GET, "/api/v1/admin/invites", Some(&mod_b), None, None, None, "", ip).await.0, StatusCode::OK);
        assert_eq!(send_admin_req(&app, Method::GET, "/api/v1/admin/audit-log", Some(&mod_b), None, None, None, "", ip).await.0, StatusCode::OK);

        let cfg_500 = serde_json::json!({
            "center_lat_e5": -115_000,
            "center_lon_e5": 3_695_000,
            "radius_meters": 500,
            "tile_proxy_enabled": true,
            "osm_sync_enabled": true
        })
        .to_string();
        assert_eq!(send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config", Some(&mod_b), Some(&mod_csrf), Some(TEST_ORIGIN), Some("same-origin"), &cfg_500, ip).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config", Some(&edu_b), Some(&edu_csrf), Some(TEST_ORIGIN), Some("same-origin"), &cfg_500, ip).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send_admin_req(&app, Method::POST, "/api/v1/admin/invites", Some(&mod_b), Some(&mod_csrf), Some(TEST_ORIGIN), Some("same-origin"), r#"{"role":"neighbor"}"#, ip).await.0, StatusCode::FORBIDDEN);

        // Moderator banning BoardAdmin -> 403 ADMIN_HIERARCHY_FORBIDDEN
        let ban_ba_uri = format!("/api/v1/admin/members/{}/ban", board.nostr_pubkey_hex64());
        let (st_mb, j_mb) = send_admin_req(&app, Method::POST, &ban_ba_uri, Some(&mod_b), Some(&mod_csrf), Some(TEST_ORIGIN), Some("same-origin"), r#"{"reason":"test"}"#, ip).await;
        assert_eq!(st_mb, StatusCode::FORBIDDEN);
        assert_eq!(j_mb["error"], "ADMIN_HIERARCHY_FORBIDDEN");

        // Moderator banning Neighbor -> 200 OK
        let ban_nei_uri = format!("/api/v1/admin/members/{}/ban", neighbor.nostr_pubkey_hex64());
        assert_eq!(send_admin_req(&app, Method::POST, &ban_nei_uri, Some(&mod_b), Some(&mod_csrf), Some(TEST_ORIGIN), Some("same-origin"), r#"{"reason":"spam"}"#, ip).await.0, StatusCode::OK);

        // 3. BoardAdmin cannot grant/revoke/ban Owner; Owner cannot self-demote/ban when last active Owner (409 MODERATION_LAST_OWNER_BLOCKED)
        let own_roles_uri = format!("/api/v1/admin/members/{}/roles", owner.nostr_pubkey_hex64());
        assert_eq!(send_admin_req(&app, Method::PUT, &own_roles_uri, Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), r#"{"roles":["neighbor"]}"#, ip).await.0, StatusCode::FORBIDDEN);
        let ban_own_uri = format!("/api/v1/admin/members/{}/ban", owner.nostr_pubkey_hex64());
        assert_eq!(send_admin_req(&app, Method::POST, &ban_own_uri, Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), "{}", ip).await.0, StatusCode::FORBIDDEN);

        let (st_lo1, j_lo1) = send_admin_req(&app, Method::PUT, &own_roles_uri, Some(&own_b), Some(&own_csrf), Some(TEST_ORIGIN), Some("same-origin"), r#"{"roles":["board_admin"]}"#, ip).await;
        assert_eq!(st_lo1, StatusCode::CONFLICT);
        assert_eq!(j_lo1["error"], "MODERATION_LAST_OWNER_BLOCKED");

        let (st_lo2, j_lo2) = send_admin_req(&app, Method::POST, &ban_own_uri, Some(&own_b), Some(&own_csrf), Some(TEST_ORIGIN), Some("same-origin"), "{}", ip).await;
        assert_eq!(st_lo2, StatusCode::CONFLICT);
        assert_eq!(j_lo2["error"], "MODERATION_LAST_OWNER_BLOCKED");

        // 4. Dynamic map config (500 m -> min_zoom=15, default_zoom=16, max_zoom=17) immediately governs `/tiles/{z}/{x}/{y}.png`!
        let (st_cfg, j_cfg) = send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config", Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), &cfg_500, ip).await;
        assert_eq!(st_cfg, StatusCode::OK);
        assert_eq!(j_cfg["min_zoom"], 15);
        assert_eq!(j_cfg["default_zoom"], 16);
        assert_eq!(j_cfg["max_zoom"], 17);
        assert_eq!(j_cfg["radius_meters"], 500);

        // Tile at z=14 (below dynamic min_zoom=15) MUST 404 with 0 upstream fetches!
        let (bbox_500, _, _, _) = bbox_and_zoom_for_radius(-115_000, 3_695_000, 500, "t").unwrap();
        let (tx14, ty14) = crate::map_tiles::lat_lon_to_tile_xy(-1.15, 36.95, 14).unwrap();
        let tile14_req = Request::builder()
            .method(Method::GET)
            .uri(format!("/tiles/14/{tx14}/{ty14}.png"))
            .extension(ConnectInfo(SocketAddr::new(ip, 51234)))
            .body(Body::empty())
            .unwrap();
        let tile14_resp = app.clone().oneshot(tile14_req).await.unwrap();
        assert_eq!(tile14_resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(tiles.fetch_count(), 0);

        // Tile at z=15 inside bbox_500 -> 200 image/png!
        let (tx15, ty15) = crate::map_tiles::lat_lon_to_tile_xy(-1.15, 36.95, 15).unwrap();
        assert!(bbox_500.contains_tile(15, tx15, ty15));
        let tile15_req = Request::builder()
            .method(Method::GET)
            .uri(format!("/tiles/15/{tx15}/{ty15}.png"))
            .extension(ConnectInfo(SocketAddr::new(ip, 51234)))
            .body(Body::empty())
            .unwrap();
        let tile15_resp = app.clone().oneshot(tile15_req).await.unwrap();
        assert_eq!(tile15_resp.status(), StatusCode::OK);
        assert_eq!(tiles.fetch_count(), 1);

        // 5. Trigger OSM Overpass Sync -> 2 in-bbox synced, 1 out-of-bbox dropped!
        let (st_sync, j_sync) = send_admin_req(&app, Method::POST, "/api/v1/admin/map/osm-sync", Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), "", ip).await;
        assert_eq!(st_sync, StatusCode::OK);
        assert_eq!(j_sync["synced_count"], 2);
        assert_eq!(j_sync["dropped_count"], 1);

        // GET /api/v1/map/merchants shows 2 osm_external pins with NO "BTCMap" string & clean metadata
        let merchants_nip98 = sign_nip98_bearer_header(
            &owner,
            TEST_ORIGIN,
            "GET",
            "/api/v1/map/merchants",
            None,
            "map-get-1",
            clock.now_unix(),
        );
        let resp_m1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/map/merchants")
                    .header(header::AUTHORIZATION, &merchants_nip98)
                    .extension(ConnectInfo(SocketAddr::new(ip, 51234)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_m1.status(), StatusCode::OK);
        let m1_bytes = resp_m1.into_body().collect().await.unwrap().to_bytes();
        let m1_text = String::from_utf8_lossy(&m1_bytes);
        assert!(!m1_text.contains("BTCMap"), "external pins MUST NOT contain BTCMap branding");
        let m1_dto: MapMerchantsResponseDto = serde_json::from_slice(&m1_bytes).unwrap();
        assert_eq!(m1_dto.bbox.as_ref().unwrap().radius_meters, Some(500));
        assert_eq!(m1_dto.bbox.as_ref().unwrap().default_zoom, Some(16));
        assert_eq!(m1_dto.merchants.len(), 2);

        // 6. Link VerifiedMerchant storefront to osm_node_id = 77001 -> rejects OOB (400), succeeds in-bbox, auto-dedups!
        let merch_uri = format!("/api/v1/admin/map/merchants/{}", merchant.nostr_pubkey_hex64());
        let oob_merch = serde_json::json!({
            "public_shop_lat_e5": -404_347,
            "public_shop_lon_e5": 3_966_821,
            "landmark_label": "Mombasa",
            "shop_name": "Far Shop",
            "shop_category": "cafe",
            "publish_public_pin": true
        })
        .to_string();
        assert_eq!(send_admin_req(&app, Method::PUT, &merch_uri, Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), &oob_merch, ip).await.0, StatusCode::BAD_REQUEST);

        let ok_merch = serde_json::json!({
            "public_shop_lat_e5": -115_010,
            "public_shop_lon_e5": 3_695_010,
            "landmark_label": "Kenyatta Ave Corner",
            "shop_name": "Kimbo Coffee Co",
            "shop_category": "cafe",
            "publish_public_pin": true,
            "osm_node_id": 77001
        })
        .to_string();
        assert_eq!(send_admin_req(&app, Method::PUT, &merch_uri, Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), &ok_merch, ip).await.0, StatusCode::OK);

        // Verify deduplication: total remains 2 (1 community_verified + 1 unlinked osm_external 77002)!
        let merchants_nip98_2 = sign_nip98_bearer_header(
            &owner,
            TEST_ORIGIN,
            "GET",
            "/api/v1/map/merchants",
            None,
            "map-get-2",
            clock.now_unix(),
        );
        let resp_m2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/map/merchants")
                    .header(header::AUTHORIZATION, &merchants_nip98_2)
                    .extension(ConnectInfo(SocketAddr::new(ip, 51234)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let m2_bytes = resp_m2.into_body().collect().await.unwrap().to_bytes();
        let m2_dto: MapMerchantsResponseDto = serde_json::from_slice(&m2_bytes).unwrap();
        assert_eq!(m2_dto.merchants.len(), 2);
        assert_eq!(m2_dto.merchants[0].source, crate::map_merchants::MapMerchantSource::CommunityVerified);
        assert_eq!(m2_dto.merchants[0].osm_node_id, Some(77001));
        assert_eq!(m2_dto.merchants[1].source, crate::map_merchants::MapMerchantSource::OsmExternal);
        assert_eq!(m2_dto.merchants[1].osm_node_id, Some(77002));

        // Delete storefront works cleanly
        assert_eq!(send_admin_req(&app, Method::DELETE, &merch_uri, Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), "", ip).await.0, StatusCode::OK);

        // 7. Invites create -> list -> delete
        let (st_inv_c, j_inv_c) = send_admin_req(&app, Method::POST, "/api/v1/admin/invites", Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), r#"{"role":"verified_merchant","max_uses":2,"ttl_seconds":3600}"#, ip).await;
        assert_eq!(st_inv_c, StatusCode::CREATED);
        let inv_sha = j_inv_c["code_sha256"].as_str().unwrap().to_string();
        assert!(j_inv_c["invite_code"].as_str().unwrap().starts_with("inv_"));
        assert!(j_inv_c["invite_uri"].as_str().unwrap().starts_with("nostr+community://"));

        let (st_inv_l, j_inv_l) = send_admin_req(&app, Method::GET, "/api/v1/admin/invites", Some(&ba_b), None, None, None, "", ip).await;
        assert_eq!(st_inv_l, StatusCode::OK);
        assert_eq!(j_inv_l["invites"].as_array().unwrap().len(), 1);
        assert!(j_inv_l["invites"][0].get("invite_code").is_none());

        let del_inv_uri = format!("/api/v1/admin/invites/{inv_sha}");
        assert_eq!(send_admin_req(&app, Method::DELETE, &del_inv_uri, Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), "", ip).await.0, StatusCode::OK);

        // 8. Partial admin role downgrade (BoardAdmin -> Educator) AND full demotion immediately evict volatile RAM admin sessions (`SEC-SE-09` #2)!
        let ba_roles_uri = format!("/api/v1/admin/members/{}/roles", board.nostr_pubkey_hex64());
        assert_eq!(send_admin_req(&app, Method::PUT, &ba_roles_uri, Some(&own_b), Some(&own_csrf), Some(TEST_ORIGIN), Some("same-origin"), r#"{"roles":["educator"]}"#, ip).await.0, StatusCode::OK);
        let (st_ba_partial, _) = send_admin_req(&app, Method::GET, "/api/v1/admin/me", Some(&ba_b), None, None, None, "", ip).await;
        assert_eq!(st_ba_partial, StatusCode::UNAUTHORIZED);

        // Full demotion to Neighbor also evicts sessions cleanly
        assert_eq!(send_admin_req(&app, Method::PUT, &ba_roles_uri, Some(&own_b), Some(&own_csrf), Some(TEST_ORIGIN), Some("same-origin"), r#"{"roles":["neighbor"]}"#, ip).await.0, StatusCode::OK);
        let (st_ba_after, _) = send_admin_req(&app, Method::GET, "/api/v1/admin/me", Some(&ba_b), None, None, None, "", ip).await;
        assert_eq!(st_ba_after, StatusCode::UNAUTHORIZED);

        // 9. Audit log returns entries AND entire moderation_audit_log passes cryptographic hash-chain verification!
        let (st_al, j_al) = send_admin_req(&app, Method::GET, "/api/v1/admin/audit-log", Some(&own_b), None, None, None, "", ip).await;
        assert_eq!(st_al, StatusCode::OK);
        let entries_json = j_al["entries"].as_array().unwrap();
        assert!(entries_json.len() >= 10);

        let rows = state
            .pool
            .fetch_all(
                "SELECT seq, prev_hash, steward_pubkey, action, target_ref, reason_code, timestamp_unix, entry_hash \
                 FROM moderation_audit_log ORDER BY seq ASC",
                &[],
            )
            .await
            .unwrap();
        let chain: Vec<AuditLogEntry> = rows
            .into_iter()
            .map(|r| AuditLogEntry {
                seq: r.try_get_i64("seq").unwrap() as u64,
                prev_hash: r.try_get_string("prev_hash").unwrap(),
                steward_pubkey: r.try_get_string("steward_pubkey").unwrap(),
                action: r.try_get_string("action").unwrap(),
                target_ref: r.try_get_string("target_ref").unwrap(),
                reason_code: r.try_get_string("reason_code").unwrap(),
                timestamp_unix: r.try_get_i64("timestamp_unix").unwrap(),
                entry_hash: r.try_get_string("entry_hash").unwrap(),
            })
            .collect();
        assert!(verify_audit_chain(&chain, "t-chain").is_ok());
        assert!(chain.iter().any(|e| e.action == "ADMIN_SESSION_APPROVED_QR"));
        assert!(chain.iter().any(|e| e.action == "ADMIN_MAP_CONFIG_UPDATED" && e.reason_code.contains("AUTH_METHOD_QR_APP")));
        assert!(chain.iter().any(|e| e.action == "ADMIN_MAP_OSM_SYNC"));
        assert!(chain.iter().any(|e| e.action == "INVITE_REVOKED" && e.reason_code.contains("AUTH_METHOD_QR_APP")));
    }

    async fn verify_full_audit_chain(state: &RelayAppState) -> Vec<AuditLogEntry> {
        let rows = state
            .pool
            .fetch_all(
                "SELECT seq, prev_hash, steward_pubkey, action, target_ref, reason_code, timestamp_unix, entry_hash \
                 FROM moderation_audit_log ORDER BY seq ASC",
                &[],
            )
            .await
            .unwrap();
        let chain: Vec<AuditLogEntry> = rows
            .into_iter()
            .map(|r| AuditLogEntry {
                seq: r.try_get_i64("seq").unwrap() as u64,
                prev_hash: r.try_get_string("prev_hash").unwrap(),
                steward_pubkey: r.try_get_string("steward_pubkey").unwrap(),
                action: r.try_get_string("action").unwrap(),
                target_ref: r.try_get_string("target_ref").unwrap(),
                reason_code: r.try_get_string("reason_code").unwrap(),
                timestamp_unix: r.try_get_i64("timestamp_unix").unwrap(),
                entry_hash: r.try_get_string("entry_hash").unwrap(),
            })
            .collect();
        assert!(verify_audit_chain(&chain, "t-sprint-f-chain").is_ok());
        chain
    }

    #[tokio::test]
    async fn sprint_f_shop_linked_invites_atomic_redeem_race_guard_and_osm_dedup() {
        let osm_payload = serde_json::json!({
            "elements": [
                {
                    "type": "node",
                    "id": 88001,
                    "lat": -1.15010,
                    "lon": 36.95020,
                    "tags": {
                        "name": "Kimbo Bitcoin Bakery",
                        "shop": "bakery",
                        "addr:suburb": "Kimbo",
                        "payment:lightning": "yes",
                        "currency:XBT": "yes"
                    }
                }
            ]
        });
        let (state, app, clock, rng, _tiles, owner, board, moderator, educator, _merchant, neighbor, _banned) =
            build_sprint_e_harness(osm_payload).await;
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 41));

        let (own_tok, own_csrf, _) = qr_login_helper(&app, &clock, &owner, "sf-si-own", ip).await;
        let (ba_tok, ba_csrf, _) = qr_login_helper(&app, &clock, &board, "sf-si-ba", ip).await;
        let (mod_tok, mod_csrf, _) = qr_login_helper(&app, &clock, &moderator, "sf-si-mod", ip).await;
        let (edu_tok, edu_csrf, _) = qr_login_helper(&app, &clock, &educator, "sf-si-edu", ip).await;
        let own_b = format!("Bearer {own_tok}");
        let ba_b = format!("Bearer {ba_tok}");
        let mod_b = format!("Bearer {mod_tok}");
        let edu_b = format!("Bearer {edu_tok}");

        // Configure map center + sync OSM shop 88001
        let cfg_body = r#"{"center_lat_e5":-115000,"center_lon_e5":3695000,"radius_meters":5000,"tile_proxy_enabled":true,"osm_sync_enabled":true}"#;
        assert_eq!(
            send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config", Some(&own_b), Some(&own_csrf), Some(TEST_ORIGIN), Some("same-origin"), cfg_body, ip).await.0,
            StatusCode::OK
        );
        assert_eq!(
            send_admin_req(&app, Method::POST, "/api/v1/admin/map/osm-sync", Some(&own_b), Some(&own_csrf), Some(TEST_ORIGIN), Some("same-origin"), "", ip).await.0,
            StatusCode::OK
        );

        let valid_shop_invite = r#"{
            "osm_node_id": 88001,
            "shop_name": "Kimbo Bitcoin Bakery",
            "shop_category": "bakery",
            "public_shop_lat_e5": -115010,
            "public_shop_lon_e5": 3695020,
            "landmark_label": "Next to Kimbo stage",
            "ttl_seconds": 3600
        }"#;

        // 1. Moderator & Educator DENIED 403 on shop-invite
        assert_eq!(
            send_admin_req(&app, Method::POST, "/api/v1/admin/merchants/shop-invite", Some(&mod_b), Some(&mod_csrf), Some(TEST_ORIGIN), Some("same-origin"), valid_shop_invite, ip).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send_admin_req(&app, Method::POST, "/api/v1/admin/merchants/shop-invite", Some(&edu_b), Some(&edu_csrf), Some(TEST_ORIGIN), Some("same-origin"), valid_shop_invite, ip).await.0,
            StatusCode::FORBIDDEN
        );

        // 2. Out-of-bbox coords rejected 400 MAP_TILE_OUT_OF_BOUNDS (zero clamping!)
        let oob_invite = r#"{
            "osm_node_id": 88001,
            "shop_name": "Far Away Shop",
            "public_shop_lat_e5": -404347,
            "public_shop_lon_e5": 3966821,
            "landmark_label": "Mombasa"
        }"#;
        let (st_oob, j_oob) = send_admin_req(&app, Method::POST, "/api/v1/admin/merchants/shop-invite", Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), oob_invite, ip).await;
        assert_eq!(st_oob, StatusCode::BAD_REQUEST);
        assert_eq!(j_oob["error"], "MAP_TILE_OUT_OF_BOUNDS");

        // 3. Issue TWO competing shop-linked invites for OSM node 88001 before either is redeemed
        let (st_i1, j_i1) = send_admin_req(&app, Method::POST, "/api/v1/admin/merchants/shop-invite", Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), valid_shop_invite, ip).await;
        assert_eq!(st_i1, StatusCode::CREATED);
        let code_1 = j_i1["invite_code"].as_str().unwrap().to_string();
        assert!(code_1.starts_with("inv_"));
        assert_eq!(j_i1["osm_node_id"], 88001);
        assert_eq!(j_i1["shop_name"], "Kimbo Bitcoin Bakery");
        assert!(j_i1["invite_uri"].as_str().unwrap().starts_with("nostr+community://"));

        let (st_i2, j_i2) = send_admin_req(&app, Method::POST, "/api/v1/admin/merchants/shop-invite", Some(&own_b), Some(&own_csrf), Some(TEST_ORIGIN), Some("same-origin"), valid_shop_invite, ip).await;
        assert_eq!(st_i2, StatusCode::CREATED);
        let code_2 = j_i2["invite_code"].as_str().unwrap().to_string();
        let code_2_sha = j_i2["code_sha256"].as_str().unwrap().to_string();

        // 4. First shop owner redeems code_1 -> 200 OK, role merged, storefront upserted, OSM deduplicated!
        let new_shop_owner = SeparatedKeyVault::generate_new(rng.as_ref(), "881111", "t-so1").unwrap();
        let racing_claimant = SeparatedKeyVault::generate_new(rng.as_ref(), "882222", "t-so2").unwrap();
        let redeem_body_1 = serde_json::json!({ "invite_code": code_1 }).to_string();
        let redeem_auth_1 = sign_nip98_bearer_header(
            &new_shop_owner,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(redeem_body_1.as_bytes()),
            "sf-redeem-1",
            clock.now_unix(),
        );
        let resp_r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admission/redeem")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, redeem_auth_1)
                    .extension(ConnectInfo(SocketAddr::new(ip, 51300)))
                    .body(Body::from(redeem_body_1))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_r1.status(), StatusCode::OK);

        // Verify instant OSM deduplication on GET /api/v1/map/merchants (appears ONCE as verified!)
        let map_auth = sign_nip98_bearer_header(
            &neighbor,
            TEST_ORIGIN,
            "GET",
            "/api/v1/map/merchants",
            None,
            "sf-map-1",
            clock.now_unix(),
        );
        let map_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/map/merchants")
                    .header(header::AUTHORIZATION, map_auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(map_resp.status(), StatusCode::OK);
        let map_bytes = map_resp.into_body().collect().await.unwrap().to_bytes();
        let map_dto: MapMerchantsResponseDto = serde_json::from_slice(&map_bytes).unwrap();
        assert_eq!(map_dto.merchants.len(), 1);
        assert_eq!(map_dto.merchants[0].source, crate::map_merchants::MapMerchantSource::CommunityVerified);
        assert!(map_dto.merchants[0].verified_by_community);
        assert_eq!(map_dto.merchants[0].merchant_pubkey.as_deref(), Some(new_shop_owner.nostr_pubkey_hex64()));
        assert_eq!(map_dto.merchants[0].osm_node_id, Some(88001));

        // 5. Racing second claimant redeems code_2 for same osm_node_id -> 409 MERCHANT_SHOP_ALREADY_CLAIMED!
        //    Transaction MUST roll back so invite `uses` remains 0 and racing_claimant is NOT admitted!
        let redeem_body_2 = serde_json::json!({ "invite_code": code_2 }).to_string();
        let redeem_auth_2 = sign_nip98_bearer_header(
            &racing_claimant,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(redeem_body_2.as_bytes()),
            "sf-redeem-2",
            clock.now_unix(),
        );
        let resp_r2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admission/redeem")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, redeem_auth_2)
                    .extension(ConnectInfo(SocketAddr::new(ip, 51301)))
                    .body(Body::from(redeem_body_2))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_r2.status(), StatusCode::CONFLICT);
        let r2_json: Value = serde_json::from_slice(&resp_r2.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(r2_json["error"], "MERCHANT_SHOP_ALREADY_CLAIMED");

        let uses_after_race = state
            .pool
            .fetch_scalar_i32(
                "SELECT uses FROM admission_invites WHERE code_sha256 = ?1",
                &[BindParam::Text(&code_2_sha)],
            )
            .await
            .unwrap();
        assert_eq!(uses_after_race, 0, "rolled-back race must NOT consume invite");
        assert!(
            state.subscriptions.get_member_acl(racing_claimant.nostr_pubkey_hex64()).is_none(),
            "rolled-back race must NOT admit racing claimant"
        );

        // 6. Issuing a new shop-invite for already-claimed osm_node_id -> 409 MERCHANT_SHOP_ALREADY_CLAIMED!
        let (st_dup, j_dup) = send_admin_req(&app, Method::POST, "/api/v1/admin/merchants/shop-invite", Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), valid_shop_invite, ip).await;
        assert_eq!(st_dup, StatusCode::CONFLICT);
        assert_eq!(j_dup["error"], "MERCHANT_SHOP_ALREADY_CLAIMED");

        // 7. Verify intact hash-chained audit log includes ADMIN_SHOP_INVITE_ISSUED & INVITE_REDEEMED_SHOP_LINKED
        let chain = verify_full_audit_chain(&state).await;
        assert!(chain.iter().any(|e| e.action == "ADMIN_SHOP_INVITE_ISSUED"));
        assert!(chain.iter().any(|e| e.action == "INVITE_REDEEMED_SHOP_LINKED"));
    }

    #[tokio::test]
    async fn sprint_f_merchant_verification_claims_anti_hijack_lifecycle_and_audit_chain() {
        let osm_payload = serde_json::json!({
            "elements": [
                {
                    "type": "node",
                    "id": 99001,
                    "lat": -1.15020,
                    "lon": 36.95030,
                    "tags": {
                        "name": "Ruiru Sats Grocer",
                        "shop": "supermarket",
                        "addr:suburb": "Ruiru Town",
                        "payment:lightning": "yes"
                    }
                }
            ]
        });
        let (state, app, clock, rng, _tiles, owner, board, moderator, educator, _merchant, neighbor_a, _banned) =
            build_sprint_e_harness(osm_payload).await;
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));

        // Additional actors: competing Neighbor B, DB Tourist, and volatile Tourist
        let neighbor_b = SeparatedKeyVault::generate_new(rng.as_ref(), "883333", "t-nb").unwrap();
        let db_tourist = SeparatedKeyVault::generate_new(rng.as_ref(), "884444", "t-dt").unwrap();
        let vol_tourist = SeparatedKeyVault::generate_new(rng.as_ref(), "885555", "t-vt").unwrap();
        state
            .upsert_member(neighbor_b.nostr_pubkey_hex64(), &[CommunityRole::Neighbor], &[], false, "t")
            .await
            .unwrap();
        state
            .upsert_member(db_tourist.nostr_pubkey_hex64(), &[CommunityRole::Tourist], &[], false, "t")
            .await
            .unwrap();
        state.register_active_tourist(vol_tourist.nostr_pubkey_hex64());

        let (own_tok, own_csrf, _) = qr_login_helper(&app, &clock, &owner, "sf-mc-own", ip).await;
        let own_b = format!("Bearer {own_tok}");

        // Configure map bbox & sync OSM shop 99001
        let cfg_body = r#"{"center_lat_e5":-115000,"center_lon_e5":3695000,"radius_meters":5000,"tile_proxy_enabled":true,"osm_sync_enabled":true}"#;
        assert_eq!(
            send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config", Some(&own_b), Some(&own_csrf), Some(TEST_ORIGIN), Some("same-origin"), cfg_body, ip).await.0,
            StatusCode::OK
        );
        assert_eq!(
            send_admin_req(&app, Method::POST, "/api/v1/admin/map/osm-sync", Some(&own_b), Some(&own_csrf), Some(TEST_ORIGIN), Some("same-origin"), "", ip).await.0,
            StatusCode::OK
        );

        let submit_claim = |vault: &SeparatedKeyVault, body_str: &str, nonce: &str, ts: i64| {
            let app = app.clone();
            let auth = sign_nip98_bearer_header(
                vault,
                TEST_ORIGIN,
                "POST",
                "/api/v1/merchants/claims",
                Some(body_str.as_bytes()),
                nonce,
                ts,
            );
            let body_owned = body_str.to_string();
            async move {
                let resp = app
                    .oneshot(
                        Request::builder()
                            .method(Method::POST)
                            .uri("/api/v1/merchants/claims")
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(header::AUTHORIZATION, auth)
                            .body(Body::from(body_owned))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_admin_security_headers(&resp);
                let st = resp.status();
                let j: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
                (st, j)
            }
        };

        // 1. Both DB Tourist and volatile Tourist DENIED 403 RELAY_CHANNEL_ACL_DENIED!
        let osm_claim_spoofed = r#"{
            "osm_node_id": 99001,
            "requested_shop_name": "SPOOFED NAME",
            "requested_lat_e5": 123456,
            "requested_lon_e5": 654321,
            "steward_note": "Ask for Grace behind the green counter"
        }"#;
        for (idx, t_vault) in [&db_tourist, &vol_tourist].iter().enumerate() {
            let (st, j) = submit_claim(t_vault, osm_claim_spoofed, &format!("tour-{idx}"), clock.now_unix()).await;
            assert_eq!(st, StatusCode::FORBIDDEN);
            assert_eq!(j["error"], "RELAY_CHANNEL_ACL_DENIED");
        }

        // 2. Non-existent OSM node -> 404; HTML steward_note -> 400
        assert_eq!(
            submit_claim(&neighbor_a, r#"{"osm_node_id":999999}"#, "bad-osm", clock.now_unix()).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            submit_claim(&neighbor_a, r#"{"osm_node_id":99001,"steward_note":"<script>x</script>"}"#, "bad-html", clock.now_unix()).await.0,
            StatusCode::BAD_REQUEST
        );

        // 3. Neighbor A submits OSM claim with spoofed coords -> 201 with AUTHORITATIVE OSM DB coords/name/landmark!
        let (st_c1, j_c1) = submit_claim(&neighbor_a, osm_claim_spoofed, "na-1", clock.now_unix()).await;
        assert_eq!(st_c1, StatusCode::CREATED);
        let claim_a_id = j_c1["claim"]["claim_id"].as_str().unwrap().to_string();
        assert!(claim_a_id.starts_with("mcl_") && claim_a_id.len() == 28);
        assert_eq!(j_c1["claim"]["requested_shop_name"], "Ruiru Sats Grocer");
        assert_eq!(j_c1["claim"]["requested_category"], "supermarket");
        assert_eq!(j_c1["claim"]["requested_landmark"], "Ruiru Town");
        assert_eq!(j_c1["claim"]["requested_lat_e5"], -115020);
        assert_eq!(j_c1["claim"]["requested_lon_e5"], 3695030);
        assert_eq!(j_c1["claim"]["status"], "pending");

        // Zero public visibility while pending: shop remains external OSM with merchant_pubkey = null!
        let map_auth = sign_nip98_bearer_header(&neighbor_a, TEST_ORIGIN, "GET", "/api/v1/map/merchants", None, "mc-map-0", clock.now_unix());
        let map_resp = app
            .clone()
            .oneshot(Request::builder().method(Method::GET).uri("/api/v1/map/merchants").header(header::AUTHORIZATION, map_auth).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let map_dto: MapMerchantsResponseDto = serde_json::from_slice(&map_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(map_dto.merchants.len(), 1);
        assert!(!map_dto.merchants[0].verified_by_community);
        assert_eq!(map_dto.merchants[0].merchant_pubkey, None);

        // 4. Duplicate pending claim by Neighbor A -> 409 MERCHANT_CLAIM_ALREADY_PENDING!
        let (st_dup, j_dup) = submit_claim(&neighbor_a, osm_claim_spoofed, "na-dup", clock.now_unix()).await;
        assert_eq!(st_dup, StatusCode::CONFLICT);
        assert_eq!(j_dup["error"], "MERCHANT_CLAIM_ALREADY_PENDING");

        // 5. GET /me & DELETE /me withdraw -> 200 { claim: { status: "withdrawn" } }; 2nd DELETE -> 404
        let get_me_auth = sign_nip98_bearer_header(&neighbor_a, TEST_ORIGIN, "GET", "/api/v1/merchants/claims/me", None, "me-get-1", clock.now_unix());
        let get_me_resp = app.clone().oneshot(Request::builder().method(Method::GET).uri("/api/v1/merchants/claims/me").header(header::AUTHORIZATION, get_me_auth).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(get_me_resp.status(), StatusCode::OK);
        let get_me_j: Value = serde_json::from_slice(&get_me_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(get_me_j["claim"]["claim_id"], claim_a_id);

        let del_me_auth = sign_nip98_bearer_header(&neighbor_a, TEST_ORIGIN, "DELETE", "/api/v1/merchants/claims/me", None, "me-del-1", clock.now_unix());
        let del_me_resp = app.clone().oneshot(Request::builder().method(Method::DELETE).uri("/api/v1/merchants/claims/me").header(header::AUTHORIZATION, del_me_auth).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(del_me_resp.status(), StatusCode::OK);
        let del_me_j: Value = serde_json::from_slice(&del_me_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(del_me_j["claim"]["status"], "withdrawn");

        let del_me_auth2 = sign_nip98_bearer_header(&neighbor_a, TEST_ORIGIN, "DELETE", "/api/v1/merchants/claims/me", None, "me-del-2", clock.now_unix());
        let del_me_resp2 = app.clone().oneshot(Request::builder().method(Method::DELETE).uri("/api/v1/merchants/claims/me").header(header::AUTHORIZATION, del_me_auth2).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(del_me_resp2.status(), StatusCode::NOT_FOUND);

        // 6. Rolling 3-per-30d anti-spam limit: claims #2 and #3 succeed; #4 -> 429 MERCHANT_CLAIM_RATE_LIMITED!
        for n in 2..=3 {
            assert_eq!(submit_claim(&neighbor_a, osm_claim_spoofed, &format!("na-{n}"), clock.now_unix()).await.0, StatusCode::CREATED);
            let del_auth = sign_nip98_bearer_header(&neighbor_a, TEST_ORIGIN, "DELETE", "/api/v1/merchants/claims/me", None, &format!("na-del-{n}"), clock.now_unix());
            assert_eq!(app.clone().oneshot(Request::builder().method(Method::DELETE).uri("/api/v1/merchants/claims/me").header(header::AUTHORIZATION, del_auth).body(Body::empty()).unwrap()).await.unwrap().status(), StatusCode::OK);
        }
        let (st_429, j_429) = submit_claim(&neighbor_a, osm_claim_spoofed, "na-4", clock.now_unix()).await;
        assert_eq!(st_429, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(j_429["error"], "MERCHANT_CLAIM_RATE_LIMITED");

        // Advance clock past 30 days -> Neighbor A can claim again! Also re-login admins after 30d expiry.
        clock.advance_seconds(30 * 86_400 + 5);
        let (ba_tok, ba_csrf, _) = qr_login_helper(&app, &clock, &board, "sf-mc-ba2", ip).await;
        let (mod_tok, mod_csrf, _) = qr_login_helper(&app, &clock, &moderator, "sf-mc-mod2", ip).await;
        let (edu_tok, edu_csrf, _) = qr_login_helper(&app, &clock, &educator, "sf-mc-edu2", ip).await;
        let ba_b = format!("Bearer {ba_tok}");
        let mod_b = format!("Bearer {mod_tok}");
        let edu_b = format!("Bearer {edu_tok}");

        // 7. Competing claims for OSM node 99001 from Neighbor A & Neighbor B
        let (st_ca, j_ca) = submit_claim(&neighbor_a, osm_claim_spoofed, "na-final", clock.now_unix()).await;
        assert_eq!(st_ca, StatusCode::CREATED);
        let win_claim_id = j_ca["claim"]["claim_id"].as_str().unwrap().to_string();

        let (st_cb, j_cb) = submit_claim(&neighbor_b, osm_claim_spoofed, "nb-comp", clock.now_unix()).await;
        assert_eq!(st_cb, StatusCode::CREATED);
        let lose_claim_id = j_cb["claim"]["claim_id"].as_str().unwrap().to_string();

        // Moderator & Educator DENIED 403 on list, approve, reject!
        let approve_uri = format!("/api/v1/admin/merchants/claims/{win_claim_id}/approve");
        let reject_uri = format!("/api/v1/admin/merchants/claims/{lose_claim_id}/reject");
        for (tok, csrf) in [(&mod_b, &mod_csrf), (&edu_b, &edu_csrf)] {
            assert_eq!(send_admin_req(&app, Method::GET, "/api/v1/admin/merchants/claims", Some(tok), None, None, None, "", ip).await.0, StatusCode::FORBIDDEN);
            assert_eq!(send_admin_req(&app, Method::POST, &approve_uri, Some(tok), Some(csrf), Some(TEST_ORIGIN), Some("same-origin"), "{}", ip).await.0, StatusCode::FORBIDDEN);
            assert_eq!(send_admin_req(&app, Method::POST, &reject_uri, Some(tok), Some(csrf), Some(TEST_ORIGIN), Some("same-origin"), r#"{"review_reason":"nope"}"#, ip).await.0, StatusCode::FORBIDDEN);
        }

        // BoardAdmin lists claims -> pending first!
        let (st_list, j_list) = send_admin_req(&app, Method::GET, "/api/v1/admin/merchants/claims", Some(&ba_b), None, None, None, "", ip).await;
        assert_eq!(st_list, StatusCode::OK);
        let claims_arr = j_list["claims"].as_array().unwrap();
        assert_eq!(claims_arr[0]["status"], "pending");
        assert_eq!(claims_arr[1]["status"], "pending");

        // BoardAdmin approves Neighbor A's claim -> role merge + storefront upsert + competing claim auto-rejected!
        let (st_ap, j_ap) = send_admin_req(&app, Method::POST, &approve_uri, Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), r#"{"review_reason":"Verified in person"}"#, ip).await;
        assert_eq!(st_ap, StatusCode::OK);
        assert_eq!(j_ap["claim"]["status"], "approved");
        assert_eq!(j_ap["competing_rejected_count"], 1);

        // Neighbor A keeps Neighbor AND gained VerifiedMerchant!
        let (na_roles, _) = state.subscriptions.get_member_acl(neighbor_a.nostr_pubkey_hex64()).unwrap();
        assert!(na_roles.contains(&CommunityRole::Neighbor));
        assert!(na_roles.contains(&CommunityRole::VerifiedMerchant));

        // Neighbor B's competing claim was auto-rejected with exact reason!
        let nb_get_auth = sign_nip98_bearer_header(&neighbor_b, TEST_ORIGIN, "GET", "/api/v1/merchants/claims/me", None, "nb-me", clock.now_unix());
        let nb_resp = app.clone().oneshot(Request::builder().method(Method::GET).uri("/api/v1/merchants/claims/me").header(header::AUTHORIZATION, nb_get_auth).body(Body::empty()).unwrap()).await.unwrap();
        let nb_j: Value = serde_json::from_slice(&nb_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(nb_j["claim"]["claim_id"], lose_claim_id);
        assert_eq!(nb_j["claim"]["status"], "rejected");
        assert_eq!(nb_j["claim"]["review_reason"], "Already verified to another owner");

        // New non-OSM shop claim by Neighbor B -> rejected cleanly by BoardAdmin with review_reason
        let non_osm_body = r#"{
            "requested_shop_name": "Boda Workshop",
            "requested_category": "services",
            "requested_landmark": "Behind Shell Station",
            "steward_note": "Open Mon-Sat"
        }"#;
        let (st_new, j_new) = submit_claim(&neighbor_b, non_osm_body, "nb-non-osm", clock.now_unix()).await;
        assert_eq!(st_new, StatusCode::CREATED);
        let new_claim_id = j_new["claim"]["claim_id"].as_str().unwrap().to_string();
        assert!(j_new["claim"]["requested_lat_e5"].is_null());

        // Approving a non-OSM claim without coords -> 400 MAP_TILE_OUT_OF_BOUNDS
        let new_ap_uri = format!("/api/v1/admin/merchants/claims/{new_claim_id}/approve");
        assert_eq!(send_admin_req(&app, Method::POST, &new_ap_uri, Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), "{}", ip).await.0, StatusCode::BAD_REQUEST);

        // Reject requires non-empty plain-text review_reason
        let new_rej_uri = format!("/api/v1/admin/merchants/claims/{new_claim_id}/reject");
        assert_eq!(send_admin_req(&app, Method::POST, &new_rej_uri, Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), r#"{"review_reason":""}"#, ip).await.0, StatusCode::BAD_REQUEST);
        let (st_rej, j_rej) = send_admin_req(&app, Method::POST, &new_rej_uri, Some(&ba_b), Some(&ba_csrf), Some(TEST_ORIGIN), Some("same-origin"), r#"{"review_reason":"Could not verify shop address yet"}"#, ip).await;
        assert_eq!(st_rej, StatusCode::OK);
        assert_eq!(j_rej["claim"]["status"], "rejected");
        assert_eq!(j_rej["claim"]["review_reason"], "Could not verify shop address yet");

        // Verify intact hash-chained audit log includes MERCHANT_CLAIM_APPROVED & MERCHANT_CLAIM_REJECTED
        let chain = verify_full_audit_chain(&state).await;
        assert!(chain.iter().any(|e| e.action == "MERCHANT_CLAIM_APPROVED" && e.reason_code.contains("AUTH_METHOD_QR_APP")));
        assert!(chain.iter().any(|e| e.action == "MERCHANT_CLAIM_REJECTED" && e.reason_code.contains("AUTH_METHOD_QR_APP")));
    }

    #[tokio::test]
    async fn sprint_f_classroom_authoring_6point_validator_and_zero_custody_phone_sign_queue() {
        let (state, app, clock, _rng, _tiles, owner, board, moderator, educator, _merchant, _neighbor, _banned) =
            build_sprint_e_harness(serde_json::json!({ "elements": [] })).await;
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 43));

        let (own_tok, own_csrf, own_login) = qr_login_helper(&app, &clock, &owner, "sf-cl-own", ip).await;
        let (_ba_tok, _ba_csrf, ba_login) = qr_login_helper(&app, &clock, &board, "sf-cl-ba", ip).await;
        let (mod_tok, mod_csrf, mod_login) = qr_login_helper(&app, &clock, &moderator, "sf-cl-mod", ip).await;
        let (edu_tok, edu_csrf, edu_login) = qr_login_helper(&app, &clock, &educator, "sf-cl-edu", ip).await;
        let own_b = format!("Bearer {own_tok}");
        let mod_b = format!("Bearer {mod_tok}");
        let edu_b = format!("Bearer {edu_tok}");

        // 1. AdminCapabilities classroom_read / classroom_write RBAC matrix
        assert_eq!(own_login["capabilities"]["classroom_read"], true);
        assert_eq!(own_login["capabilities"]["classroom_write"], true);
        assert_eq!(ba_login["capabilities"]["classroom_read"], true);
        assert_eq!(ba_login["capabilities"]["classroom_write"], true);
        assert_eq!(edu_login["capabilities"]["classroom_read"], true);
        assert_eq!(edu_login["capabilities"]["classroom_write"], true);
        assert_eq!(mod_login["capabilities"]["classroom_read"], false);
        assert_eq!(mod_login["capabilities"]["classroom_write"], false);

        // Moderator DENIED 403 on ALL Classroom endpoints
        assert_eq!(send_admin_req(&app, Method::GET, "/api/v1/admin/classroom", Some(&mod_b), None, None, None, "", ip).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/publish", Some(&mod_b), Some(&mod_csrf), Some(TEST_ORIGIN), Some("same-origin"), "{}", ip).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/sign-requests", Some(&mod_b), Some(&mod_csrf), Some(TEST_ORIGIN), Some("same-origin"), "{}", ip).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send_admin_req(&app, Method::GET, "/api/v1/admin/classroom/sign-requests/pending", Some(&mod_b), None, None, None, "", ip).await.0, StatusCode::FORBIDDEN);

        // 2. Direct NIP-07 signed publish: kind:30023 lesson with valid QuizSchemaV1 + kind:30004 course with tourist role
        let valid_quiz = serde_json::json!({
            "schema_version": "1",
            "quiz_id": "quiz-btc-101",
            "pass_threshold_pct": 80,
            "questions": [{
                "id": "q1",
                "prompt_plain_text": "How many sats are in 1 BTC?",
                "choices": [
                    { "id": "a", "text_plain_text": "100,000,000" },
                    { "id": "b", "text_plain_text": "1,000" }
                ],
                "correct_choice_id": "a",
                "explanation_plain_text": "100 million satoshis."
            }]
        })
        .to_string();

        let lesson_tags = vec![
            vec!["d".to_string(), "btc-101-l1".to_string()],
            vec!["-".to_string()],
            vec!["title".to_string(), "Welcome to Sats".to_string()],
            vec!["summary".to_string(), "Short intro".to_string()],
            vec!["course".to_string(), "community-tour".to_string()],
            vec!["duration".to_string(), "5 min".to_string()],
            vec!["format".to_string(), "Quiz".to_string()],
            vec!["quiz_json".to_string(), valid_quiz.clone()],
        ];
        let lesson_ev_v1 = educator
            .sign_nostr_event(
                clock.now_unix(),
                30023,
                lesson_tags.clone(),
                "# Welcome\nLearn Bitcoin safely.".to_string(),
                "t-cl-l1",
            )
            .unwrap();
        let pub_body_1 = serde_json::json!({ "event": lesson_ev_v1 }).to_string();
        let nip98_pub_1 = sign_nip98_bearer_header(
            &educator,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admin/classroom/publish",
            Some(pub_body_1.as_bytes()),
            "cl-pub-1",
            clock.now_unix(),
        );
        let (st_p1, j_p1) = send_admin_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/publish",
            Some(&nip98_pub_1),
            None,
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &pub_body_1,
            ip,
        )
        .await;
        assert_eq!(st_p1, StatusCode::OK);
        assert_eq!(j_p1["event_id"], lesson_ev_v1.id);
        assert_eq!(j_p1["kind"], 30023);
        assert_eq!(j_p1["d_slug"], "btc-101-l1");

        // Stale / equal created_at on replaceable update -> 409 CONFLICT!
        let stale_ev = educator
            .sign_nostr_event(
                clock.now_unix(),
                30023,
                lesson_tags.clone(),
                "# Stale".to_string(),
                "t-cl-stale",
            )
            .unwrap();
        let stale_body = serde_json::json!({ "event": stale_ev }).to_string();
        let nip98_stale = sign_nip98_bearer_header(
            &educator,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admin/classroom/publish",
            Some(stale_body.as_bytes()),
            "cl-pub-stale",
            clock.now_unix(),
        );
        assert_eq!(
            send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/publish", Some(&nip98_stale), None, Some(TEST_ORIGIN), Some("same-origin"), &stale_body, ip).await.0,
            StatusCode::CONFLICT
        );

        // Publish kind:30004 course with ["role", "tourist"] and ["role", "neighbor"]
        let course_tags = vec![
            vec!["d".to_string(), "community-tour".to_string()],
            vec!["-".to_string()],
            vec!["title".to_string(), "Community Tour".to_string()],
            vec!["description".to_string(), "Open for tourists and neighbors.".to_string()],
            vec!["role".to_string(), "tourist".to_string()],
            vec!["role".to_string(), "neighbor".to_string()],
            vec!["a".to_string(), format!("30023:{}:btc-101-l1", educator.nostr_pubkey_hex64())],
        ];
        let course_ev = educator
            .sign_nostr_event(clock.now_unix(), 30004, course_tags, String::new(), "t-cl-c1")
            .unwrap();
        let course_body = serde_json::json!({ "event": course_ev }).to_string();
        let nip98_course = sign_nip98_bearer_header(
            &educator,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admin/classroom/publish",
            Some(course_body.as_bytes()),
            "cl-pub-course",
            clock.now_unix(),
        );
        assert_eq!(
            send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/publish", Some(&nip98_course), None, Some(TEST_ORIGIN), Some("same-origin"), &course_body, ip).await.0,
            StatusCode::OK
        );

        // 3. 6-Point Validator Negative Checks on /publish:
        //    (a) Raw HTML <script> -> 400 CLASSROOM_RAW_HTML_REJECTED
        let html_ev = educator
            .sign_nostr_event(
                clock.now_unix(),
                30023,
                vec![vec!["d".to_string(), "bad-html".to_string()], vec!["-".to_string()]],
                "<script>alert(1)</script>".to_string(),
                "t-bad-html",
            )
            .unwrap();
        let html_body = serde_json::json!({ "event": html_ev }).to_string();
        let nip98_html = sign_nip98_bearer_header(&educator, TEST_ORIGIN, "POST", "/api/v1/admin/classroom/publish", Some(html_body.as_bytes()), "cl-bad-html", clock.now_unix());
        let (st_html, j_html) = send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/publish", Some(&nip98_html), None, Some(TEST_ORIGIN), Some("same-origin"), &html_body, ip).await;
        assert_eq!(st_html, StatusCode::BAD_REQUEST);
        assert_eq!(j_html["error"], "CLASSROOM_RAW_HTML_REJECTED");

        //    (b) Impersonation (Owner signs event, Educator tries to publish) -> 403!
        let owner_ev = owner
            .sign_nostr_event(
                clock.now_unix(),
                30023,
                vec![vec!["d".to_string(), "impersonate".to_string()], vec!["-".to_string()]],
                "Clean".to_string(),
                "t-imp",
            )
            .unwrap();
        let imp_body = serde_json::json!({ "event": owner_ev }).to_string();
        let nip98_imp = sign_nip98_bearer_header(&educator, TEST_ORIGIN, "POST", "/api/v1/admin/classroom/publish", Some(imp_body.as_bytes()), "cl-imp", clock.now_unix());
        assert_eq!(
            send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/publish", Some(&nip98_imp), None, Some(TEST_ORIGIN), Some("same-origin"), &imp_body, ip).await.0,
            StatusCode::FORBIDDEN
        );

        //    (c) kind:30004 missing role tags OR unallowlisted role -> 400!
        let no_role_ev = educator
            .sign_nostr_event(
                clock.now_unix(),
                30004,
                vec![vec!["d".to_string(), "no-roles".to_string()], vec!["-".to_string()]],
                String::new(),
                "t-nr",
            )
            .unwrap();
        let nr_body = serde_json::json!({ "event": no_role_ev }).to_string();
        let nip98_nr = sign_nip98_bearer_header(&educator, TEST_ORIGIN, "POST", "/api/v1/admin/classroom/publish", Some(nr_body.as_bytes()), "cl-nr", clock.now_unix());
        assert_eq!(
            send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/publish", Some(&nip98_nr), None, Some(TEST_ORIGIN), Some("same-origin"), &nr_body, ip).await.0,
            StatusCode::BAD_REQUEST
        );

        //    (d) Invalid QuizSchemaV1 (correct_choice_id not in choices) -> 400 CLASSROOM_QUIZ_SCHEMA_INVALID!
        let bad_quiz = serde_json::json!({
            "schema_version": "1",
            "quiz_id": "bad-q",
            "pass_threshold_pct": 80,
            "questions": [{
                "id": "q1",
                "prompt_plain_text": "Pick one",
                "choices": [
                    { "id": "a", "text_plain_text": "A" },
                    { "id": "b", "text_plain_text": "B" }
                ],
                "correct_choice_id": "z",
                "explanation_plain_text": null
            }]
        })
        .to_string();
        let bq_ev = educator
            .sign_nostr_event(
                clock.now_unix(),
                30023,
                vec![
                    vec!["d".to_string(), "bad-quiz".to_string()],
                    vec!["-".to_string()],
                    vec!["quiz_json".to_string(), bad_quiz],
                ],
                "Lesson".to_string(),
                "t-bq",
            )
            .unwrap();
        let bq_body = serde_json::json!({ "event": bq_ev }).to_string();
        let nip98_bq = sign_nip98_bearer_header(&educator, TEST_ORIGIN, "POST", "/api/v1/admin/classroom/publish", Some(bq_body.as_bytes()), "cl-bq", clock.now_unix());
        let (st_bq, j_bq) = send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/publish", Some(&nip98_bq), None, Some(TEST_ORIGIN), Some("same-origin"), &bq_body, ip).await;
        assert_eq!(st_bq, StatusCode::BAD_REQUEST);
        assert_eq!(j_bq["error"], "CLASSROOM_QUIZ_SCHEMA_INVALID");

        // 4. Zero-Custody Phone Signing Queue lifecycle (`sign-requests` -> `pending` -> tamper `400` -> `complete` -> `cancel`)
        let draft_tags = vec![
            vec!["d".to_string(), "phone-signed-l2".to_string()],
            vec!["-".to_string()],
            vec!["title".to_string(), "Lightning Backups".to_string()],
            vec!["summary".to_string(), "Write down 12 words".to_string()],
            vec!["course".to_string(), "community-tour".to_string()],
            vec!["duration".to_string(), "8 min".to_string()],
            vec!["format".to_string(), "Reading".to_string()],
        ];
        let draft_content = "# Backups\nNever share your seed phrase.".to_string();
        let draft_body = serde_json::json!({
            "kind": 30023,
            "tags": draft_tags,
            "content": draft_content,
            "summary_label": "Publish lesson: Lightning Backups",
        })
        .to_string();

        // Educator creates draft using QR Bearer + CSRF (zero NIP-07 required!)
        let (st_sr, j_sr) = send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/sign-requests", Some(&edu_b), Some(&edu_csrf), Some(TEST_ORIGIN), Some("same-origin"), &draft_body, ip).await;
        assert_eq!(st_sr, StatusCode::CREATED);
        let req_id = j_sr["req_id"].as_str().unwrap().to_string();
        assert!(req_id.starts_with("srq_") && req_id.len() == 28);
        assert_eq!(j_sr["status"], "pending");
        assert_eq!(j_sr["expires_at_unix"], clock.now_unix() + 600);

        // Strict owner isolation: Owner calling /pending MUST NOT see Educator's draft!
        let (st_own_p, j_own_p) = send_admin_req(&app, Method::GET, "/api/v1/admin/classroom/sign-requests/pending", Some(&own_b), None, None, None, "", ip).await;
        assert_eq!(st_own_p, StatusCode::OK);
        assert_eq!(j_own_p["requests"].as_array().unwrap().len(), 0);

        // Educator calling /pending with Mobile NIP-98 sees their exact draft!
        let edu_mob_pend_auth = sign_nip98_bearer_header(&educator, TEST_ORIGIN, "GET", "/api/v1/admin/classroom/sign-requests/pending", None, "mob-pend-1", clock.now_unix());
        let (st_ep, j_ep) = send_admin_req(&app, Method::GET, "/api/v1/admin/classroom/sign-requests/pending", Some(&edu_mob_pend_auth), None, None, None, "", ip).await;
        assert_eq!(st_ep, StatusCode::OK);
        assert_eq!(j_ep["requests"].as_array().unwrap().len(), 1);
        assert_eq!(j_ep["requests"][0]["req_id"], req_id);

        // Owner CANNOT cancel or complete Educator's draft!
        let del_sr_uri = format!("/api/v1/admin/classroom/sign-requests/{req_id}");
        let comp_sr_uri = format!("/api/v1/admin/classroom/sign-requests/{req_id}/complete");
        assert_eq!(send_admin_req(&app, Method::DELETE, &del_sr_uri, Some(&own_b), Some(&own_csrf), Some(TEST_ORIGIN), Some("same-origin"), "", ip).await.0, StatusCode::NOT_FOUND);
        let own_hijack_ev = owner.sign_nostr_event(clock.now_unix(), 30023, draft_tags.clone(), draft_content.clone(), "t-hj").unwrap();
        let own_hj_body = serde_json::json!({ "signed_event": own_hijack_ev }).to_string();
        let own_hj_auth = sign_nip98_bearer_header(&owner, TEST_ORIGIN, "POST", &comp_sr_uri, Some(own_hj_body.as_bytes()), "own-hj", clock.now_unix());
        assert_eq!(send_admin_req(&app, Method::POST, &comp_sr_uri, Some(&own_hj_auth), None, None, None, &own_hj_body, ip).await.0, StatusCode::FORBIDDEN);

        // Byte-for-byte tamper guard on /complete: altered content -> 400 ADMIN_SIGN_REQUEST_TAMPERED!
        let tampered_ev = educator.sign_nostr_event(clock.now_unix(), 30023, draft_tags.clone(), "TAMPERED!".to_string(), "t-tamp").unwrap();
        let tamp_body = serde_json::json!({ "signed_event": tampered_ev }).to_string();
        let tamp_auth = sign_nip98_bearer_header(&educator, TEST_ORIGIN, "POST", &comp_sr_uri, Some(tamp_body.as_bytes()), "mob-tamp", clock.now_unix());
        let (st_tamp, j_tamp) = send_admin_req(&app, Method::POST, &comp_sr_uri, Some(&tamp_auth), None, None, None, &tamp_body, ip).await;
        assert_eq!(st_tamp, StatusCode::BAD_REQUEST);
        assert_eq!(j_tamp["error"], "ADMIN_SIGN_REQUEST_TAMPERED");

        // QR Bearer alone (no fresh NIP-98) DENIED 401 on /complete!
        let exact_ev = educator.sign_nostr_event(clock.now_unix(), 30023, draft_tags.clone(), draft_content.clone(), "t-ok-phone").unwrap();
        let exact_body = serde_json::json!({ "signed_event": exact_ev }).to_string();
        assert_eq!(send_admin_req(&app, Method::POST, &comp_sr_uri, Some(&edu_b), Some(&edu_csrf), Some(TEST_ORIGIN), Some("same-origin"), &exact_body, ip).await.0, StatusCode::UNAUTHORIZED);

        // Valid Mobile NIP-98 /complete publishes exact phone-signed event -> 200 OK!
        let ok_comp_auth = sign_nip98_bearer_header(&educator, TEST_ORIGIN, "POST", &comp_sr_uri, Some(exact_body.as_bytes()), "mob-comp-1", clock.now_unix());
        let (st_comp, j_comp) = send_admin_req(&app, Method::POST, &comp_sr_uri, Some(&ok_comp_auth), None, None, None, &exact_body, ip).await;
        assert_eq!(st_comp, StatusCode::OK);
        assert_eq!(j_comp["req_id"], req_id);
        assert_eq!(j_comp["status"], "completed");
        assert_eq!(j_comp["event_id"], exact_ev.id);
        assert_eq!(j_comp["kind"], 30023);
        assert_eq!(j_comp["d_slug"], "phone-signed-l2");

        // Re-completing same req_id -> 409 CONFLICT!
        let re_comp_auth = sign_nip98_bearer_header(&educator, TEST_ORIGIN, "POST", &comp_sr_uri, Some(exact_body.as_bytes()), "mob-comp-2", clock.now_unix());
        assert_eq!(send_admin_req(&app, Method::POST, &comp_sr_uri, Some(&re_comp_auth), None, None, None, &exact_body, ip).await.0, StatusCode::CONFLICT);

        // 5. GET /api/v1/admin/classroom reflects 1 course + 2 lessons + 0 pending sign requests!
        let (st_cl, j_cl) = send_admin_req(&app, Method::GET, "/api/v1/admin/classroom", Some(&edu_b), None, None, None, "", ip).await;
        assert_eq!(st_cl, StatusCode::OK);
        assert_eq!(j_cl["courses"].as_array().unwrap().len(), 1);
        assert_eq!(j_cl["courses"][0]["allowed_roles"], serde_json::json!(["tourist", "neighbor"]));
        assert_eq!(j_cl["lessons"].as_array().unwrap().len(), 2);
        assert_eq!(j_cl["pending_sign_requests"].as_array().unwrap().len(), 0);

        // 6. Cancel flow + 16-cap + 600s TTL expiry (`410 GONE`)
        let (st_c_req, j_c_req) = send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/sign-requests", Some(&edu_b), Some(&edu_csrf), Some(TEST_ORIGIN), Some("same-origin"), &draft_body, ip).await;
        assert_eq!(st_c_req, StatusCode::CREATED);
        let cancel_id = j_c_req["req_id"].as_str().unwrap().to_string();
        let cancel_uri = format!("/api/v1/admin/classroom/sign-requests/{cancel_id}");
        let (st_can, j_can) = send_admin_req(&app, Method::DELETE, &cancel_uri, Some(&edu_b), Some(&edu_csrf), Some(TEST_ORIGIN), Some("same-origin"), "", ip).await;
        assert_eq!(st_can, StatusCode::OK);
        assert_eq!(j_can["req_id"], cancel_id);
        assert_eq!(j_can["status"], "cancelled");
        assert_eq!(send_admin_req(&app, Method::DELETE, &cancel_uri, Some(&edu_b), Some(&edu_csrf), Some(TEST_ORIGIN), Some("same-origin"), "", ip).await.0, StatusCode::NOT_FOUND);

        // Queue cap 16 -> 17th returns 429 RELAY_RATE_LIMITED
        let mut first_expiring_id = String::new();
        for idx in 0..16 {
            let (st_q, j_q) = send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/sign-requests", Some(&edu_b), Some(&edu_csrf), Some(TEST_ORIGIN), Some("same-origin"), &draft_body, ip).await;
            assert_eq!(st_q, StatusCode::CREATED, "draft #{idx} should succeed");
            if idx == 0 {
                first_expiring_id = j_q["req_id"].as_str().unwrap().to_string();
            }
        }
        assert_eq!(
            send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/sign-requests", Some(&edu_b), Some(&edu_csrf), Some(TEST_ORIGIN), Some("same-origin"), &draft_body, ip).await.0,
            StatusCode::TOO_MANY_REQUESTS
        );

        // Advance clock > 600s -> expired request returns 410 GONE on /complete!
        clock.advance_seconds(601);
        let exp_comp_uri = format!("/api/v1/admin/classroom/sign-requests/{first_expiring_id}/complete");
        let exp_ev = educator.sign_nostr_event(clock.now_unix(), 30023, draft_tags, draft_content, "t-exp-phone").unwrap();
        let exp_body = serde_json::json!({ "signed_event": exp_ev }).to_string();
        let exp_auth = sign_nip98_bearer_header(&educator, TEST_ORIGIN, "POST", &exp_comp_uri, Some(exp_body.as_bytes()), "mob-exp", clock.now_unix());
        assert_eq!(
            send_admin_req(&app, Method::POST, &exp_comp_uri, Some(&exp_auth), None, None, None, &exp_body, ip).await.0,
            StatusCode::GONE
        );

        // Verify audit log chain integrity includes both direct publish & phone-signed actions!
        let chain = verify_full_audit_chain(&state).await;
        assert!(chain.iter().any(|e| e.action == "ADMIN_CLASSROOM_EVENT_PUBLISHED"));
        assert!(chain.iter().any(|e| e.action == "ADMIN_CLASSROOM_PHONE_SIGNED"));
    }

    #[tokio::test]
    async fn sprint_f_r2_sec_sf_01_classroom_forbids_channel_h_tags_for_educator_and_owner() {
        let (state, app, clock, _rng, _tiles, owner, _board, _moderator, educator, _merchant, _neighbor, _banned) =
            build_sprint_e_harness(serde_json::json!({ "elements": [] })).await;
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 71));

        let (own_tok, own_csrf, _) = qr_login_helper(&app, &clock, &owner, "sf-r2-h-own", ip).await;
        let (edu_tok, edu_csrf, _) = qr_login_helper(&app, &clock, &educator, "sf-r2-h-edu", ip).await;
        let own_b = format!("Bearer {own_tok}");
        let edu_b = format!("Bearer {edu_tok}");

        let actors = [
            ("educator", &educator, &edu_b, &edu_csrf),
            ("owner", &owner, &own_b, &own_csrf),
        ];
        let channels = ["board-private", "merchants"];

        for (label, vault, bearer, csrf) in actors {
            for channel in channels {
                let tags = vec![
                    vec!["d".to_string(), format!("hijack-{label}-{channel}")],
                    vec!["-".to_string()],
                    vec!["h".to_string(), channel.to_string()],
                    vec!["title".to_string(), "Scoped Injection".to_string()],
                ];
                let ev = vault
                    .sign_nostr_event(
                        clock.now_unix(),
                        30023,
                        tags.clone(),
                        "Attempted channel injection".to_string(),
                        "t-h-pub",
                    )
                    .unwrap();
                let pub_body = serde_json::json!({ "event": ev }).to_string();
                let pub_auth = sign_nip98_bearer_header(
                    vault,
                    TEST_ORIGIN,
                    "POST",
                    "/api/v1/admin/classroom/publish",
                    Some(pub_body.as_bytes()),
                    &format!("h-pub-{label}-{channel}"),
                    clock.now_unix(),
                );
                let (st_pub, j_pub) = send_admin_req(
                    &app,
                    Method::POST,
                    "/api/v1/admin/classroom/publish",
                    Some(&pub_auth),
                    None,
                    Some(TEST_ORIGIN),
                    Some("same-origin"),
                    &pub_body,
                    ip,
                )
                .await;
                assert_eq!(
                    st_pub,
                    StatusCode::BAD_REQUEST,
                    "{label} publishing ['h', '{channel}'] MUST fail closed 400"
                );
                assert_eq!(j_pub["error"], "RELAY_CHANNEL_ACL_DENIED");

                let sr_body = serde_json::json!({
                    "kind": 30023,
                    "tags": tags,
                    "content": "Attempted channel injection draft",
                    "summary_label": "Bad channel draft",
                })
                .to_string();
                let (st_sr, j_sr) = send_admin_req(
                    &app,
                    Method::POST,
                    "/api/v1/admin/classroom/sign-requests",
                    Some(bearer),
                    Some(csrf),
                    Some(TEST_ORIGIN),
                    Some("same-origin"),
                    &sr_body,
                    ip,
                )
                .await;
                assert_eq!(
                    st_sr,
                    StatusCode::BAD_REQUEST,
                    "{label} queuing ['h', '{channel}'] MUST fail closed 400"
                );
                assert_eq!(j_sr["error"], "RELAY_CHANNEL_ACL_DENIED");
            }
        }

        // Confirm zero rows leaked into nostr_events or admin_sign_requests
        let ev_count = state
            .pool
            .fetch_scalar_i64(
                "SELECT COUNT(*) FROM nostr_events WHERE kind IN (30004, 30023)",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(ev_count, 0);
        let sr_count = state
            .pool
            .fetch_scalar_i64("SELECT COUNT(*) FROM admin_sign_requests", &[])
            .await
            .unwrap();
        assert_eq!(sr_count, 0);
    }

    #[tokio::test]
    async fn sprint_f_r2_sec_sf_02_zero_storefront_overwrite_across_claims_approve_and_shop_invites() {
        let osm_payload = serde_json::json!({
            "elements": [
                {
                    "type": "node",
                    "id": 99101,
                    "lat": -1.15010,
                    "lon": 36.95010,
                    "tags": { "name": "Original Shop A", "shop": "bakery", "payment:lightning": "yes" }
                },
                {
                    "type": "node",
                    "id": 99102,
                    "lat": -1.15020,
                    "lon": 36.95020,
                    "tags": { "name": "Target Shop B", "amenity": "cafe", "payment:lightning": "yes" }
                },
                {
                    "type": "node",
                    "id": 99103,
                    "lat": -1.15030,
                    "lon": 36.95030,
                    "tags": { "name": "Target Shop C", "shop": "supermarket", "payment:lightning": "yes" }
                }
            ]
        });
        let (state, app, clock, rng, _tiles, owner, _board, _moderator, _educator, merchant, neighbor, _banned) =
            build_sprint_e_harness(osm_payload).await;
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 72));

        let (own_tok, own_csrf, _) = qr_login_helper(&app, &clock, &owner, "sf-r2-ow-own", ip).await;
        let own_b = format!("Bearer {own_tok}");

        // Configure bbox & sync OSM nodes 99101, 99102, 99103
        let cfg_body = r#"{"center_lat_e5":-115000,"center_lon_e5":3695000,"radius_meters":5000,"tile_proxy_enabled":true,"osm_sync_enabled":true}"#;
        assert_eq!(
            send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config", Some(&own_b), Some(&own_csrf), Some(TEST_ORIGIN), Some("same-origin"), cfg_body, ip).await.0,
            StatusCode::OK
        );
        assert_eq!(
            send_admin_req(&app, Method::POST, "/api/v1/admin/map/osm-sync", Some(&own_b), Some(&own_csrf), Some(TEST_ORIGIN), Some("same-origin"), "", ip).await.0,
            StatusCode::OK
        );

        // Seed ShopManager & CashierPos actors to confirm 403 RELAY_CHANNEL_ACL_DENIED remains intact
        let shop_mgr = SeparatedKeyVault::generate_new(rng.as_ref(), "886101", "t-sm").unwrap();
        let cashier = SeparatedKeyVault::generate_new(rng.as_ref(), "886102", "t-cp").unwrap();
        state
            .upsert_member(shop_mgr.nostr_pubkey_hex64(), &[CommunityRole::ShopManager], &[], false, "t")
            .await
            .unwrap();
        state
            .upsert_member(cashier.nostr_pubkey_hex64(), &[CommunityRole::CashierPos], &[], false, "t")
            .await
            .unwrap();

        let claim_b_body = serde_json::json!({
            "osm_node_id": 99102,
            "steward_note": "Trying to claim second shop"
        })
        .to_string();

        for (label, actor) in [("ShopManager", &shop_mgr), ("CashierPos", &cashier)] {
            let auth = sign_nip98_bearer_header(
                actor,
                TEST_ORIGIN,
                "POST",
                "/api/v1/merchants/claims",
                Some(claim_b_body.as_bytes()),
                &format!("r2-deny-{label}"),
                clock.now_unix(),
            );
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/merchants/claims")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::AUTHORIZATION, auth)
                        .body(Body::from(claim_b_body.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{label} must be 403");
            let j: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
            assert_eq!(j["error"], "RELAY_CHANNEL_ACL_DENIED");
        }

        // Part A: Existing VerifiedMerchant (even before owning a storefront) calling POST /api/v1/merchants/claims -> 409 MERCHANT_SHOP_ALREADY_CLAIMED!
        let m_claim_auth = sign_nip98_bearer_header(
            &merchant,
            TEST_ORIGIN,
            "POST",
            "/api/v1/merchants/claims",
            Some(claim_b_body.as_bytes()),
            "r2-vm-claim-1",
            clock.now_unix(),
        );
        let resp_vm = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/merchants/claims")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, m_claim_auth)
                    .body(Body::from(claim_b_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_vm.status(), StatusCode::CONFLICT);
        let j_vm: Value = serde_json::from_slice(&resp_vm.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(j_vm["error"], "MERCHANT_SHOP_ALREADY_CLAIMED");

        // VerifiedMerchant can STILL read GET /api/v1/merchants/claims/me (200 OK)
        let m_get_auth = sign_nip98_bearer_header(
            &merchant,
            TEST_ORIGIN,
            "GET",
            "/api/v1/merchants/claims/me",
            None,
            "r2-vm-get-me",
            clock.now_unix(),
        );
        let resp_vm_me = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/merchants/claims/me")
                    .header(header::AUTHORIZATION, m_get_auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_vm_me.status(), StatusCode::OK);

        // Give `merchant` Original Shop A (`osm_node_id = 99101`)
        let m_sf_uri = format!("/api/v1/admin/map/merchants/{}", merchant.nostr_pubkey_hex64());
        let orig_shop_a = serde_json::json!({
            "public_shop_lat_e5": -115_010,
            "public_shop_lon_e5": 3_695_010,
            "landmark_label": "Original A Corner",
            "shop_name": "Original Shop A",
            "shop_category": "bakery",
            "publish_public_pin": true,
            "osm_node_id": 99101
        })
        .to_string();
        assert_eq!(
            send_admin_req(&app, Method::PUT, &m_sf_uri, Some(&own_b), Some(&own_csrf), Some(TEST_ORIGIN), Some("same-origin"), &orig_shop_a, ip).await.0,
            StatusCode::OK
        );

        // Part B: Neighbor submits valid pending claim for Shop B (99102), then acquires a storefront before admin approves ->
        //         Approving MUST fail with 409 MERCHANT_SHOP_ALREADY_CLAIMED without overwriting existing storefront!
        let n_claim_auth = sign_nip98_bearer_header(
            &neighbor,
            TEST_ORIGIN,
            "POST",
            "/api/v1/merchants/claims",
            Some(claim_b_body.as_bytes()),
            "r2-n-claim-b",
            clock.now_unix(),
        );
        let resp_nc = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/merchants/claims")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, n_claim_auth)
                    .body(Body::from(claim_b_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_nc.status(), StatusCode::CREATED);
        let j_nc: Value = serde_json::from_slice(&resp_nc.into_body().collect().await.unwrap().to_bytes()).unwrap();
        let pending_claim_id = j_nc["claim"]["claim_id"].as_str().unwrap().to_string();

        // Neighbor acquires an existing non-OSM storefront before claim approval
        state
            .pool
            .execute(
                "INSERT INTO verified_merchant_storefronts \
                 (merchant_pubkey, community_slug, public_shop_lat_e5, public_shop_lon_e5, \
                  landmark_label, shop_name, shop_category, publish_public_pin, osm_node_id, \
                  osm_sync_consent, updated_at_unix) \
                 VALUES (?1, ?2, -115015, 3695015, 'Neighbor Existing Stall', 'Neighbor Original Shop', 'grocer', 1, NULL, 0, ?3)",
                &[
                    BindParam::Text(neighbor.nostr_pubkey_hex64()),
                    BindParam::Text(&state.config.community_slug),
                    BindParam::I64(clock.now_unix()),
                ],
            )
            .await
            .unwrap();

        let approve_uri = format!("/api/v1/admin/merchants/claims/{pending_claim_id}/approve");
        let (st_app, j_app) = send_admin_req(
            &app,
            Method::POST,
            &approve_uri,
            Some(&own_b),
            Some(&own_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            "{}",
            ip,
        )
        .await;
        assert_eq!(st_app, StatusCode::CONFLICT);
        assert_eq!(j_app["error"], "MERCHANT_SHOP_ALREADY_CLAIMED");

        // Verify neighbor's existing storefront was NOT overwritten & claim remains pending
        let n_shop_row = state
            .pool
            .fetch_optional(
                "SELECT shop_name, osm_node_id FROM verified_merchant_storefronts WHERE merchant_pubkey = ?1",
                &[BindParam::Text(neighbor.nostr_pubkey_hex64())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n_shop_row.try_get_string("shop_name").unwrap(), "Neighbor Original Shop");
        assert_eq!(n_shop_row.try_get_opt_i64("osm_node_id").unwrap(), None);
        let claim_status = state
            .pool
            .fetch_optional(
                "SELECT status FROM merchant_verification_claims WHERE claim_id = ?1",
                &[BindParam::Text(&pending_claim_id)],
            )
            .await
            .unwrap()
            .unwrap()
            .try_get_string("status")
            .unwrap();
        assert_eq!(claim_status, "pending");

        // Part C: Existing VerifiedMerchant / storefront owner (`merchant`, owning Original Shop A / 99101)
        //         redeeming a shop-linked invite for Shop C (99103) -> 409 MERCHANT_SHOP_ALREADY_CLAIMED,
        //         tx rolls back without burning `uses`, and Original Shop A remains completely untouched!
        let shop_c_invite_body = serde_json::json!({
            "osm_node_id": 99103,
            "shop_name": "Target Shop C",
            "shop_category": "supermarket",
            "public_shop_lat_e5": -115_030,
            "public_shop_lon_e5": 3_695_030,
            "landmark_label": "Shop C Plaza",
            "ttl_seconds": 3600
        })
        .to_string();
        let (st_si, j_si) = send_admin_req(
            &app,
            Method::POST,
            "/api/v1/admin/merchants/shop-invite",
            Some(&own_b),
            Some(&own_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &shop_c_invite_body,
            ip,
        )
        .await;
        assert_eq!(st_si, StatusCode::CREATED);
        let inv_code_c = j_si["invite_code"].as_str().unwrap().to_string();
        let inv_sha_c = j_si["code_sha256"].as_str().unwrap().to_string();

        let redeem_body = serde_json::json!({ "invite_code": inv_code_c }).to_string();
        let redeem_auth = sign_nip98_bearer_header(
            &merchant,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(redeem_body.as_bytes()),
            "r2-vm-redeem-c",
            clock.now_unix(),
        );
        let resp_red = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admission/redeem")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, redeem_auth)
                    .extension(ConnectInfo(SocketAddr::new(ip, 51400)))
                    .body(Body::from(redeem_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_red.status(), StatusCode::CONFLICT);
        let j_red: Value = serde_json::from_slice(&resp_red.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(j_red["error"], "MERCHANT_SHOP_ALREADY_CLAIMED");

        // Confirm invite uses remained 0 AND merchant's Original Shop A (99101) is untouched!
        let uses_c = state
            .pool
            .fetch_scalar_i32(
                "SELECT uses FROM admission_invites WHERE code_sha256 = ?1",
                &[BindParam::Text(&inv_sha_c)],
            )
            .await
            .unwrap();
        assert_eq!(uses_c, 0, "rolled-back conflict must NOT burn invite uses");

        let m_shop_row = state
            .pool
            .fetch_optional(
                "SELECT shop_name, osm_node_id FROM verified_merchant_storefronts WHERE merchant_pubkey = ?1",
                &[BindParam::Text(merchant.nostr_pubkey_hex64())],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(m_shop_row.try_get_string("shop_name").unwrap(), "Original Shop A");
        assert_eq!(m_shop_row.try_get_opt_i64("osm_node_id").unwrap(), Some(99101));
    }

    #[tokio::test]
    async fn sprint_f_r2_sec_sf_03_05_06_07_defense_in_depth_classroom_osm_bbox_otel_and_tourist_revoke() {
        let (state, app, clock, rng, _tiles, owner, _board, _moderator, educator, _merchant, neighbor, _banned) =
            build_sprint_e_harness(serde_json::json!({ "elements": [] })).await;
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 73));

        let (own_tok, own_csrf, _) = qr_login_helper(&app, &clock, &owner, "sf-r2-did-own", ip).await;
        let (edu_tok, edu_csrf, _) = qr_login_helper(&app, &clock, &educator, "sf-r2-did-edu", ip).await;
        let own_b = format!("Bearer {own_tok}");
        let edu_b = format!("Bearer {edu_tok}");

        // Configure bbox around Ruiru (-1.15, 36.95, 5km)
        let cfg_body = r#"{"center_lat_e5":-115000,"center_lon_e5":3695000,"radius_meters":5000,"tile_proxy_enabled":true,"osm_sync_enabled":true}"#;
        assert_eq!(
            send_admin_req(&app, Method::PUT, "/api/v1/admin/map/config", Some(&own_b), Some(&own_csrf), Some(TEST_ORIGIN), Some("same-origin"), cfg_body, ip).await.0,
            StatusCode::OK
        );

        // 1. SEC-SF-03: Zero-GPS across ALL draft tag values AND summary_label on /sign-requests
        let gps_in_tag_body = serde_json::json!({
            "kind": 30023,
            "tags": [
                ["d", "gps-tag-test"],
                ["-"],
                ["title", "Workshop at -1.1501, 36.9502"]
            ],
            "content": "Safe body text",
            "summary_label": "Publish workshop"
        })
        .to_string();
        let (st_gt, j_gt) = send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/sign-requests", Some(&edu_b), Some(&edu_csrf), Some(TEST_ORIGIN), Some("same-origin"), &gps_in_tag_body, ip).await;
        assert_eq!(st_gt, StatusCode::BAD_REQUEST);
        assert_eq!(j_gt["error"], "ZERO_GPS_VIOLATION");

        let gps_in_label_body = serde_json::json!({
            "kind": 30023,
            "tags": [
                ["d", "gps-label-test"],
                ["-"],
                ["title", "Safe Workshop Title"]
            ],
            "content": "Safe body text",
            "summary_label": "Meet at geo:-1.1501,36.9502"
        })
        .to_string();
        let (st_gl, j_gl) = send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/sign-requests", Some(&edu_b), Some(&edu_csrf), Some(TEST_ORIGIN), Some("same-origin"), &gps_in_label_body, ip).await;
        assert_eq!(st_gl, StatusCode::BAD_REQUEST);
        assert_eq!(j_gl["error"], "ZERO_GPS_VIOLATION");

        // 2. SEC-SF-05: Already-expired NIP-40 event rejected 400 AND tombstoned event.id rejected 409!
        let expired_ev = educator
            .sign_nostr_event(
                clock.now_unix(),
                30023,
                vec![
                    vec!["d".to_string(), "expired-lesson".to_string()],
                    vec!["-".to_string()],
                    vec!["expiration".to_string(), (clock.now_unix() - 1).to_string()],
                ],
                "Already expired".to_string(),
                "t-exp-ev",
            )
            .unwrap();
        let exp_body = serde_json::json!({ "event": expired_ev }).to_string();
        let exp_auth = sign_nip98_bearer_header(&educator, TEST_ORIGIN, "POST", "/api/v1/admin/classroom/publish", Some(exp_body.as_bytes()), "r2-exp-pub", clock.now_unix());
        let (st_exp, j_exp) = send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/publish", Some(&exp_auth), None, Some(TEST_ORIGIN), Some("same-origin"), &exp_body, ip).await;
        assert_eq!(st_exp, StatusCode::BAD_REQUEST);
        assert_eq!(j_exp["error"], "ADMIN_CLASSROOM_EXPIRED_EVENT");

        let tomb_ev = educator
            .sign_nostr_event(
                clock.now_unix(),
                30023,
                vec![
                    vec!["d".to_string(), "tombstoned-lesson".to_string()],
                    vec!["-".to_string()],
                ],
                "Purged lesson".to_string(),
                "t-tomb-ev",
            )
            .unwrap();
        crate::tombstone_ledger::record_tombstone(
            &state.pool,
            crate::tombstone_ledger::TombstoneArtifactType::Event,
            &tomb_ev.id,
            clock.now_unix(),
            "MODERATION_PURGE",
            "t-tomb",
        )
        .await
        .unwrap();
        let tomb_body = serde_json::json!({ "event": tomb_ev }).to_string();
        let tomb_auth = sign_nip98_bearer_header(&educator, TEST_ORIGIN, "POST", "/api/v1/admin/classroom/publish", Some(tomb_body.as_bytes()), "r2-tomb-pub", clock.now_unix());
        let (st_tomb, j_tomb) = send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/publish", Some(&tomb_auth), None, Some(TEST_ORIGIN), Some("same-origin"), &tomb_body, ip).await;
        assert_eq!(st_tomb, StatusCode::CONFLICT);
        assert_eq!(j_tomb["error"], "ADMIN_CLASSROOM_EVENT_TOMBSTONED");

        // 3. SEC-SF-07 (Quiz q.id & c.id HTML + BiDi rejection)
        let quiz_html_qid = serde_json::json!({
            "schema_version": "1",
            "quiz_id": "quiz-ok",
            "pass_threshold_pct": 80,
            "questions": [{
                "id": "<script>alert(1)</script>",
                "prompt_plain_text": "Pick one",
                "choices": [
                    { "id": "a", "text_plain_text": "A" },
                    { "id": "b", "text_plain_text": "B" }
                ],
                "correct_choice_id": "a",
                "explanation_plain_text": null
            }]
        })
        .to_string();
        let qh_body = serde_json::json!({
            "kind": 30023,
            "tags": [["d", "quiz-html-qid"], ["-"], ["quiz_json", quiz_html_qid]],
            "content": "Safe",
            "summary_label": "Bad qid"
        })
        .to_string();
        let (st_qh, j_qh) = send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/sign-requests", Some(&edu_b), Some(&edu_csrf), Some(TEST_ORIGIN), Some("same-origin"), &qh_body, ip).await;
        assert_eq!(st_qh, StatusCode::BAD_REQUEST);
        assert_eq!(j_qh["error"], "CLASSROOM_RAW_HTML_REJECTED");

        let quiz_bidi_cid = serde_json::json!({
            "schema_version": "1",
            "quiz_id": "quiz-ok-2",
            "pass_threshold_pct": 80,
            "questions": [{
                "id": "q1",
                "prompt_plain_text": "Pick one",
                "choices": [
                    { "id": "a\u{202E}evil", "text_plain_text": "A" },
                    { "id": "b", "text_plain_text": "B" }
                ],
                "correct_choice_id": "a\u{202E}evil",
                "explanation_plain_text": null
            }]
        })
        .to_string();
        let qb_body = serde_json::json!({
            "kind": 30023,
            "tags": [["d", "quiz-bidi-cid"], ["-"], ["quiz_json", quiz_bidi_cid]],
            "content": "Safe",
            "summary_label": "Bad cid"
        })
        .to_string();
        let (st_qb, j_qb) = send_admin_req(&app, Method::POST, "/api/v1/admin/classroom/sign-requests", Some(&edu_b), Some(&edu_csrf), Some(TEST_ORIGIN), Some("same-origin"), &qb_body, ip).await;
        assert_eq!(st_qb, StatusCode::BAD_REQUEST);
        assert_eq!(j_qb["error"], "CLASSROOM_QUIZ_SCHEMA_INVALID");

        // 4. SEC-SF-07 (OSM out-of-bbox row rejected 400 MAP_TILE_OUT_OF_BOUNDS on POST /api/v1/merchants/claims)
        state
            .pool
            .execute(
                "INSERT INTO regional_btcmap_merchants \
                 (btcmap_id, name, category, lat_e5, lon_e5, osm_node_id, verified_by_community, \
                  synced_at_unix, neighborhood, opening_hours, accepts_lightning, accepts_onchain) \
                 VALUES ('osm:node:99555', 'Mombasa Far Shop', 'cafe', -404347, 3966821, 99555, 0, \
                         ?1, 'Mombasa', '', 1, 0)",
                &[BindParam::I64(clock.now_unix())],
            )
            .await
            .unwrap();
        let oob_claim_body = serde_json::json!({ "osm_node_id": 99555 }).to_string();
        let oob_claim_auth = sign_nip98_bearer_header(
            &neighbor,
            TEST_ORIGIN,
            "POST",
            "/api/v1/merchants/claims",
            Some(oob_claim_body.as_bytes()),
            "r2-oob-osm-claim",
            clock.now_unix(),
        );
        let resp_oob = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/merchants/claims")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, oob_claim_auth)
                    .body(Body::from(oob_claim_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_oob.status(), StatusCode::BAD_REQUEST);
        let j_oob: Value = serde_json::from_slice(&resp_oob.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(j_oob["error"], "MAP_TILE_OUT_OF_BOUNDS");

        // 5. SEC-SF-07 (Volatile tourist redeeming invite is eagerly revoked from active_tourists)
        let upgrading_tourist = SeparatedKeyVault::generate_new(rng.as_ref(), "887777", "t-up-t").unwrap();
        state.register_active_tourist(upgrading_tourist.nostr_pubkey_hex64());
        assert!(state.has_volatile_tourist_entry(upgrading_tourist.nostr_pubkey_hex64()));

        let (st_inv, j_inv) = send_admin_req(
            &app,
            Method::POST,
            "/api/v1/admin/invites",
            Some(&own_b),
            Some(&own_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            r#"{"role":"neighbor","max_uses":1,"ttl_seconds":3600}"#,
            ip,
        )
        .await;
        assert_eq!(st_inv, StatusCode::CREATED);
        let inv_code = j_inv["invite_code"].as_str().unwrap().to_string();
        let redeem_body = serde_json::json!({ "invite_code": inv_code }).to_string();
        let redeem_auth = sign_nip98_bearer_header(
            &upgrading_tourist,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admission/redeem",
            Some(redeem_body.as_bytes()),
            "r2-up-t-redeem",
            clock.now_unix(),
        );
        let resp_up = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admission/redeem")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, redeem_auth)
                    .extension(ConnectInfo(SocketAddr::new(ip, 51401)))
                    .body(Body::from(redeem_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_up.status(), StatusCode::OK);
        assert!(
            !state.has_volatile_tourist_entry(upgrading_tourist.nostr_pubkey_hex64()),
            "admission_redeem_handler MUST eagerly revoke active_tourists entry"
        );

        // 6. SEC-SF-06: Verify otel-collector.yaml runs JSON double-quoted steward_note rule BEFORE unquoted fallback
        let otel_yaml = include_str!("../../../../infra/compose/otel-collector.yaml");
        let quoted_pat = r#"\"steward_note\"\\s*:\\s*\"(?:[^\"\\\\]|\\\\.)*\""#;
        let fallback_pat = r#"steward_note\\s*\"?\\s*[:=]\\s*\"?[^\\r\\n\"''{}]+"#;
        let quoted_pos = otel_yaml.find(quoted_pat).expect("JSON quoted steward_note OTTL rule missing");
        let fallback_pos = otel_yaml.find(fallback_pat).expect("unquoted steward_note OTTL fallback missing");
        assert!(
            quoted_pos < fallback_pos,
            "JSON double-quoted steward_note OTTL rule MUST run before unquoted fallback"
        );
    }

    fn test_jpeg_with_exif_and_trailer(width: u16, height: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0xFF, 0xD8]); // SOI
        // APP1 EXIF/GPS segment that MUST be stripped
        let exif_payload = b"Exif\0\0GPS_SECRET_COORD_1.2345";
        let app1_len = (exif_payload.len() + 2) as u16;
        out.extend_from_slice(&[0xFF, 0xE1]);
        out.extend_from_slice(&app1_len.to_be_bytes());
        out.extend_from_slice(exif_payload);
        // SOF0 dimensions
        out.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08]);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
        // SOS + entropy + EOI
        out.extend_from_slice(&[
            0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x01,
        ]);
        out.extend_from_slice(&[0xFF, 0xD9]);
        // Trailing post-EOI polyglot payload that MUST be stripped
        out.extend_from_slice(b"POST_EOI_TRAILING_SECRET");
        out
    }

    fn test_minimal_png() -> Vec<u8> {
        vec![
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H',
            b'D', b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
            0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, b'I', b'D', b'A', b'T', 0x08,
            0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D,
            0xB0, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
        ]
    }

    fn test_minimal_webp() -> Vec<u8> {
        let bits: u32 = 0; // 1x1 VP8L
        let mut payload = vec![0x2F];
        payload.extend_from_slice(&bits.to_le_bytes());
        let padded_len = payload.len() + (payload.len() & 1);
        let mut raw = Vec::new();
        raw.extend_from_slice(b"RIFF");
        raw.extend_from_slice(&(4u32 + 8 + padded_len as u32).to_le_bytes());
        raw.extend_from_slice(b"WEBP");
        raw.extend_from_slice(b"VP8L");
        raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        raw.extend_from_slice(&payload);
        if payload.len() & 1 == 1 {
            raw.push(0x00);
        }
        raw
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_admin_binary_req(
        app: &Router,
        method: Method,
        uri: &str,
        content_type: Option<&str>,
        auth_header: Option<&str>,
        csrf_header: Option<&str>,
        origin: Option<&str>,
        sec_fetch_site: Option<&str>,
        body: Vec<u8>,
        peer_ip: IpAddr,
    ) -> axum::response::Response {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .extension(ConnectInfo(SocketAddr::new(peer_ip, 51235)));
        if let Some(ct) = content_type {
            builder = builder.header(header::CONTENT_TYPE, ct);
        }
        if let Some(a) = auth_header {
            builder = builder.header(header::AUTHORIZATION, a);
        }
        if let Some(c) = csrf_header {
            builder = builder.header("x-kijiji-csrf", c);
        }
        if let Some(o) = origin {
            builder = builder.header(header::ORIGIN, o);
        }
        if let Some(s) = sec_fetch_site {
            builder = builder.header("sec-fetch-site", s);
        }
        app.clone()
            .oneshot(builder.body(Body::from(body)).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn sprint_g1_classroom_cover_upload_preview_isolation_and_image_tag_validation() {
        let (state, app, clock, _rng, _tiles, owner, board, moderator, educator, _merchant, neighbor, banned) =
            build_sprint_e_harness(serde_json::json!({ "elements": [] })).await;
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 81));

        let (own_tok, own_csrf, _) = qr_login_helper(&app, &clock, &owner, "sg1-own", ip).await;
        let (ba_tok, ba_csrf, _) = qr_login_helper(&app, &clock, &board, "sg1-ba", ip).await;
        let (mod_tok, mod_csrf, _) = qr_login_helper(&app, &clock, &moderator, "sg1-mod", ip).await;
        let (edu_tok, edu_csrf, _) = qr_login_helper(&app, &clock, &educator, "sg1-edu", ip).await;
        let own_b = format!("Bearer {own_tok}");
        let ba_b = format!("Bearer {ba_tok}");
        let mod_b = format!("Bearer {mod_tok}");
        let edu_b = format!("Bearer {edu_tok}");

        // 1. Educator uploads JPEG carrying EXIF GPS + post-EOI trailer -> 201 Created, metadata stripped,
        //    Class A / CLEAN persisted, canonical URL emitted, ADMIN_CLASSROOM_COVER_UPLOADED audited!
        let dirty_jpeg = test_jpeg_with_exif_and_trailer(640, 360);
        let expected_clean = adapter_blossom_security::strip_image_metadata_strict(
            &dirty_jpeg,
            "image/jpeg",
            "t-clean-ref",
        )
        .unwrap();
        assert!(expected_clean.stripped_segments > 0);
        assert!(expected_clean.stripped_trailing_bytes > 0);
        let expected_sha = sha256_hex(&expected_clean.bytes);

        let resp_up = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/cover-upload",
            Some("image/jpeg; charset=binary"),
            Some(&edu_b),
            Some(&edu_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            dirty_jpeg.clone(),
            ip,
        )
        .await;
        assert_eq!(resp_up.status(), StatusCode::CREATED);
        assert_admin_security_headers(&resp_up);
        let up_json: Value = serde_json::from_slice(
            &resp_up.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(up_json["sha256"], expected_sha);
        assert_eq!(
            up_json["url"],
            format!("{TEST_MEDIA}/blossom/{expected_sha}")
        );
        assert_eq!(up_json["mime"], "image/jpeg");
        assert_eq!(up_json["size_bytes"], expected_clean.bytes.len() as u64);

        // Verify stored blob in blossom_blobs is Class A, CLEAN, uploader = educator, zero EXIF/trailer!
        let blob_row = state
            .pool
            .fetch_optional(
                "SELECT storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, payload \
                 FROM blossom_blobs WHERE sha256 = ?1",
                &[BindParam::Text(&expected_sha)],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(blob_row.try_get_string("storage_class").unwrap(), "A");
        assert_eq!(blob_row.try_get_string("mime").unwrap(), "image/jpeg");
        assert_eq!(
            blob_row.try_get_i64("size_bytes").unwrap(),
            expected_clean.bytes.len() as i64
        );
        assert_eq!(
            blob_row.try_get_opt_string("uploader_pubkey").unwrap().as_deref(),
            Some(educator.nostr_pubkey_hex64())
        );
        assert_eq!(blob_row.try_get_opt_string("delete_token_hash").unwrap(), None);
        assert_eq!(blob_row.try_get_string("scan_status").unwrap(), "CLEAN");
        let stored_payload = blob_row.try_get_bytes("payload").unwrap();
        assert_eq!(stored_payload, expected_clean.bytes);
        assert!(!stored_payload.windows(4).any(|w| w == b"Exif"));
        assert!(!stored_payload.windows(8).any(|w| w == b"POST_EOI"));

        // Verify hash-chained ADMIN_CLASSROOM_COVER_UPLOADED audit entry & full chain validity
        let audit_rows = state
            .pool
            .fetch_all(
                "SELECT seq, prev_hash, steward_pubkey, action, target_ref, reason_code, timestamp_unix, entry_hash \
                 FROM moderation_audit_log ORDER BY seq ASC",
                &[],
            )
            .await
            .unwrap();
        let audit_entries: Vec<AuditLogEntry> = audit_rows
            .iter()
            .map(|r| AuditLogEntry {
                seq: r.try_get_i64("seq").unwrap() as u64,
                prev_hash: r.try_get_string("prev_hash").unwrap(),
                steward_pubkey: r.try_get_string("steward_pubkey").unwrap(),
                action: r.try_get_string("action").unwrap(),
                target_ref: r.try_get_string("target_ref").unwrap(),
                reason_code: r.try_get_string("reason_code").unwrap(),
                timestamp_unix: r.try_get_i64("timestamp_unix").unwrap(),
                entry_hash: r.try_get_string("entry_hash").unwrap(),
            })
            .collect();
        assert!(verify_audit_chain(&audit_entries, "t-sg1-audit").is_ok());
        assert!(audit_entries.iter().any(|e| {
            e.action == "ADMIN_CLASSROOM_COVER_UPLOADED"
                && e.steward_pubkey == educator.nostr_pubkey_hex64()
                && e.target_ref == format!("classroom:cover:{expected_sha}")
                && e.reason_code == "COVER_UPLOADED:AUTH_METHOD_QR_APP"
        }));

        // 2. Idempotent re-upload via NIP-98 (Owner) + PNG & WebP uploads (BoardAdmin) -> 201 Created!
        let nip98_up = sign_nip98_bearer_header(
            &owner,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admin/classroom/cover-upload",
            Some(&dirty_jpeg),
            "sg1-nip98-reup",
            clock.now_unix(),
        );
        let resp_reup = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/cover-upload",
            Some("image/jpeg"),
            Some(&nip98_up),
            None,
            Some(TEST_ORIGIN),
            Some("same-origin"),
            dirty_jpeg.clone(),
            ip,
        )
        .await;
        assert_eq!(resp_reup.status(), StatusCode::CREATED);
        let reup_json: Value = serde_json::from_slice(
            &resp_reup.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(reup_json["sha256"], expected_sha);

        let png_bytes = test_minimal_png();
        let resp_png = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/cover-upload",
            Some("image/png"),
            Some(&ba_b),
            Some(&ba_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            png_bytes.clone(),
            ip,
        )
        .await;
        assert_eq!(resp_png.status(), StatusCode::CREATED);
        let png_json: Value = serde_json::from_slice(
            &resp_png.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(png_json["mime"], "image/png");

        let webp_bytes = test_minimal_webp();
        let resp_webp = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/cover-upload",
            Some("image/webp"),
            Some(&own_b),
            Some(&own_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            webp_bytes.clone(),
            ip,
        )
        .await;
        assert_eq!(resp_webp.status(), StatusCode::CREATED);
        let webp_json: Value = serde_json::from_slice(
            &resp_webp.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(webp_json["mime"], "image/webp");

        // 3. Negative uploads: > 2 MiB -> 413 BLOSSOM_QUOTA_EXCEEDED; 0 bytes -> 400; SVG/spoofed MIME/100MP bomb -> 400!
        let oversized = vec![0xFFu8; CLASSROOM_COVER_MAX_BYTES + 1];
        let resp_big = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/cover-upload",
            Some("image/jpeg"),
            Some(&edu_b),
            Some(&edu_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            oversized,
            ip,
        )
        .await;
        assert_eq!(resp_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_admin_security_headers(&resp_big);
        let big_j: Value = serde_json::from_slice(
            &resp_big.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(big_j["error"], "BLOSSOM_QUOTA_EXCEEDED");

        let resp_empty = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/cover-upload",
            Some("image/jpeg"),
            Some(&edu_b),
            Some(&edu_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            Vec::new(),
            ip,
        )
        .await;
        assert_eq!(resp_empty.status(), StatusCode::BAD_REQUEST);

        let svg_bytes = b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>".to_vec();
        let resp_svg = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/cover-upload",
            Some("image/svg+xml"),
            Some(&edu_b),
            Some(&edu_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            svg_bytes.clone(),
            ip,
        )
        .await;
        assert_eq!(resp_svg.status(), StatusCode::BAD_REQUEST);
        let svg_j: Value = serde_json::from_slice(
            &resp_svg.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(svg_j["error"], "BLOSSOM_MIME_REJECTED");

        // Spoofed MIME: declares image/jpeg but body is PNG/SVG!
        let resp_spoof = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/cover-upload",
            Some("image/jpeg"),
            Some(&edu_b),
            Some(&edu_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            svg_bytes,
            ip,
        )
        .await;
        assert_eq!(resp_spoof.status(), StatusCode::BAD_REQUEST);
        let spoof_j: Value = serde_json::from_slice(
            &resp_spoof.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(spoof_j["error"], "BLOSSOM_MIME_REJECTED");

        // 100 MP decompression bomb (> 10000 x 10000) -> 400 MODERATION_SCAN_QUARANTINED!
        let bomb_jpeg = test_jpeg_with_exif_and_trailer(10_001, 10_000);
        let resp_bomb = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/cover-upload",
            Some("image/jpeg"),
            Some(&edu_b),
            Some(&edu_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            bomb_jpeg,
            ip,
        )
        .await;
        assert_eq!(resp_bomb.status(), StatusCode::BAD_REQUEST);
        let bomb_j: Value = serde_json::from_slice(
            &resp_bomb.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(bomb_j["error"], "MODERATION_SCAN_QUARANTINED");

        // 4. RBAC negative: Moderator, Neighbor & Banned -> 403 on POST /cover-upload AND GET /covers/{sha256}!
        let resp_mod_up = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/cover-upload",
            Some("image/png"),
            Some(&mod_b),
            Some(&mod_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            png_bytes.clone(),
            ip,
        )
        .await;
        assert_eq!(resp_mod_up.status(), StatusCode::FORBIDDEN);

        for (label, actor) in [("neighbor", &neighbor), ("banned", &banned)] {
            let auth = sign_nip98_bearer_header(
                actor,
                TEST_ORIGIN,
                "POST",
                "/api/v1/admin/classroom/cover-upload",
                Some(&png_bytes),
                &format!("sg1-deny-up-{label}"),
                clock.now_unix(),
            );
            let r = send_admin_binary_req(
                &app,
                Method::POST,
                "/api/v1/admin/classroom/cover-upload",
                Some("image/png"),
                Some(&auth),
                None,
                Some(TEST_ORIGIN),
                Some("same-origin"),
                png_bytes.clone(),
                ip,
            )
            .await;
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "{label} MUST be 403 on cover-upload");
        }

        // Kill switches: FF_BLOSSOM_UPLOADS_ENABLED=false & FF_ADMIN_API_WRITES_ENABLED=false -> 503
        state.feature_flags.set_blossom_uploads_enabled(false);
        let resp_ff_blossom = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/cover-upload",
            Some("image/png"),
            Some(&edu_b),
            Some(&edu_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            png_bytes.clone(),
            ip,
        )
        .await;
        assert_eq!(resp_ff_blossom.status(), StatusCode::SERVICE_UNAVAILABLE);
        state.feature_flags.set_blossom_uploads_enabled(true);

        state.set_admin_api_writes_enabled(false);
        let resp_ff_admin = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/cover-upload",
            Some("image/png"),
            Some(&edu_b),
            Some(&edu_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            png_bytes.clone(),
            ip,
        )
        .await;
        assert_eq!(resp_ff_admin.status(), StatusCode::SERVICE_UNAVAILABLE);
        state.set_admin_api_writes_enabled(true);

        // 5. Denylist & Tombstone enforcement on cover-upload (403 / 409) AND Class B-1 collision (409)!
        let deny_jpeg = test_jpeg_with_exif_and_trailer(320, 200);
        let deny_clean = adapter_blossom_security::strip_image_metadata_strict(
            &deny_jpeg,
            "image/jpeg",
            "t-deny",
        )
        .unwrap();
        let deny_sha = sha256_hex(&deny_clean.bytes);
        state
            .pool
            .execute(
                "INSERT INTO blossom_denylist (sha256, reason_code, added_at_unix) VALUES (?1, 'ABUSE_PURGE', ?2)",
                &[BindParam::Text(&deny_sha), BindParam::I64(clock.now_unix())],
            )
            .await
            .unwrap();
        let resp_deny_up = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/cover-upload",
            Some("image/jpeg"),
            Some(&edu_b),
            Some(&edu_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            deny_jpeg,
            ip,
        )
        .await;
        assert_eq!(resp_deny_up.status(), StatusCode::FORBIDDEN);
        let deny_j: Value = serde_json::from_slice(
            &resp_deny_up.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(deny_j["error"], "BLOSSOM_HASH_DENYLISTED");

        // Class B-1 collision -> 409 BLOSSOM_HASH_MISMATCH
        let b1_jpeg = test_jpeg_with_exif_and_trailer(200, 120);
        let b1_clean = adapter_blossom_security::strip_image_metadata_strict(
            &b1_jpeg,
            "image/jpeg",
            "t-b1",
        )
        .unwrap();
        let b1_sha = sha256_hex(&b1_clean.bytes);
        state
            .pool
            .execute(
                "INSERT INTO blossom_blobs \
                 (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
                 VALUES (?1, 'B-1', 'image/jpeg', ?2, ?3, NULL, 'CLEAN', ?4, ?5)",
                &[
                    BindParam::Text(&b1_sha),
                    BindParam::I64(b1_clean.bytes.len() as i64),
                    BindParam::Text(neighbor.nostr_pubkey_hex64()),
                    BindParam::I64(clock.now_unix()),
                    BindParam::Bytes(&b1_clean.bytes),
                ],
            )
            .await
            .unwrap();
        let resp_b1_col = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/cover-upload",
            Some("image/jpeg"),
            Some(&edu_b),
            Some(&edu_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            b1_jpeg,
            ip,
        )
        .await;
        assert_eq!(resp_b1_col.status(), StatusCode::CONFLICT);
        let b1_col_j: Value = serde_json::from_slice(
            &resp_b1_col.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(b1_col_j["error"], "BLOSSOM_HASH_MISMATCH");

        // 6. GET /api/v1/admin/classroom/covers/{sha256}: Class A clean OK with strict headers;
        //    B-1 / B-2 / quarantined / denylisted / missing -> uniform 404; Moderator -> 403; bad hex -> 400!
        let cover_get_uri = format!("/api/v1/admin/classroom/covers/{expected_sha}");
        let resp_get_ok = send_admin_binary_req(
            &app,
            Method::GET,
            &cover_get_uri,
            None,
            Some(&edu_b),
            None,
            None,
            Some("same-origin"),
            Vec::new(),
            ip,
        )
        .await;
        assert_eq!(resp_get_ok.status(), StatusCode::OK);
        assert_eq!(
            resp_get_ok.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("image/jpeg")
        );
        assert_eq!(
            resp_get_ok.headers().get(header::X_CONTENT_TYPE_OPTIONS).and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp_get_ok
                .headers()
                .get("cross-origin-resource-policy")
                .and_then(|v| v.to_str().ok()),
            Some("same-origin")
        );
        assert_eq!(
            resp_get_ok.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );
        assert_eq!(
            resp_get_ok
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("default-src 'none'; sandbox")
        );
        let fetched_bytes = resp_get_ok.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(fetched_bytes.as_ref(), expected_clean.bytes.as_slice());

        // Moderator -> 403 on GET /covers/{sha256}
        let resp_mod_get = send_admin_binary_req(
            &app,
            Method::GET,
            &cover_get_uri,
            None,
            Some(&mod_b),
            None,
            None,
            None,
            Vec::new(),
            ip,
        )
        .await;
        assert_eq!(resp_mod_get.status(), StatusCode::FORBIDDEN);

        // Non-64-hex -> 400; query param -> 400
        let resp_bad_hex = send_admin_binary_req(
            &app,
            Method::GET,
            "/api/v1/admin/classroom/covers/NOT_VALID_HEX",
            None,
            Some(&edu_b),
            None,
            None,
            None,
            Vec::new(),
            ip,
        )
        .await;
        assert_eq!(resp_bad_hex.status(), StatusCode::BAD_REQUEST);

        let resp_q = send_admin_binary_req(
            &app,
            Method::GET,
            &format!("{cover_get_uri}?token=secret"),
            None,
            Some(&edu_b),
            None,
            None,
            None,
            Vec::new(),
            ip,
        )
        .await;
        assert_eq!(resp_q.status(), StatusCode::BAD_REQUEST);

        // Seed Class B-2 ciphertext + Class A QUARANTINED + Class A PDF + denylisted Class A -> ALL uniform 404!
        let b2_payload = b"opaque-e2ee-homework-ciphertext".to_vec();
        let b2_sha = sha256_hex(&b2_payload);
        let q_jpeg = test_jpeg_with_exif_and_trailer(100, 100);
        let q_clean = adapter_blossom_security::strip_image_metadata_strict(&q_jpeg, "image/jpeg", "t-q").unwrap();
        let q_sha = sha256_hex(&q_clean.bytes);
        let pdf_payload = b"%PDF-1.4\n%%EOF\n".to_vec();
        let pdf_sha = sha256_hex(&pdf_payload);

        state
            .pool
            .execute(
                "INSERT INTO blossom_blobs \
                 (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
                 VALUES (?1, 'B-2', 'application/octet-stream', ?2, NULL, ?3, 'CLEAN', ?4, ?5)",
                &[
                    BindParam::Text(&b2_sha),
                    BindParam::I64(b2_payload.len() as i64),
                    BindParam::Text(&"a".repeat(64)),
                    BindParam::I64(clock.now_unix()),
                    BindParam::Bytes(&b2_payload),
                ],
            )
            .await
            .unwrap();
        state
            .pool
            .execute(
                "INSERT INTO blossom_blobs \
                 (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
                 VALUES (?1, 'A', 'image/jpeg', ?2, ?3, NULL, 'QUARANTINED', ?4, ?5)",
                &[
                    BindParam::Text(&q_sha),
                    BindParam::I64(q_clean.bytes.len() as i64),
                    BindParam::Text(educator.nostr_pubkey_hex64()),
                    BindParam::I64(clock.now_unix()),
                    BindParam::Bytes(&q_clean.bytes),
                ],
            )
            .await
            .unwrap();
        state
            .pool
            .execute(
                "INSERT INTO blossom_blobs \
                 (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
                 VALUES (?1, 'A', 'application/pdf', ?2, ?3, NULL, 'CLEAN', ?4, ?5)",
                &[
                    BindParam::Text(&pdf_sha),
                    BindParam::I64(pdf_payload.len() as i64),
                    BindParam::Text(educator.nostr_pubkey_hex64()),
                    BindParam::I64(clock.now_unix()),
                    BindParam::Bytes(&pdf_payload),
                ],
            )
            .await
            .unwrap();
        // Also insert a Class A CLEAN row for `deny_sha` (already in blossom_denylist) -> still MUST be 404!
        state
            .pool
            .execute(
                "INSERT INTO blossom_blobs \
                 (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
                 VALUES (?1, 'A', 'image/jpeg', ?2, ?3, NULL, 'CLEAN', ?4, ?5)",
                &[
                    BindParam::Text(&deny_sha),
                    BindParam::I64(deny_clean.bytes.len() as i64),
                    BindParam::Text(educator.nostr_pubkey_hex64()),
                    BindParam::I64(clock.now_unix()),
                    BindParam::Bytes(&deny_clean.bytes),
                ],
            )
            .await
            .unwrap();

        for (label, hash) in [
            ("class-B-1", b1_sha.as_str()),
            ("class-B-2", b2_sha.as_str()),
            ("quarantined-A", q_sha.as_str()),
            ("pdf-A", pdf_sha.as_str()),
            ("denylisted-A", deny_sha.as_str()),
            ("missing", &"f".repeat(64)),
        ] {
            let r = send_admin_binary_req(
                &app,
                Method::GET,
                &format!("/api/v1/admin/classroom/covers/{hash}"),
                None,
                Some(&edu_b),
                None,
                None,
                None,
                Vec::new(),
                ip,
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::NOT_FOUND,
                "GET /covers for {label} MUST return uniform 404"
            );
        }

        // 7. kind:30004 valid pinned ["image", "https://<blossom_host>/blossom/<64hex>"] accepted & returned in cover_image_url!
        let valid_cover_url = format!("{TEST_MEDIA}/blossom/{expected_sha}");
        let course_ev = educator
            .sign_nostr_event(
                clock.now_unix(),
                30004,
                vec![
                    vec!["d".to_string(), "bitcoin-basics-cover".to_string()],
                    vec!["-".to_string()],
                    vec!["title".to_string(), "Bitcoin Basics".to_string()],
                    vec!["description".to_string(), "Intro with cover".to_string()],
                    vec!["role".to_string(), "tourist".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                    vec!["image".to_string(), valid_cover_url.clone()],
                ],
                String::new(),
                "t-sg1-course",
            )
            .unwrap();
        let pub_body = serde_json::json!({ "event": course_ev }).to_string();
        let pub_auth = sign_nip98_bearer_header(
            &educator,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admin/classroom/publish",
            Some(pub_body.as_bytes()),
            "sg1-course-pub",
            clock.now_unix(),
        );
        let (st_pub, j_pub) = send_admin_req(
            &app,
            Method::POST,
            "/api/v1/admin/classroom/publish",
            Some(&pub_auth),
            None,
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &pub_body,
            ip,
        )
        .await;
        assert_eq!(st_pub, StatusCode::OK, "valid kind:30004 with cover image MUST publish: {j_pub}");

        // Publish second course WITHOUT image tag to verify backwards-compatible omission of cover_image_url
        let no_cover_ev = educator
            .sign_nostr_event(
                clock.now_unix() + 1,
                30004,
                vec![
                    vec!["d".to_string(), "no-cover-course".to_string()],
                    vec!["-".to_string()],
                    vec!["title".to_string(), "No Cover Course".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                ],
                String::new(),
                "t-sg1-nocover",
            )
            .unwrap();
        let nc_body = serde_json::json!({ "event": no_cover_ev }).to_string();
        let nc_auth = sign_nip98_bearer_header(
            &educator,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admin/classroom/publish",
            Some(nc_body.as_bytes()),
            "sg1-nocover-pub",
            clock.now_unix(),
        );
        assert_eq!(
            send_admin_req(
                &app,
                Method::POST,
                "/api/v1/admin/classroom/publish",
                Some(&nc_auth),
                None,
                Some(TEST_ORIGIN),
                Some("same-origin"),
                &nc_body,
                ip,
            )
            .await
            .0,
            StatusCode::OK
        );

        let (st_get, j_get) = send_admin_req(
            &app,
            Method::GET,
            "/api/v1/admin/classroom",
            Some(&edu_b),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_get, StatusCode::OK);
        let courses = j_get["courses"].as_array().unwrap();
        let with_cover = courses
            .iter()
            .find(|c| c["d_slug"] == "bitcoin-basics-cover")
            .unwrap();
        assert_eq!(with_cover["cover_image_url"], valid_cover_url);
        let without_cover = courses
            .iter()
            .find(|c| c["d_slug"] == "no-cover-course")
            .unwrap();
        assert!(
            without_cover.get("cover_image_url").is_none(),
            "course without image tag must omit cover_image_url"
        );

        // 8. Negative image tag validation -> 400 BLOSSOM_ORIGIN_INSECURE on BOTH /publish and /sign-requests!
        let bad_tag_cases: Vec<(&str, u16, Vec<Vec<String>>)> = vec![
            (
                "external-origin",
                30004,
                vec![
                    vec!["d".to_string(), "bad-ext".to_string()],
                    vec!["-".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                    vec!["image".to_string(), format!("https://tracker.evil.example/blossom/{expected_sha}")],
                ],
            ),
            (
                "http-insecure",
                30004,
                vec![
                    vec!["d".to_string(), "bad-http".to_string()],
                    vec!["-".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                    vec!["image".to_string(), format!("http://media.kijiji-e1.example/blossom/{expected_sha}")],
                ],
            ),
            (
                "non-blossom-path",
                30004,
                vec![
                    vec!["d".to_string(), "bad-path".to_string()],
                    vec!["-".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                    vec!["image".to_string(), format!("{TEST_MEDIA}/uploads/cover.jpg")],
                ],
            ),
            (
                "query-tracker",
                30004,
                vec![
                    vec!["d".to_string(), "bad-query".to_string()],
                    vec!["-".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                    vec!["image".to_string(), format!("{TEST_MEDIA}/blossom/{expected_sha}?track=1")],
                ],
            ),
            (
                "duplicate-image",
                30004,
                vec![
                    vec!["d".to_string(), "bad-dup".to_string()],
                    vec!["-".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                    vec!["image".to_string(), valid_cover_url.clone()],
                    vec!["image".to_string(), valid_cover_url.clone()],
                ],
            ),
            (
                "image-on-lesson-30023",
                30023,
                vec![
                    vec!["d".to_string(), "bad-lesson-img".to_string()],
                    vec!["-".to_string()],
                    vec!["image".to_string(), valid_cover_url.clone()],
                ],
            ),
        ];

        for (idx, (label, kind, tags)) in bad_tag_cases.into_iter().enumerate() {
            // /sign-requests rejects 400 BLOSSOM_ORIGIN_INSECURE
            let sr_body = serde_json::json!({
                "kind": kind,
                "tags": tags,
                "content": "Body",
                "summary_label": format!("Bad cover {label}"),
            })
            .to_string();
            let (st_sr, j_sr) = send_admin_req(
                &app,
                Method::POST,
                "/api/v1/admin/classroom/sign-requests",
                Some(&edu_b),
                Some(&edu_csrf),
                Some(TEST_ORIGIN),
                Some("same-origin"),
                &sr_body,
                ip,
            )
            .await;
            assert_eq!(st_sr, StatusCode::BAD_REQUEST, "{label} sign-request MUST be 400");
            assert_eq!(j_sr["error"], "BLOSSOM_ORIGIN_INSECURE", "{label} sign-request error code");

            // /publish rejects 400 BLOSSOM_ORIGIN_INSECURE
            let bad_ev = educator
                .sign_nostr_event(
                    clock.now_unix() + 10 + idx as i64,
                    kind,
                    tags,
                    "Body".to_string(),
                    "t-sg1-bad",
                )
                .unwrap();
            let bad_pub_body = serde_json::json!({ "event": bad_ev }).to_string();
            let bad_pub_auth = sign_nip98_bearer_header(
                &educator,
                TEST_ORIGIN,
                "POST",
                "/api/v1/admin/classroom/publish",
                Some(bad_pub_body.as_bytes()),
                &format!("sg1-bad-pub-{idx}"),
                clock.now_unix(),
            );
            let (st_bp, j_bp) = send_admin_req(
                &app,
                Method::POST,
                "/api/v1/admin/classroom/publish",
                Some(&bad_pub_auth),
                None,
                Some(TEST_ORIGIN),
                Some("same-origin"),
                &bad_pub_body,
                ip,
            )
            .await;
            assert_eq!(st_bp, StatusCode::BAD_REQUEST, "{label} publish MUST be 400");
            assert_eq!(j_bp["error"], "BLOSSOM_ORIGIN_INSECURE", "{label} publish error code");
        }
    }

    async fn verify_full_audit_chain_in_state(state: &RelayAppState) {
        let rows = state
            .pool
            .fetch_all(
                "SELECT seq, prev_hash, steward_pubkey, action, target_ref, reason_code, \
                        timestamp_unix, entry_hash \
                 FROM moderation_audit_log ORDER BY seq ASC",
                &[],
            )
            .await
            .unwrap();
        let entries: Vec<AuditLogEntry> = rows
            .into_iter()
            .map(|r| AuditLogEntry {
                seq: r.try_get_i64("seq").unwrap() as u64,
                prev_hash: r.try_get_string("prev_hash").unwrap(),
                steward_pubkey: r.try_get_string("steward_pubkey").unwrap(),
                action: r.try_get_string("action").unwrap(),
                target_ref: r.try_get_string("target_ref").unwrap(),
                reason_code: r.try_get_string("reason_code").unwrap(),
                timestamp_unix: r.try_get_i64("timestamp_unix").unwrap(),
                entry_hash: r.try_get_string("entry_hash").unwrap(),
            })
            .collect();
        verify_audit_chain(&entries, "t-sprint-h-audit").unwrap();
    }

    async fn insert_raw_event_in_state(
        state: &RelayAppState,
        ev: &core_types::NostrEventEnvelope,
        channel_scope: Option<&str>,
    ) {
        let tags_json = serde_json::to_string(&ev.tags).unwrap();
        state
            .pool
            .execute(
                "INSERT INTO nostr_events \
                 (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL)",
                &[
                    BindParam::Text(&ev.id),
                    BindParam::Text(&ev.pubkey),
                    BindParam::I64(ev.created_at),
                    BindParam::I32(i32::from(ev.kind)),
                    BindParam::Text(&tags_json),
                    BindParam::Text(&ev.content),
                    BindParam::Text(&ev.sig),
                    BindParam::OptText(channel_scope),
                ],
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn sprint_h_tab1_profile_live_nip11_market_categories_media_upload_and_tourist_ws_acl() {
        use core_protocol_engine::{
            channel_acl::check_community_event_write,
            directory_and_gps::validate_nip11_compliance,
        };
        use core_types::CircularEconomyNip11V1;

        let (state, app, clock, rng, _tiles, owner, board, moderator, educator, _merchant, _neighbor, _banned) =
            build_sprint_e_harness(serde_json::json!({ "elements": [] })).await;
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let tourist = SeparatedKeyVault::generate_new(rng.as_ref(), "888888", "t-sh-tur").unwrap();
        state
            .upsert_member(
                tourist.nostr_pubkey_hex64(),
                &[CommunityRole::Tourist],
                &[],
                false,
                "t-sh-tur-admit",
            )
            .await
            .unwrap();

        // 1. AdminCapabilities Slice-3 RBAC matrix (`ADR-0006` §15.6 #1)
        let cap_owner = capabilities_for_roles(&[CommunityRole::Owner]);
        let cap_board = capabilities_for_roles(&[CommunityRole::BoardAdmin]);
        let cap_mod = capabilities_for_roles(&[CommunityRole::Moderator]);
        let cap_edu = capabilities_for_roles(&[CommunityRole::Educator]);
        for c in [cap_owner, cap_board] {
            assert!(c.profile_read && c.profile_write);
            assert!(c.townsquare_read && c.townsquare_moderate && c.townsquare_announcements);
            assert!(c.chats_read && c.chats_moderate && c.chats_manage);
        }
        assert!(cap_mod.profile_read && !cap_mod.profile_write);
        assert!(cap_mod.townsquare_read && cap_mod.townsquare_moderate && !cap_mod.townsquare_announcements);
        assert!(cap_mod.chats_read && cap_mod.chats_moderate && !cap_mod.chats_manage);
        assert!(cap_edu.profile_read && !cap_edu.profile_write);
        assert!(!cap_edu.townsquare_read && !cap_edu.townsquare_moderate && !cap_edu.townsquare_announcements);
        assert!(!cap_edu.chats_read && !cap_edu.chats_moderate && !cap_edu.chats_manage);

        let (owner_tok, owner_csrf, _) = qr_login_helper(&app, &clock, &owner, "sh1-own", ip).await;
        let (mod_tok, mod_csrf, _) = qr_login_helper(&app, &clock, &moderator, "sh1-mod", ip).await;
        let (edu_tok, edu_csrf, _) = qr_login_helper(&app, &clock, &educator, "sh1-edu", ip).await;
        let owner_b = format!("Bearer {owner_tok}");
        let mod_b = format!("Bearer {mod_tok}");
        let edu_b = format!("Bearer {edu_tok}");

        // 2. GET /api/v1/admin/profile permitted for Owner, BoardAdmin, Moderator, Educator
        for (label, b) in [("owner", &owner_b), ("mod", &mod_b), ("edu", &edu_b)] {
            let (st, j) = send_admin_req(
                &app,
                Method::GET,
                "/api/v1/admin/profile",
                Some(b),
                None,
                None,
                None,
                "",
                ip,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "GET /profile failed for {label}: {j}");
            assert_eq!(j["display_name"], "Kijiji Sprint E Test");
            assert_eq!(j["tourist_can_post_general"], false);
            assert!(!j["market_categories"].as_array().unwrap().is_empty());
        }
        let _ = board;

        // 3. POST /api/v1/admin/profile/media-upload RBAC, 2 MiB cap, EXIF strip & CSP-safe preview
        let jpeg_with_exif = test_jpeg_with_exif_and_trailer(320, 200);
        for (label, b, csrf) in [("mod", &mod_b, &mod_csrf), ("edu", &edu_b, &edu_csrf)] {
            let r = send_admin_binary_req(
                &app,
                Method::POST,
                "/api/v1/admin/profile/media-upload",
                Some("image/jpeg"),
                Some(b),
                Some(csrf),
                Some(TEST_ORIGIN),
                Some("same-origin"),
                jpeg_with_exif.clone(),
                ip,
            )
            .await;
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "{label} MUST get 403 on profile media-upload");
        }
        let oversized = vec![0xFFu8; ADMIN_PROFILE_MEDIA_MAX_BYTES + 1];
        let r_big = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/profile/media-upload",
            Some("image/jpeg"),
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            oversized,
            ip,
        )
        .await;
        assert_eq!(r_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let r_up = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/profile/media-upload",
            Some("image/jpeg"),
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            jpeg_with_exif,
            ip,
        )
        .await;
        assert_eq!(r_up.status(), StatusCode::CREATED);
        let up_json: Value =
            serde_json::from_slice(&r_up.into_body().collect().await.unwrap().to_bytes()).unwrap();
        let media_sha = up_json["sha256"].as_str().unwrap().to_string();
        let media_url = up_json["url"].as_str().unwrap().to_string();
        assert_eq!(media_url, format!("{TEST_MEDIA}/blossom/{media_sha}"));

        // GET /api/v1/admin/profile/media/{sha256} works for Educator with strict CSP + no-store
        let r_prev = send_admin_binary_req(
            &app,
            Method::GET,
            &format!("/api/v1/admin/profile/media/{media_sha}"),
            None,
            Some(&edu_b),
            None,
            None,
            None,
            Vec::new(),
            ip,
        )
        .await;
        assert_eq!(r_prev.status(), StatusCode::OK);
        assert_eq!(
            r_prev.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );
        assert_eq!(
            r_prev.headers().get(header::CONTENT_SECURITY_POLICY).and_then(|v| v.to_str().ok()),
            Some("default-src 'none'; sandbox")
        );
        assert_eq!(
            r_prev.headers().get(header::X_CONTENT_TYPE_OPTIONS).and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );

        // 4. PUT /api/v1/admin/profile RBAC + validation negatives
        let valid_profile_payload = serde_json::json!({
            "display_name": "Kimbo Village",
            "description": "Self-hosted circular Bitcoin community.",
            "welcome_message": "Karibu Kimbo! Respect neighbors and trade fairly.",
            "contact": "stewards@kimbo.example",
            "default_language": "sw",
            "default_currency": "KES",
            "tourist_can_post_general": true,
            "market_categories": ["Solar & Energy", "Fresh Produce", "Tailoring"],
            "avatar_image_url": media_url,
            "banner_image_url": media_url,
        });
        for (label, b, csrf) in [("mod", &mod_b, &mod_csrf), ("edu", &edu_b, &edu_csrf)] {
            let (st, _) = send_admin_req(
                &app,
                Method::PUT,
                "/api/v1/admin/profile",
                Some(b),
                Some(csrf),
                Some(TEST_ORIGIN),
                Some("same-origin"),
                &valid_profile_payload.to_string(),
                ip,
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{label} MUST get 403 on PUT /profile");
        }

        // Reject external avatar URL, empty categories, 21 categories, reserved category, GPS, HTML, unknown field
        let twenty_one_cats: Vec<String> = (1..=21).map(|i| format!("Cat {i:02}")).collect();
        for (label, bad_patch) in [
            ("external-avatar", serde_json::json!({ "avatar_image_url": format!("https://evil.example/blossom/{media_sha}") })),
            ("empty-cats", serde_json::json!({ "market_categories": [] })),
            ("too-many-cats", serde_json::json!({ "market_categories": twenty_one_cats })),
            ("reserved-cat", serde_json::json!({ "market_categories": ["Verified Shops"] })),
            ("gps-desc", serde_json::json!({ "description": "Meet at -1.2921, 36.8219" })),
            ("html-name", serde_json::json!({ "display_name": "<b>Kimbo</b>" })),
            ("unknown-field", serde_json::json!({ "injected_extra": true })),
        ] {
            let mut bad = valid_profile_payload.clone();
            for (k, v) in bad_patch.as_object().unwrap() {
                bad.as_object_mut().unwrap().insert(k.clone(), v.clone());
            }
            let (st, _) = send_admin_req(
                &app,
                Method::PUT,
                "/api/v1/admin/profile",
                Some(&owner_b),
                Some(&owner_csrf),
                Some(TEST_ORIGIN),
                Some("same-origin"),
                &bad.to_string(),
                ip,
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "PUT /profile MUST reject {label}");
        }

        // 5. Before enabling `tourist_can_post_general`, Tourist WS write to `#general` fails closed!
        let tourist_general_note = tourist
            .sign_nostr_event(
                clock.now_unix(),
                1,
                vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
                "Hello from visitor!".to_string(),
                "t-tur-gen",
            )
            .unwrap();
        let (t_roles_before, t_pol_before) = state
            .subscriptions
            .get_member_acl(tourist.nostr_pubkey_hex64())
            .unwrap();
        assert!(!t_pol_before.tourist_can_post_general);
        assert_eq!(
            check_community_event_write(&tourist_general_note, &t_roles_before, &t_pol_before, "t-acl-0")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );

        // 6. Valid PUT /api/v1/admin/profile updates live NIP-11 AND live Tourist `#general` WS ACL!
        let (st_put, j_put) = send_admin_req(
            &app,
            Method::PUT,
            "/api/v1/admin/profile",
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &valid_profile_payload.to_string(),
            ip,
        )
        .await;
        assert_eq!(st_put, StatusCode::OK, "PUT /profile failed: {j_put}");
        assert_eq!(j_put["display_name"], "Kimbo Village");
        assert_eq!(j_put["tourist_can_post_general"], true);
        assert_eq!(j_put["market_categories"], serde_json::json!(["Solar & Energy", "Fresh Produce", "Tailoring"]));

        // Live Tourist ACL immediately permits `#general` plain kind:1 post!
        let (t_roles_after, t_pol_after) = state
            .subscriptions
            .get_member_acl(tourist.nostr_pubkey_hex64())
            .unwrap();
        assert!(t_pol_after.tourist_can_post_general);
        assert!(
            check_community_event_write(&tourist_general_note, &t_roles_after, &t_pol_after, "t-acl-1")
                .is_ok()
        );

        // GET / NIP-11 reflects live top-level overlay AND passes strict CircularEconomyNip11V1 + DirectoryCard7Fields!
        let nip11_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/")
                    .header(header::ACCEPT, "application/nostr+json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(nip11_resp.status(), StatusCode::OK);
        let nip11_bytes = nip11_resp.into_body().collect().await.unwrap().to_bytes();
        let nip11_text = String::from_utf8(nip11_bytes.to_vec()).unwrap();
        assert!(!nip11_text.contains(owner.nostr_pubkey_hex64()), "NIP-11 must never leak pubkeys");
        let nip11_val: Value = serde_json::from_str(&nip11_text).unwrap();
        assert_eq!(nip11_val["name"], "Kimbo Village");
        assert_eq!(nip11_val["description"], "Self-hosted circular Bitcoin community.");
        assert_eq!(nip11_val["contact"], "stewards@kimbo.example");
        assert_eq!(nip11_val["welcome_message"], "Karibu Kimbo! Respect neighbors and trade fairly.");
        assert_eq!(nip11_val["default_language"], "sw");
        assert_eq!(nip11_val["default_currency"], "KES");
        assert_eq!(nip11_val["tourist_can_post_general"], true);
        assert_eq!(nip11_val["avatar_image_url"], media_url);
        assert_eq!(nip11_val["banner_image_url"], media_url);
        assert_eq!(
            nip11_val["market_categories"],
            serde_json::json!(["Solar & Energy", "Fresh Produce", "Tailoring"])
        );
        assert_eq!(nip11_val["circular_economy_profile"]["directory_card"]["name"], "Kimbo Village");
        let strict_doc: CircularEconomyNip11V1 = serde_json::from_slice(&nip11_bytes).unwrap();
        assert!(validate_nip11_compliance(&strict_doc, "t-sh-nip11").is_ok());

        // 7. PUT /api/v1/admin/townsquare/policy toggles tourist_can_post_general back to false live!
        let (st_pol, j_pol) = send_admin_req(
            &app,
            Method::PUT,
            "/api/v1/admin/townsquare/policy",
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "tourist_can_post_general": false }).to_string(),
            ip,
        )
        .await;
        assert_eq!(st_pol, StatusCode::OK);
        assert_eq!(j_pol["tourist_can_post_general"], false);
        let (t_roles_off, t_pol_off) = state
            .subscriptions
            .get_member_acl(tourist.nostr_pubkey_hex64())
            .unwrap();
        assert!(!t_pol_off.tourist_can_post_general);
        assert_eq!(
            check_community_event_write(&tourist_general_note, &t_roles_off, &t_pol_off, "t-acl-2")
                .unwrap_err()
                .code,
            ErrorCode::RelayChannelAclDenied
        );

        verify_full_audit_chain_in_state(&state).await;
    }

    #[tokio::test]
    async fn sprint_h_tab2_townsquare_hybrid_reports_moderation_hierarchy_and_announcements() {
        let (state, app, clock, rng, _tiles, owner, _board, moderator, educator, merchant, neighbor, _banned) =
            build_sprint_e_harness(serde_json::json!({ "elements": [] })).await;
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let now = clock.now_unix();

        let tourist = SeparatedKeyVault::generate_new(rng.as_ref(), "888881", "t-sh2-tur").unwrap();
        state
            .upsert_member(
                tourist.nostr_pubkey_hex64(),
                &[CommunityRole::Tourist],
                &[],
                false,
                "t-sh2-tur",
            )
            .await
            .unwrap();

        let (owner_tok, owner_csrf, _) = qr_login_helper(&app, &clock, &owner, "sh2-own", ip).await;
        let (mod_tok, mod_csrf, _) = qr_login_helper(&app, &clock, &moderator, "sh2-mod", ip).await;
        let (edu_tok, _edu_csrf, _) = qr_login_helper(&app, &clock, &educator, "sh2-edu", ip).await;
        let owner_b = format!("Bearer {owner_tok}");
        let mod_b = format!("Bearer {mod_tok}");
        let edu_b = format!("Bearer {edu_tok}");

        // Seed public Townsquare events + private E2EE / board-private events that MUST remain invisible
        let neigh_post = neighbor
            .sign_nostr_event(
                now,
                1,
                vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
                "Buy fresh mangoes at the north stall".to_string(),
                "t-n-post",
            )
            .unwrap();
        let owner_post = owner
            .sign_nostr_event(
                now + 1,
                1,
                vec![vec!["-".to_string()], vec!["h".to_string(), "general".to_string()]],
                "Steward town hall recap".to_string(),
                "t-o-post",
            )
            .unwrap();
        let secret_dm = neighbor
            .sign_nostr_event(
                now + 2,
                1059,
                vec![vec!["p".to_string(), owner.nostr_pubkey_hex64().to_string()]],
                "SECRET_DM_KIND_1059_CANARY".to_string(),
                "t-dm",
            )
            .unwrap();
        let board_priv_msg = owner
            .sign_nostr_event(
                now + 3,
                9,
                vec![vec!["-".to_string()], vec!["h".to_string(), "board-private".to_string()]],
                "SECRET_BOARD_PRIVATE_CANARY".to_string(),
                "t-bp",
            )
            .unwrap();
        insert_raw_event_in_state(&state, &neigh_post, Some("general")).await;
        insert_raw_event_in_state(&state, &owner_post, Some("general")).await;
        insert_raw_event_in_state(&state, &secret_dm, None).await;
        insert_raw_event_in_state(&state, &board_priv_msg, Some("board-private")).await;

        // 1. POST /api/v1/townsquare/report-signal: Tourist -> 403, kind:1059 / board-private -> 404
        let rep_body = serde_json::json!({
            "target_event_id": neigh_post.id,
            "category": "spam"
        })
        .to_string();
        let tur_auth = sign_nip98_bearer_header(
            &tourist,
            TEST_ORIGIN,
            "POST",
            "/api/v1/townsquare/report-signal",
            Some(rep_body.as_bytes()),
            "sh2-tur-rep",
            now,
        );
        let (st_tur, _) = send_admin_req(
            &app,
            Method::POST,
            "/api/v1/townsquare/report-signal",
            Some(&tur_auth),
            None,
            None,
            None,
            &rep_body,
            ip,
        )
        .await;
        assert_eq!(st_tur, StatusCode::FORBIDDEN);

        for priv_id in [&secret_dm.id, &board_priv_msg.id] {
            let b = serde_json::json!({ "target_event_id": priv_id, "category": "spam" }).to_string();
            let a = sign_nip98_bearer_header(
                &neighbor,
                TEST_ORIGIN,
                "POST",
                "/api/v1/townsquare/report-signal",
                Some(b.as_bytes()),
                &format!("sh2-priv-{priv_id}"),
                now,
            );
            let (st, _) = send_admin_req(
                &app,
                Method::POST,
                "/api/v1/townsquare/report-signal",
                Some(&a),
                None,
                None,
                None,
                &b,
                ip,
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND, "private event must return uniform 404");
        }

        // Valid Neighbor report + duplicate dedup + second reporter (Merchant) -> 2 unique signals, 0 pubkey stored!
        for (nonce, vault, cat) in [
            ("n-rep-1", &neighbor, "spam"),
            ("n-rep-dup", &neighbor, "harassment"),
            ("m-rep-1", &merchant, "scam"),
        ] {
            let b = serde_json::json!({ "target_event_id": neigh_post.id, "category": cat }).to_string();
            let a = sign_nip98_bearer_header(
                vault,
                TEST_ORIGIN,
                "POST",
                "/api/v1/townsquare/report-signal",
                Some(b.as_bytes()),
                nonce,
                now,
            );
            let (st, j) = send_admin_req(
                &app,
                Method::POST,
                "/api/v1/townsquare/report-signal",
                Some(&a),
                None,
                None,
                None,
                &b,
                ip,
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            assert_eq!(j["status"], "recorded");
        }
        let stored_rows = state
            .pool
            .fetch_all(
                "SELECT signal_id, reporter_dedup_hash, category FROM townsquare_report_signals",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(stored_rows.len(), 2, "duplicate report from same member must dedup to 1 row");
        for row in &stored_rows {
            let sid = row.try_get_string("signal_id").unwrap();
            let dedup = row.try_get_string("reporter_dedup_hash").unwrap();
            assert!(sid.starts_with("rsg_") && sid.len() == 28);
            assert_ne!(dedup, neighbor.nostr_pubkey_hex64());
            assert_ne!(dedup, merchant.nostr_pubkey_hex64());
        }

        // Volatile RAM rate limit (`<= 10/24h`): Neighbor already used 2 -> 8 more succeed, 11th returns 429!
        for i in 0..9 {
            let b = serde_json::json!({ "target_event_id": owner_post.id, "category": "off_topic" }).to_string();
            let a = sign_nip98_bearer_header(
                &neighbor,
                TEST_ORIGIN,
                "POST",
                "/api/v1/townsquare/report-signal",
                Some(b.as_bytes()),
                &format!("n-rl-{i}"),
                now,
            );
            let (st, _) = send_admin_req(
                &app,
                Method::POST,
                "/api/v1/townsquare/report-signal",
                Some(&a),
                None,
                None,
                None,
                &b,
                ip,
            )
            .await;
            if i < 8 {
                assert_eq!(st, StatusCode::CREATED, "report #{i} within 10/24h cap must succeed");
            } else {
                assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "11th report in 24h MUST return 429");
            }
        }

        // 2. GET /api/v1/admin/townsquare: Educator -> 403; Moderator & Owner -> 200; ZERO kind:1059/#board-private
        let (st_edu, _) = send_admin_req(
            &app,
            Method::GET,
            "/api/v1/admin/townsquare",
            Some(&edu_b),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_edu, StatusCode::FORBIDDEN);

        let (st_ts, j_ts) = send_admin_req(
            &app,
            Method::GET,
            "/api/v1/admin/townsquare",
            Some(&mod_b),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_ts, StatusCode::OK);
        let ts_raw = j_ts.to_string();
        assert!(!ts_raw.contains("SECRET_DM_KIND_1059_CANARY"));
        assert!(!ts_raw.contains("SECRET_BOARD_PRIVATE_CANARY"));
        let rep_entry = j_ts["reported_posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["event_id"] == neigh_post.id)
            .unwrap();
        assert_eq!(rep_entry["report_count"], 2);

        // 3. Moderator CANNOT remove Owner-authored post (`403`) or private events (`403`), CAN remove Neighbor post!
        let (st_mod_own, _) = send_admin_req(
            &app,
            Method::POST,
            &format!("/api/v1/admin/townsquare/posts/{}/remove", owner_post.id),
            Some(&mod_b),
            Some(&mod_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "reason": "Unauthorized attempt" }).to_string(),
            ip,
        )
        .await;
        assert_eq!(st_mod_own, StatusCode::FORBIDDEN, "Moderator MUST NOT remove Owner-authored post");

        let (st_mod_dm, _) = send_admin_req(
            &app,
            Method::POST,
            &format!("/api/v1/admin/townsquare/posts/{}/remove", secret_dm.id),
            Some(&mod_b),
            Some(&mod_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "reason": "Try dm" }).to_string(),
            ip,
        )
        .await;
        assert_eq!(st_mod_dm, StatusCode::FORBIDDEN);

        let (st_rm, j_rm) = send_admin_req(
            &app,
            Method::POST,
            &format!("/api/v1/admin/townsquare/posts/{}/remove", neigh_post.id),
            Some(&mod_b),
            Some(&mod_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "reason": "Confirmed spam" }).to_string(),
            ip,
        )
        .await;
        assert_eq!(st_rm, StatusCode::OK, "Moderator removing neighbor post failed: {j_rm}");
        assert_eq!(j_rm["removed"], true);
        assert_eq!(j_rm["resolved_signals"], 2);
        assert!(
            crate::tombstone_ledger::is_tombstoned(
                &state.pool,
                crate::tombstone_ledger::TombstoneArtifactType::Event,
                &neigh_post.id,
                "t-check-tomb"
            )
            .await
            .unwrap()
        );

        // 4. Dismiss report on owner_post
        let (st_dis, j_dis) = send_admin_req(
            &app,
            Method::POST,
            &format!("/api/v1/admin/townsquare/reports/{}/dismiss", owner_post.id),
            Some(&mod_b),
            Some(&mod_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "reason": "False report" }).to_string(),
            ip,
        )
        .await;
        assert_eq!(st_dis, StatusCode::OK);
        assert_eq!(j_dis["dismissed_signals"], 1);

        // 5. Official Announcements Publish (NIP-07) + Pins (`<= 2`) + Unpin-on-remove
        let mut ann_ids = Vec::new();
        for idx in 0..3 {
            let ann_ev = owner
                .sign_nostr_event(
                    now + 10 + idx,
                    1,
                    vec![
                        vec!["-".to_string()],
                        vec!["h".to_string(), "announcements".to_string()],
                        vec!["t".to_string(), "announcement".to_string()],
                    ],
                    format!("Official community announcement #{idx}"),
                    &format!("t-ann-{idx}"),
                )
                .unwrap();
            let pub_body = serde_json::json!({ "event": ann_ev, "pin": true }).to_string();
            let pub_auth = sign_nip98_bearer_header(
                &owner,
                TEST_ORIGIN,
                "POST",
                "/api/v1/admin/townsquare/announcements/publish",
                Some(pub_body.as_bytes()),
                &format!("sh2-ann-{idx}"),
                now,
            );
            let (st_p, j_p) = send_admin_req(
                &app,
                Method::POST,
                "/api/v1/admin/townsquare/announcements/publish",
                Some(&pub_auth),
                None,
                Some(TEST_ORIGIN),
                Some("same-origin"),
                &pub_body,
                ip,
            )
            .await;
            assert_eq!(st_p, StatusCode::OK, "announcement publish #{idx} failed: {j_p}");
            assert_eq!(j_p["pinned"], true);
            ann_ids.push(j_p["event_id"].as_str().unwrap().to_string());
        }
        // Only newest 2 remain pinned!
        assert_eq!(
            state.effective_community_profile_snapshot().pinned_announcement_ids,
            vec![ann_ids[2].clone(), ann_ids[1].clone()]
        );

        // PUT /pins rejects >2 IDs and non-announcement IDs (`400`), accepts 2 valid announcement IDs
        let (st_pin_3, _) = send_admin_req(
            &app,
            Method::PUT,
            "/api/v1/admin/townsquare/announcements/pins",
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "event_ids": ann_ids }).to_string(),
            ip,
        )
        .await;
        assert_eq!(st_pin_3, StatusCode::BAD_REQUEST);

        let (st_pin_bad, _) = send_admin_req(
            &app,
            Method::PUT,
            "/api/v1/admin/townsquare/announcements/pins",
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "event_ids": [owner_post.id] }).to_string(),
            ip,
        )
        .await;
        assert_eq!(st_pin_bad, StatusCode::BAD_REQUEST);

        let (st_pin_ok, j_pin_ok) = send_admin_req(
            &app,
            Method::PUT,
            "/api/v1/admin/townsquare/announcements/pins",
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "event_ids": [ann_ids[0], ann_ids[2]] }).to_string(),
            ip,
        )
        .await;
        assert_eq!(st_pin_ok, StatusCode::OK);
        assert_eq!(j_pin_ok["pinned_announcement_ids"], serde_json::json!([ann_ids[0], ann_ids[2]]));

        // Removing pinned announcement ann_ids[0] automatically unpins it!
        let (st_rm_ann, _) = send_admin_req(
            &app,
            Method::POST,
            &format!("/api/v1/admin/townsquare/posts/{}/remove", ann_ids[0]),
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "reason": "Superseded notice" }).to_string(),
            ip,
        )
        .await;
        assert_eq!(st_rm_ann, StatusCode::OK);
        assert_eq!(
            state.effective_community_profile_snapshot().pinned_announcement_ids,
            vec![ann_ids[2].clone()]
        );

        verify_full_audit_chain_in_state(&state).await;
    }

    #[tokio::test]
    async fn sprint_h_tab3_nip29_chats_e2ee_wall_seq_asc_archive_restore_and_governance_phone_sign_queue() {
        let (state, app, clock, _rng, _tiles, owner, board, moderator, educator, _merchant, neighbor, _banned) =
            build_sprint_e_harness(serde_json::json!({ "elements": [] })).await;
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let now = clock.now_unix();

        let (owner_tok, owner_csrf, _) = qr_login_helper(&app, &clock, &owner, "sh3-own", ip).await;
        let (board_tok, board_csrf, _) = qr_login_helper(&app, &clock, &board, "sh3-ba", ip).await;
        let (mod_tok, mod_csrf, _) = qr_login_helper(&app, &clock, &moderator, "sh3-mod", ip).await;
        let (edu_tok, edu_csrf, _) = qr_login_helper(&app, &clock, &educator, "sh3-edu", ip).await;
        let owner_b = format!("Bearer {owner_tok}");
        let board_b = format!("Bearer {board_tok}");
        let mod_b = format!("Bearer {mod_tok}");
        let edu_b = format!("Bearer {edu_tok}");

        // Seed E2EE DM (kind:1059) and #board-private (kind:9) with unmistakable canaries
        let dm_ev = neighbor
            .sign_nostr_event(
                now,
                1059,
                vec![vec!["p".to_string(), owner.nostr_pubkey_hex64().to_string()]],
                "SECRET_E2EE_DM_CANARY_H3".to_string(),
                "t-h3-dm",
            )
            .unwrap();
        let bp_ev = owner
            .sign_nostr_event(
                now + 1,
                9,
                vec![vec!["-".to_string()], vec!["h".to_string(), "board-private".to_string()]],
                "SECRET_BOARD_PRIVATE_CANARY_H3".to_string(),
                "t-h3-bp",
            )
            .unwrap();
        insert_raw_event_in_state(&state, &dm_ev, None).await;
        insert_raw_event_in_state(&state, &bp_ev, Some("board-private")).await;

        // 1. Strict E2EE Privacy Wall on /api/v1/admin/chats*
        assert_eq!(
            send_admin_req(&app, Method::GET, "/api/v1/admin/chats", Some(&edu_b), None, None, None, "", ip)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        let (st_ch0, j_ch0) = send_admin_req(
            &app,
            Method::GET,
            "/api/v1/admin/chats",
            Some(&mod_b),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_ch0, StatusCode::OK);
        let ch0_raw = j_ch0.to_string();
        assert!(!ch0_raw.contains("SECRET_E2EE_DM_CANARY_H3"));
        assert!(!ch0_raw.contains("SECRET_BOARD_PRIVATE_CANARY_H3"));
        assert!(
            !j_ch0["official_channels"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["slug"] == "board-private"),
            "#board-private must NEVER be exposed on /api/v1/admin/chats"
        );
        for forbidden_slug in ["board-private", "program-mothers", "merchants", "general"] {
            let (st_f, _) = send_admin_req(
                &app,
                Method::GET,
                &format!("/api/v1/admin/chats/groups/{forbidden_slug}/messages"),
                Some(&owner_b),
                None,
                None,
                None,
                "",
                ip,
            )
            .await;
            assert_eq!(st_f, StatusCode::FORBIDDEN, "GET messages for {forbidden_slug} MUST be 403");
        }
        for forbidden_ev in [&dm_ev.id, &bp_ev.id] {
            let (st_rm, _) = send_admin_req(
                &app,
                Method::POST,
                &format!("/api/v1/admin/chats/messages/{forbidden_ev}/remove"),
                Some(&owner_b),
                Some(&owner_csrf),
                Some(TEST_ORIGIN),
                Some("same-origin"),
                &serde_json::json!({ "reason": "Try remove" }).to_string(),
                ip,
            )
            .await;
            assert_eq!(st_rm, StatusCode::FORBIDDEN, "removing kind:1059 or #board-private MUST be 403");
        }

        // 2. Publish official NIP-29 group via POST /api/v1/admin/chats/groups/publish
        let group_slug = "group-farmers";
        let grp_ev = owner
            .sign_nostr_event(
                now + 5,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("kijiji/group/{group_slug}")],
                ],
                serde_json::json!({
                    "slug": group_slug,
                    "name": "Farmers Circle",
                    "description": "Local harvest coordination",
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-h3-grp",
            )
            .unwrap();
        let gp_body = serde_json::json!({ "event": grp_ev }).to_string();
        let gp_auth = sign_nip98_bearer_header(
            &owner,
            TEST_ORIGIN,
            "POST",
            "/api/v1/admin/chats/groups/publish",
            Some(gp_body.as_bytes()),
            "sh3-grp-pub",
            now,
        );
        let (st_gp, j_gp) = send_admin_req(
            &app,
            Method::POST,
            "/api/v1/admin/chats/groups/publish",
            Some(&gp_auth),
            None,
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &gp_body,
            ip,
        )
        .await;
        assert_eq!(st_gp, StatusCode::OK, "group publish failed: {j_gp}");
        assert_eq!(j_gp["slug"], group_slug);
        assert!(state
            .subscriptions
            .get_member_acl(neighbor.nostr_pubkey_hex64())
            .unwrap()
            .1
            .open_community_groups
            .contains(&group_slug.to_string()));

        // Seed Neighbor & Owner kind:9 messages inside group-farmers (with pinned Blossom imeta)
        let img_sha = "a".repeat(64);
        let img_url = format!("{TEST_MEDIA}/blossom/{img_sha}");
        let n_msg = neighbor
            .sign_nostr_event(
                now + 6,
                9,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), group_slug.to_string()],
                    vec![
                        "imeta".to_string(),
                        format!("url {img_url}"),
                        "m image/jpeg".to_string(),
                        format!("x {img_sha}"),
                    ],
                ],
                "Fresh tomatoes ready!".to_string(),
                "t-h3-nmsg",
            )
            .unwrap();
        let o_msg = owner
            .sign_nostr_event(
                now + 7,
                9,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), group_slug.to_string()],
                ],
                "Welcome everyone!".to_string(),
                "t-h3-omsg",
            )
            .unwrap();
        insert_raw_event_in_state(&state, &n_msg, Some(group_slug)).await;
        insert_raw_event_in_state(&state, &o_msg, Some(group_slug)).await;

        let (st_msgs, j_msgs) = send_admin_req(
            &app,
            Method::GET,
            &format!("/api/v1/admin/chats/groups/{group_slug}/messages"),
            Some(&mod_b),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_msgs, StatusCode::OK);
        let msgs = j_msgs["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 2);
        let n_msg_dto = msgs.iter().find(|m| m["event_id"] == n_msg.id).unwrap();
        assert_eq!(n_msg_dto["image_url"], img_url);

        // Moderator CANNOT remove Owner-authored group message -> 403; CAN remove Neighbor message -> 200
        assert_eq!(
            send_admin_req(
                &app,
                Method::POST,
                &format!("/api/v1/admin/chats/messages/{}/remove", o_msg.id),
                Some(&mod_b),
                Some(&mod_csrf),
                Some(TEST_ORIGIN),
                Some("same-origin"),
                &serde_json::json!({ "reason": "Try owner msg" }).to_string(),
                ip,
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let (st_rm_m, j_rm_m) = send_admin_req(
            &app,
            Method::POST,
            &format!("/api/v1/admin/chats/messages/{}/remove", n_msg.id),
            Some(&mod_b),
            Some(&mod_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "reason": "Off-topic ad" }).to_string(),
            ip,
        )
        .await;
        assert_eq!(st_rm_m, StatusCode::OK);
        assert_eq!(j_rm_m["removed"], true);
        assert_eq!(j_rm_m["slug"], group_slug);

        // 3. Archive (Moderator allowed) -> Restore (Moderator DENIED 403, Owner allowed) + seq ASC SEC-D-03 replay!
        let (st_arch, j_arch) = send_admin_req(
            &app,
            Method::POST,
            &format!("/api/v1/admin/chats/groups/{group_slug}/archive"),
            Some(&mod_b),
            Some(&mod_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "reason": "Temporary pause" }).to_string(),
            ip,
        )
        .await;
        assert_eq!(st_arch, StatusCode::OK);
        assert_eq!(j_arch["is_archived"], true);
        assert!(!state
            .subscriptions
            .get_member_acl(neighbor.nostr_pubkey_hex64())
            .unwrap()
            .1
            .open_community_groups
            .contains(&group_slug.to_string()));

        // Moderator DENIED `/restore` -> 403!
        assert_eq!(
            send_admin_req(
                &app,
                Method::POST,
                &format!("/api/v1/admin/chats/groups/{group_slug}/restore"),
                Some(&mod_b),
                Some(&mod_csrf),
                Some(TEST_ORIGIN),
                Some("same-origin"),
                &serde_json::json!({ "reason": "Try restore" }).to_string(),
                ip,
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // Non-steward `kind:30078` write remains BLOCKED from unarchiving a Steward-archived group!
        let bad_unarch = neighbor
            .sign_nostr_event(
                now + 20,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("kijiji/group/{group_slug}")],
                ],
                serde_json::json!({ "slug": group_slug, "access_mode": "open_community", "archived": false }).to_string(),
                "t-bad-unarch",
            )
            .unwrap();
        assert_eq!(
            state
                .validate_incoming_community_group_event_30078_pub(
                    &bad_unarch,
                    &[CommunityRole::Neighbor],
                    now + 20
                )
                .unwrap_err(),
            ErrorCode::RelayChannelAclDenied
        );

        // Owner restores -> live ACL restored AND survives full refresh replay (`seq ASC`)!
        let (st_res, j_res) = send_admin_req(
            &app,
            Method::POST,
            &format!("/api/v1/admin/chats/groups/{group_slug}/restore"),
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "reason": "Reopened for harvest" }).to_string(),
            ip,
        )
        .await;
        assert_eq!(st_res, StatusCode::OK);
        assert_eq!(j_res["is_archived"], false);
        state
            .refresh_community_groups_and_member_acls("t-h3-replay")
            .await
            .unwrap();
        assert!(state
            .subscriptions
            .get_member_acl(neighbor.nostr_pubkey_hex64())
            .unwrap()
            .1
            .open_community_groups
            .contains(&group_slug.to_string()));

        // 4. Zero-Custody Governance Phone Signing Queue (`gsq_<24lowerhex>`)
        let ann_tags = vec![
            vec!["-".to_string()],
            vec!["h".to_string(), "announcements".to_string()],
            vec!["t".to_string(), "announcement".to_string()],
        ];
        let ann_content = "Phone-signed community notice!".to_string();
        let q_ann_body = serde_json::json!({
            "kind": 1,
            "tags": ann_tags,
            "content": ann_content,
            "summary_label": "Harvest Meeting Notice",
            "pin_after_publish": true,
        })
        .to_string();

        // Moderator & Educator DENIED 403!
        for (b, csrf) in [(&mod_b, &mod_csrf), (&edu_b, &edu_csrf)] {
            assert_eq!(
                send_admin_req(
                    &app,
                    Method::POST,
                    "/api/v1/admin/governance/sign-requests",
                    Some(b),
                    Some(csrf),
                    Some(TEST_ORIGIN),
                    Some("same-origin"),
                    &q_ann_body,
                    ip,
                )
                .await
                .0,
                StatusCode::FORBIDDEN
            );
        }

        // Reject pin_after_publish=true on kind:30078 -> 400
        let grp_tags = vec![
            vec!["-".to_string()],
            vec!["d".to_string(), "kijiji/group/group-solar".to_string()],
        ];
        let grp_content = serde_json::json!({
            "slug": "group-solar",
            "name": "Solar Builders",
            "description": "Off-grid solar chat",
            "access_mode": "open_community",
            "archived": false,
        })
        .to_string();
        assert_eq!(
            send_admin_req(
                &app,
                Method::POST,
                "/api/v1/admin/governance/sign-requests",
                Some(&owner_b),
                Some(&owner_csrf),
                Some(TEST_ORIGIN),
                Some("same-origin"),
                &serde_json::json!({
                    "kind": 30078,
                    "tags": grp_tags,
                    "content": grp_content,
                    "summary_label": "Bad Pin Group",
                    "pin_after_publish": true,
                })
                .to_string(),
                ip,
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );

        // Owner queues BOTH kind:1 (pin=true) AND kind:30078 (pin=false)
        let (st_q1, j_q1) = send_admin_req(
            &app,
            Method::POST,
            "/api/v1/admin/governance/sign-requests",
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &q_ann_body,
            ip,
        )
        .await;
        assert_eq!(st_q1, StatusCode::CREATED);
        let req_id_1 = j_q1["req_id"].as_str().unwrap().to_string();
        assert!(req_id_1.starts_with("gsq_") && req_id_1.len() == 28);

        let (st_q2, j_q2) = send_admin_req(
            &app,
            Method::POST,
            "/api/v1/admin/governance/sign-requests",
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({
                "kind": 30078,
                "tags": grp_tags,
                "content": grp_content,
                "summary_label": "Solar Builders Group",
                "pin_after_publish": false,
            })
            .to_string(),
            ip,
        )
        .await;
        assert_eq!(st_q2, StatusCode::CREATED);
        let req_id_2 = j_q2["req_id"].as_str().unwrap().to_string();

        // Cross-author isolation: BoardAdmin sees 0 of Owner's pending requests & gets 403 on complete & delete!
        let (st_bp_list, j_bp_list) = send_admin_req(
            &app,
            Method::GET,
            "/api/v1/admin/governance/sign-requests/pending",
            Some(&board_b),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_bp_list, StatusCode::OK);
        assert!(j_bp_list["requests"].as_array().unwrap().is_empty());

        let board_signed = board
            .sign_nostr_event(now + 30, 1, ann_tags.clone(), ann_content.clone(), "t-ba-hijack")
            .unwrap();
        let ba_comp_body = serde_json::json!({ "signed_event": board_signed }).to_string();
        let ba_comp_path = format!("/api/v1/admin/governance/sign-requests/{req_id_1}/complete");
        let ba_comp_auth = sign_nip98_bearer_header(
            &board,
            TEST_ORIGIN,
            "POST",
            &ba_comp_path,
            Some(ba_comp_body.as_bytes()),
            "sh3-ba-comp",
            now,
        );
        assert_eq!(
            send_admin_req(
                &app,
                Method::POST,
                &ba_comp_path,
                Some(&ba_comp_auth),
                None,
                None,
                None,
                &ba_comp_body,
                ip,
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send_admin_req(
                &app,
                Method::DELETE,
                &format!("/api/v1/admin/governance/sign-requests/{req_id_1}"),
                Some(&board_b),
                Some(&board_csrf),
                Some(TEST_ORIGIN),
                Some("same-origin"),
                "",
                ip,
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // Tampered content on Owner's /complete -> 400 ADMIN_SIGN_REQUEST_TAMPERED!
        let tampered_ev = owner
            .sign_nostr_event(
                now + 31,
                1,
                ann_tags.clone(),
                "TAMPERED ANNOUNCEMENT!".to_string(),
                "t-tamper",
            )
            .unwrap();
        let tamp_body = serde_json::json!({ "signed_event": tampered_ev }).to_string();
        let tamp_auth = sign_nip98_bearer_header(
            &owner,
            TEST_ORIGIN,
            "POST",
            &ba_comp_path,
            Some(tamp_body.as_bytes()),
            "sh3-tamper",
            now,
        );
        let (st_tamp, j_tamp) = send_admin_req(
            &app,
            Method::POST,
            &ba_comp_path,
            Some(&tamp_auth),
            None,
            None,
            None,
            &tamp_body,
            ip,
        )
        .await;
        assert_eq!(st_tamp, StatusCode::BAD_REQUEST);
        assert_eq!(j_tamp["error"], "ADMIN_SIGN_REQUEST_TAMPERED");

        // Owner completes exact kind:1 announcement draft -> 200 OK + pinned!
        let exact_ann = owner
            .sign_nostr_event(now + 32, 1, ann_tags.clone(), ann_content.clone(), "t-ok-ann")
            .unwrap();
        let ok1_body = serde_json::json!({ "signed_event": exact_ann }).to_string();
        let ok1_auth = sign_nip98_bearer_header(
            &owner,
            TEST_ORIGIN,
            "POST",
            &ba_comp_path,
            Some(ok1_body.as_bytes()),
            "sh3-ok1",
            now,
        );
        let (st_ok1, j_ok1) = send_admin_req(
            &app,
            Method::POST,
            &ba_comp_path,
            Some(&ok1_auth),
            None,
            None,
            None,
            &ok1_body,
            ip,
        )
        .await;
        assert_eq!(st_ok1, StatusCode::OK, "complete kind:1 failed: {j_ok1}");
        assert_eq!(j_ok1["status"], "completed");
        assert_eq!(j_ok1["event_id"], exact_ann.id);
        assert!(state
            .effective_community_profile_snapshot()
            .pinned_announcement_ids
            .contains(&exact_ann.id));

        // Owner completes exact kind:30078 group draft (`group-solar`) -> 200 OK + live ACL refreshed!
        let exact_grp = owner
            .sign_nostr_event(now + 33, 30078, grp_tags.clone(), grp_content.clone(), "t-ok-grp")
            .unwrap();
        let ok2_path = format!("/api/v1/admin/governance/sign-requests/{req_id_2}/complete");
        let ok2_body = serde_json::json!({ "signed_event": exact_grp }).to_string();
        let ok2_auth = sign_nip98_bearer_header(
            &owner,
            TEST_ORIGIN,
            "POST",
            &ok2_path,
            Some(ok2_body.as_bytes()),
            "sh3-ok2",
            now,
        );
        let (st_ok2, j_ok2) = send_admin_req(
            &app,
            Method::POST,
            &ok2_path,
            Some(&ok2_auth),
            None,
            None,
            None,
            &ok2_body,
            ip,
        )
        .await;
        assert_eq!(st_ok2, StatusCode::OK, "complete kind:30078 failed: {j_ok2}");
        assert_eq!(j_ok2["target_slug"], "group-solar");
        assert!(state
            .subscriptions
            .get_member_acl(neighbor.nostr_pubkey_hex64())
            .unwrap()
            .1
            .open_community_groups
            .contains(&"group-solar".to_string()));

        // Expiry (600s TTL -> 410 Gone)
        let (st_q3, j_q3) = send_admin_req(
            &app,
            Method::POST,
            "/api/v1/admin/governance/sign-requests",
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &q_ann_body,
            ip,
        )
        .await;
        assert_eq!(st_q3, StatusCode::CREATED);
        let req_id_3 = j_q3["req_id"].as_str().unwrap().to_string();
        clock.advance_seconds(601);
        let exp_now = clock.now_unix();
        let exp_ev = owner
            .sign_nostr_event(exp_now, 1, ann_tags, ann_content, "t-exp-ann")
            .unwrap();
        let exp_path = format!("/api/v1/admin/governance/sign-requests/{req_id_3}/complete");
        let exp_body = serde_json::json!({ "signed_event": exp_ev }).to_string();
        let exp_auth = sign_nip98_bearer_header(
            &owner,
            TEST_ORIGIN,
            "POST",
            &exp_path,
            Some(exp_body.as_bytes()),
            "sh3-exp",
            exp_now,
        );
        let (st_exp, j_exp) = send_admin_req(
            &app,
            Method::POST,
            &exp_path,
            Some(&exp_auth),
            None,
            None,
            None,
            &exp_body,
            ip,
        )
        .await;
        assert_eq!(st_exp, StatusCode::GONE, "expired governance sign request MUST return 410: {j_exp}");

        // Sovereign Exit exports community_profile_config and excludes transient report signals & sign requests
        let bundle = crate::sovereign_export::export_community_bundle(
            &state.pool,
            &state.config.community_slug,
            TEST_WSS,
            &owner,
            exp_now,
            "t-sh3-export",
        )
        .await
        .unwrap();
        assert!(bundle.payload.community_profile_config.is_some());
        let bundle_json = serde_json::to_string(&bundle).unwrap();
        assert!(!bundle_json.contains(&req_id_1));
        assert!(!bundle_json.contains(&req_id_2));

        verify_full_audit_chain_in_state(&state).await;
    }

    #[tokio::test]
    async fn sprint_h_round2_remediation_b3_m1_m2_m3_sec_h02_h03_h04_h05() {
        use crate::sovereign_export::{
            export_community_bundle, import_community_bundle_into_fresh_db,
            ExportedCommunityProfileConfig, SovereignExportBundle,
        };
        use core_protocol_engine::moderation_and_blossom::sha256_hex as blob_sha256;

        let (
            state,
            app,
            clock,
            _rng,
            _tiles,
            owner,
            _board,
            _moderator,
            _educator,
            _merchant,
            neighbor,
            _banned,
        ) = build_sprint_e_harness(serde_json::json!({ "elements": [] })).await;
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let (owner_tok, owner_csrf, _) = qr_login_helper(&app, &clock, &owner, "sh-r2-own", ip).await;
        let owner_b = format!("Bearer {owner_tok}");

        // 1. CR-SH-B3 (Relay half): `default_currency: "SATS"` propagates into BOTH top-level NIP-11
        //    AND `circular_economy_profile.directory_card.local_currency`!
        let sample_sha = "a".repeat(64);
        let pinned_media_url = format!("{TEST_MEDIA}/blossom/{sample_sha}");
        let sats_profile = serde_json::json!({
            "display_name": "Kimbo Sats Village",
            "description": "Circular Bitcoin community using sats.",
            "welcome_message": "Karibu Kimbo!",
            "contact": "stewards@kimbo.example",
            "default_language": "sw",
            "default_currency": "SATS",
            "tourist_can_post_general": false,
            "market_categories": ["Solar & Energy", "Fresh Produce"],
            "avatar_image_url": pinned_media_url,
            "banner_image_url": pinned_media_url,
        });
        let (st_prof, j_prof) = send_admin_req(
            &app,
            Method::PUT,
            "/api/v1/admin/profile",
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &sats_profile.to_string(),
            ip,
        )
        .await;
        assert_eq!(st_prof, StatusCode::OK, "PUT /profile with SATS failed: {j_prof}");
        let nip11_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/")
                    .header(header::ACCEPT, "application/nostr+json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(nip11_resp.status(), StatusCode::OK);
        let nip11_val: Value =
            serde_json::from_slice(&nip11_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(nip11_val["default_currency"], "SATS");
        assert_eq!(
            nip11_val["circular_economy_profile"]["directory_card"]["local_currency"],
            "SATS"
        );

        // 2. CR-SH-M1 (Relay half): Official group description enforces <= 280 Unicode chars AND single-line!
        let now = clock.now_unix();
        for (label, bad_desc) in [
            ("281-chars", "a".repeat(281)),
            ("newline", "Line one\nLine two".to_string()),
            ("carriage-return", "Line one\rLine two".to_string()),
        ] {
            let bad_content = serde_json::json!({
                "name": "Clean Name",
                "description": bad_desc,
                "access_mode": "open_community",
                "archived": false,
            })
            .to_string();
            let bad_ev = owner
                .sign_nostr_event(
                    now,
                    30078,
                    vec![
                        vec!["-".to_string()],
                        vec!["d".to_string(), "kijiji/group/group-desc-bad".to_string()],
                    ],
                    bad_content,
                    "t-r2-desc-bad",
                )
                .unwrap();
            let (st_bad, j_bad) = send_admin_req(
                &app,
                Method::POST,
                "/api/v1/admin/chats/groups/publish",
                Some(&owner_b),
                Some(&owner_csrf),
                Some(TEST_ORIGIN),
                Some("same-origin"),
                &serde_json::json!({ "event": bad_ev }).to_string(),
                ip,
            )
            .await;
            assert_eq!(
                st_bad,
                StatusCode::BAD_REQUEST,
                "group publish MUST reject {label} description: {j_bad}"
            );
            assert_eq!(j_bad["error"], "ADMIN_CHAT_GROUP_INVALID_DESCRIPTION");
        }
        let ok_280_content = serde_json::json!({
            "name": "Boundary Group",
            "description": "b".repeat(280),
            "access_mode": "open_community",
            "archived": false,
        })
        .to_string();
        let ok_280_ev = owner
            .sign_nostr_event(
                now,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "kijiji/group/group-desc-ok".to_string()],
                ],
                ok_280_content,
                "t-r2-desc-ok",
            )
            .unwrap();
        let (st_ok_desc, j_ok_desc) = send_admin_req(
            &app,
            Method::POST,
            "/api/v1/admin/chats/groups/publish",
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "event": ok_280_ev }).to_string(),
            ip,
        )
        .await;
        assert_eq!(
            st_ok_desc,
            StatusCode::OK,
            "280-char single-line description MUST succeed: {j_ok_desc}"
        );

        // 3. CR-SH-M2 / SEC-H-04: Governance phone-signing JSON endpoints strictly cap body at 16 KiB!
        assert_eq!(GOVERNANCE_ADMIN_MAX_BODY_BYTES, 16 * 1024);
        let oversized_gov_body = vec![b'x'; GOVERNANCE_ADMIN_MAX_BODY_BYTES + 1];
        let r_big_gov = send_admin_binary_req(
            &app,
            Method::POST,
            "/api/v1/admin/governance/sign-requests",
            Some("application/json"),
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            oversized_gov_body,
            ip,
        )
        .await;
        assert_eq!(
            r_big_gov.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "governance sign-requests MUST enforce 16 KiB body cap"
        );

        // 4. SEC-H-05: POST /api/v1/townsquare/report-signal rejects any non-empty query string (`400`)!
        let rep_body = serde_json::json!({
            "target_event_id": "c".repeat(64),
            "category": "spam"
        })
        .to_string();
        let (st_q_rep, j_q_rep) = send_admin_req(
            &app,
            Method::POST,
            "/api/v1/townsquare/report-signal?unexpected=1",
            None,
            None,
            None,
            None,
            &rep_body,
            ip,
        )
        .await;
        assert_eq!(st_q_rep, StatusCode::BAD_REQUEST);
        assert_eq!(j_q_rep["error"], "ADMIN_QUERY_PARAMS_FORBIDDEN");

        // 5. CR-SH-M3 / SEC-H-02: Steward archives -> Steward restores at T1 -> Creator self-archives
        //    at T2 > T1 -> re-hydration preserves `archived == true` (NO resurrection!)
        let neighbor_pk = neighbor.nostr_pubkey_hex64();
        let creator_tag = hex::encode(
            &Sha256::digest(format!("kijiji:group-owner:v1:{neighbor_pk}").as_bytes())[..10],
        );
        let creator_slug_owned = format!("group-harvest-{creator_tag}");
        let creator_slug = creator_slug_owned.as_str();
        let creator_d = format!("kijiji/group/{creator_slug}/{neighbor_pk}");
        let creator_create_ev = neighbor
            .sign_nostr_event(
                now,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), creator_d.clone()],
                ],
                serde_json::json!({
                    "name": "Harvest Crew",
                    "description": "Seasonal harvest coordination",
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-r2-cr-create",
            )
            .unwrap();
        let create_tags_json = serde_json::to_string(&creator_create_ev.tags).unwrap();
        state
            .pool
            .execute(
                "INSERT INTO nostr_events \
                 (id, pubkey, created_at, kind, tags_json, content, sig, expiration_unix, channel_scope) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL)",
                &[
                    BindParam::Text(&creator_create_ev.id),
                    BindParam::Text(&creator_create_ev.pubkey),
                    BindParam::I64(creator_create_ev.created_at),
                    BindParam::I32(i32::from(creator_create_ev.kind)),
                    BindParam::Text(&create_tags_json),
                    BindParam::Text(&creator_create_ev.content),
                    BindParam::Text(&creator_create_ev.sig),
                ],
            )
            .await
            .unwrap();
        let is_group_archived = |slug: &str| {
            state
                .community_nip29_groups_snapshot()
                .into_iter()
                .find(|g| g.slug == slug)
                .unwrap()
                .is_archived
        };
        state
            .refresh_community_groups_and_member_acls("t-r2-hydrate-0")
            .await
            .unwrap();
        assert!(!is_group_archived(creator_slug));

        // Steward archives at T0 = now + 5
        clock.advance_seconds(5);
        let (st_arch, _) = send_admin_req(
            &app,
            Method::POST,
            &format!("/api/v1/admin/chats/groups/{creator_slug}/archive"),
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "reason": "temporary review" }).to_string(),
            ip,
        )
        .await;
        assert_eq!(st_arch, StatusCode::OK);
        assert!(is_group_archived(creator_slug));

        // Steward restores at T1 = now + 10
        clock.advance_seconds(5);
        let (st_rest, _) = send_admin_req(
            &app,
            Method::POST,
            &format!("/api/v1/admin/chats/groups/{creator_slug}/restore"),
            Some(&owner_b),
            Some(&owner_csrf),
            Some(TEST_ORIGIN),
            Some("same-origin"),
            &serde_json::json!({ "reason": "review complete" }).to_string(),
            ip,
        )
        .await;
        assert_eq!(st_rest, StatusCode::OK);
        assert!(!is_group_archived(creator_slug));

        // Creator self-archives at T2 = now + 20 (> T1)
        clock.advance_seconds(10);
        let t2 = clock.now_unix();
        let creator_archive_ev = neighbor
            .sign_nostr_event(
                t2,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), creator_d.clone()],
                ],
                serde_json::json!({
                    "name": "Harvest Crew",
                    "description": "Season finished",
                    "access_mode": "open_community",
                    "archived": true,
                })
                .to_string(),
                "t-r2-cr-arch",
            )
            .unwrap();
        assert!(
            state
                .validate_incoming_community_group_event_30078_pub(
                    &creator_archive_ev,
                    &[CommunityRole::Neighbor],
                    t2,
                )
                .is_ok(),
            "creator MUST be permitted to self-archive restored group at T2 > T1"
        );
        let arch_tags_json = serde_json::to_string(&creator_archive_ev.tags).unwrap();
        state
            .pool
            .execute(
                "INSERT INTO nostr_events \
                 (id, pubkey, created_at, kind, tags_json, content, sig, expiration_unix, channel_scope) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL)",
                &[
                    BindParam::Text(&creator_archive_ev.id),
                    BindParam::Text(&creator_archive_ev.pubkey),
                    BindParam::I64(creator_archive_ev.created_at),
                    BindParam::I32(i32::from(creator_archive_ev.kind)),
                    BindParam::Text(&arch_tags_json),
                    BindParam::Text(&creator_archive_ev.content),
                    BindParam::Text(&creator_archive_ev.sig),
                ],
            )
            .await
            .unwrap();

        // Simulate restart / re-hydration: older Steward restore at T1 MUST NOT resurrect T2 self-archive!
        state
            .refresh_community_groups_and_member_acls("t-r2-hydrate-after-self-arch")
            .await
            .unwrap();
        assert!(
            is_group_archived(creator_slug),
            "CR-SH-M3 / SEC-H-02: re-hydration MUST preserve creator self-archive at T2 > T1!"
        );

        // 6. SEC-H-03: Sovereign Import runs full defense-in-depth validation on community_profile_config!
        let export_ts = clock.now_unix();
        let valid_bundle = export_community_bundle(
            &state.pool,
            &state.config.community_slug,
            TEST_WSS,
            &owner,
            export_ts,
            "t-r2-exp",
        )
        .await
        .unwrap();
        let fresh_ok = crate::db::RelayDbPool::Sqlite(
            init_sqlite_pool("sqlite::memory:").await.unwrap(),
        );
        import_community_bundle_into_fresh_db(
            &fresh_ok,
            &valid_bundle,
            owner.nostr_pubkey_hex64(),
            "t-r2-imp-ok",
        )
        .await
        .expect("clean community_profile_config bundle MUST import cleanly");
        let imported_row = fresh_ok
            .fetch_optional(
                "SELECT display_name, default_currency, avatar_image_url FROM community_profile_config WHERE id = 1",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            imported_row.try_get_string("display_name").unwrap(),
            "Kimbo Sats Village"
        );
        assert_eq!(
            imported_row.try_get_string("default_currency").unwrap(),
            "SATS"
        );
        assert_eq!(
            imported_row
                .try_get_opt_string("avatar_image_url")
                .unwrap()
                .as_deref(),
            Some(pinned_media_url.as_str())
        );

        // Helper to re-sign a mutated bundle payload with Owner's real key (testing defense-in-depth beyond sig!)
        let resign_with_profile = |mut_fn: &dyn Fn(&mut ExportedCommunityProfileConfig)| -> SovereignExportBundle {
            let mut b = valid_bundle.clone();
            mut_fn(b.payload.community_profile_config.as_mut().unwrap());
            let hash = blob_sha256(&serde_json::to_vec(&b.payload).unwrap());
            b.manifest_sha256 = hash.clone();
            b.manifest_event = owner
                .sign_nostr_event(
                    export_ts,
                    30078,
                    vec![
                        vec!["d".to_string(), format!("sovereign-export:{}", b.payload.community_slug)],
                        vec!["manifest_sha256".to_string(), hash],
                    ],
                    "sovereign-exit-manifest-v1".to_string(),
                    "t-r2-resign",
                )
                .unwrap();
            b
        };

        type ProfileMutator = fn(&mut ExportedCommunityProfileConfig);
        let bad_cases: &[(&str, ProfileMutator)] = &[
            ("gps-in-description", |p| {
                p.description = "Meet at -1.2921, 36.8219".to_string();
            }),
            ("html-in-display-name", |p| {
                p.display_name = "<script>alert(1)</script>".to_string();
            }),
            ("bidi-in-contact", |p| {
                p.contact = "steward\u{202E}@kimbo.example".to_string();
            }),
            ("invalid-bcp47-lang", |p| {
                p.default_language = "en--bad".to_string();
            }),
            ("lowercase-currency", |p| {
                p.default_currency = "sats".to_string();
            }),
            ("reserved-market-category", |p| {
                p.market_categories_json = serde_json::to_string(&vec!["Verified Shops"]).unwrap();
            }),
            ("http-avatar-url", |p| {
                p.avatar_image_url =
                    Some(format!("http://media.kijiji-e1.example/blossom/{}", "a".repeat(64)));
            }),
            ("relay-host-colliding-avatar-url", |p| {
                p.avatar_image_url = Some(format!("{TEST_ORIGIN}/blossom/{}", "a".repeat(64)));
            }),
            ("non-blossom-path-banner-url", |p| {
                p.banner_image_url = Some(format!("{TEST_MEDIA}/evil.svg"));
            }),
            ("mismatched-avatar-banner-hosts", |p| {
                p.banner_image_url = Some(format!(
                    "https://other-media.kijiji-e1.example/blossom/{}",
                    "a".repeat(64)
                ));
            }),
        ];

        for (label, mutator) in bad_cases {
            let bad_bundle = resign_with_profile(mutator);
            let fresh_bad = init_sqlite_pool("sqlite::memory:").await.unwrap();
            let err = import_community_bundle_into_fresh_db(
                &fresh_bad,
                &bad_bundle,
                owner.nostr_pubkey_hex64(),
                "t-r2-imp-bad",
            )
            .await
            .expect_err(&format!("SEC-H-03 MUST reject {label}"));
            assert_eq!(
                err.code,
                ErrorCode::ExportBundleIntegrityFailed,
                "unexpected error code for {label}"
            );
        }

        verify_full_audit_chain_in_state(&state).await;
    }

    async fn seed_test_kind0_row(
        state: &RelayAppState,
        id: &str,
        pubkey: &str,
        created_at: i64,
        content: &str,
        expiration_unix: Option<i64>,
    ) {
        state
            .pool
            .execute(
                "INSERT INTO nostr_events \
                 (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, 0, '[]', ?4, ?5, NULL, ?6)",
                &[
                    BindParam::Text(id),
                    BindParam::Text(pubkey),
                    BindParam::I64(created_at),
                    BindParam::Text(content),
                    BindParam::Text(&"00".repeat(64)),
                    BindParam::OptI64(expiration_unix),
                ],
            )
            .await
            .unwrap();
    }

    async fn seed_test_handle_row(
        state: &RelayAppState,
        handle: &str,
        pubkey: &str,
        slot: &str,
        status: &str,
        now: i64,
    ) {
        let skel = core_protocol_engine::handles_and_profiles::handle_skeleton(handle);
        let conf = core_protocol_engine::handles_and_profiles::confusable_skeleton(handle);
        state
            .pool
            .execute(
                "INSERT INTO community_handles \
                 (handle_normalized, handle_skeleton, confusable_skeleton, pubkey_hex64, \
                  profile_slot, status, lnurl_domain, created_at_unix, updated_at_unix) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'kijiji-e1.example', ?7, ?7)",
                &[
                    BindParam::Text(handle),
                    BindParam::Text(&skel),
                    BindParam::Text(&conf),
                    BindParam::Text(pubkey),
                    BindParam::Text(slot),
                    BindParam::Text(status),
                    BindParam::I64(now),
                ],
            )
            .await
            .unwrap();
    }

    async fn seed_test_blossom_blob(
        state: &RelayAppState,
        sha256: &str,
        storage_class: &str,
        mime: &str,
        scan_status: &str,
        uploader_pubkey: Option<&str>,
        payload: &[u8],
    ) {
        let now = state.clock.now_unix();
        let uploader = if storage_class == "B-2" {
            None
        } else {
            uploader_pubkey
        };
        state
            .pool
            .execute(
                "INSERT INTO blossom_blobs \
                 (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, \
                  scan_status, created_at_unix, payload) \
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8)",
                &[
                    BindParam::Text(sha256),
                    BindParam::Text(storage_class),
                    BindParam::Text(mime),
                    BindParam::I64(payload.len() as i64),
                    BindParam::OptText(uploader),
                    BindParam::Text(scan_status),
                    BindParam::I64(now),
                    BindParam::Bytes(payload),
                ],
            )
            .await
            .unwrap();
    }

    fn assert_avatar_200_security_headers(resp: &axum::response::Response, expected_mime: &str) {
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some(expected_mime),
            "Content-Type MUST match magic-byte MIME"
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get("cross-origin-resource-policy")
                .and_then(|v| v.to_str().ok()),
            Some("same-origin")
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("default-src 'none'; sandbox")
        );
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_DISPOSITION)
                .and_then(|v| v.to_str().ok()),
            Some("inline")
        );
    }

    #[tokio::test]
    async fn sprint_i1a_kind0_sanitization_url_and_batch_loader_bounds() {
        let host = "media.kijiji-e1.example";
        let valid_sha = "a1".repeat(32);

        // 1. Plain-text sanitization (control, BiDi, HTML < >, whitespace collapse, Unicode scalar cap)
        assert_eq!(
            avatars::sanitize_kind0_plain_text(
                "  <b>Mama\u{202E}\u{2066}\u{200F}\x00\x07\n\tGrace</b>  ",
                64
            )
            .as_deref(),
            Some("bMama Grace/b")
        );
        assert_eq!(
            avatars::sanitize_kind0_plain_text("  <>\u{202E}\u{2069}\u{200E}\x00\x7f  ", 64),
            None
        );
        let emojis_70 = "🌺".repeat(70);
        let clamped_64 = avatars::sanitize_kind0_plain_text(&emojis_70, 64).unwrap();
        assert_eq!(clamped_64.chars().count(), 64);
        let long_nip05 = format!("{}@kijiji.example", "a".repeat(140));
        let clamped_128 = avatars::sanitize_kind0_plain_text(&long_nip05, 128).unwrap();
        assert_eq!(clamped_128.chars().count(), 128);

        // 2. Canonical pinned Blossom avatar URL extraction (strict lowercase host & path)
        assert_eq!(
            avatars::extract_pinned_blossom_avatar_sha256(
                &format!("https://{host}/blossom/{valid_sha}"),
                host
            )
            .as_deref(),
            Some(valid_sha.as_str())
        );
        for bad_url in [
            format!("https://primal.b-cdn.net/blossom/{valid_sha}"),
            format!("https://MEDIA.KIJIJI-E1.EXAMPLE/blossom/{valid_sha}"),
            format!("http://{host}/blossom/{valid_sha}"),
            format!("https://{host}:443/blossom/{valid_sha}"),
            format!("https://{host}/blossom/{valid_sha}?v=1"),
            format!("https://{host}/blossom/{valid_sha}#frag"),
            format!("https://user@{host}/blossom/{valid_sha}"),
            format!("https://{host}/blossom/../blossom/{valid_sha}"),
            format!("https://{host}/blossom/{}", "A".repeat(64)),
            format!("https://{host}/blossom/{valid_sha}.png"),
            format!("https://{host}/other/{valid_sha}"),
        ] {
            assert_eq!(
                avatars::extract_pinned_blossom_avatar_sha256(&bad_url, host),
                None,
                "invalid avatar URL MUST yield None: {bad_url}"
            );
        }

        // 3. Lenient kind:0 JSON parsing: malformed degrades safely, blank display_name falls back to name
        assert_eq!(
            avatars::parse_kind0_profile_summary("{not valid json", host),
            avatars::AdminProfileSummary::default()
        );
        assert_eq!(
            avatars::parse_kind0_profile_summary("[\"not-an-object\"]", host),
            avatars::AdminProfileSummary::default()
        );
        let fallback_summary = avatars::parse_kind0_profile_summary(
            &serde_json::json!({
                "display_name": "  <>\u{202E}  ",
                "name": "Boda\tRider",
                "nip05": "  boda\u{202E}@kijiji.example  ",
                "picture": "https://external.example/avatar.jpg"
            })
            .to_string(),
            host,
        );
        assert_eq!(fallback_summary.display_name.as_deref(), Some("Boda Rider"));
        assert_eq!(
            fallback_summary.nip05.as_deref(),
            Some("boda@kijiji.example")
        );
        assert_eq!(fallback_summary.avatar_sha256, None);

        // 4. Dual-storage batch loaders: dedup, <= 500 cap, expiration filter, created_at DESC / id ASC tie-break
        let (state, _app, clock, _rng, _tiles, owner, board, _mod, _edu, _mer, _nei, _ban) =
            build_sprint_e_harness(serde_json::json!({ "elements": [] })).await;
        let now = clock.now_unix();

        assert!(
            avatars::load_admin_profiles_for_pubkeys(&state, &[])
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            avatars::load_admin_handles_for_pubkeys(&state, &[])
                .await
                .unwrap()
                .is_empty()
        );

        let own_pk = owner.nostr_pubkey_hex64();
        let ba_pk = board.nostr_pubkey_hex64();
        // Owner: newer expired kind:0 MUST be skipped in favor of older non-expired kind:0
        seed_test_kind0_row(
            &state,
            &format!("{}01", "1".repeat(62)),
            own_pk,
            now - 50,
            &serde_json::json!({ "display_name": "Valid Owner" }).to_string(),
            None,
        )
        .await;
        seed_test_kind0_row(
            &state,
            &format!("{}02", "1".repeat(62)),
            own_pk,
            now - 10,
            &serde_json::json!({ "display_name": "Expired Owner" }).to_string(),
            Some(now - 1),
        )
        .await;
        // Board: equal created_at tie-break MUST pick lexicographically smallest id (`id ASC`)
        seed_test_kind0_row(
            &state,
            &format!("{}ff", "2".repeat(62)),
            ba_pk,
            now - 20,
            &serde_json::json!({ "display_name": "Later Tie Id" }).to_string(),
            None,
        )
        .await;
        seed_test_kind0_row(
            &state,
            &format!("{}00", "2".repeat(62)),
            ba_pk,
            now - 20,
            &serde_json::json!({ "display_name": "Smallest Tie Id" }).to_string(),
            None,
        )
        .await;

        // Seed 505 unique pubkeys (505th MUST be capped out beyond 500!)
        let mut batch_pks = vec![
            "not-a-valid-hex64".to_string(),
            own_pk.to_string(),
            own_pk.to_string(), // duplicate
            ba_pk.to_string(),
        ];
        let overflow_pk = format!("{:064x}", 9999u64);
        seed_test_kind0_row(
            &state,
            &format!("{}99", "9".repeat(62)),
            &overflow_pk,
            now - 5,
            &serde_json::json!({ "display_name": "Beyond 500 Cap" }).to_string(),
            None,
        )
        .await;
        for i in 1..=500u64 {
            batch_pks.push(format!("{i:064x}"));
        }
        batch_pks.push(overflow_pk.clone());

        let loaded_profiles = avatars::load_admin_profiles_for_pubkeys(&state, &batch_pks)
            .await
            .unwrap();
        assert_eq!(
            loaded_profiles
                .get(own_pk)
                .and_then(|p| p.display_name.as_deref()),
            Some("Valid Owner")
        );
        assert_eq!(
            loaded_profiles
                .get(ba_pk)
                .and_then(|p| p.display_name.as_deref()),
            Some("Smallest Tie Id")
        );
        assert!(
            !loaded_profiles.contains_key(&overflow_pk),
            "batch loader MUST cap unique pubkeys strictly at <= 500"
        );

        // Handles batch loader: active only (never reserved_pending_backup), personal preferred over shop
        seed_test_handle_row(&state, "owner.shop", own_pk, "shop", "active", now).await;
        seed_test_handle_row(&state, "owner.personal", own_pk, "personal", "active", now).await;
        seed_test_handle_row(
            &state,
            "board.pending",
            ba_pk,
            "personal",
            "reserved_pending_backup",
            now,
        )
        .await;
        seed_test_handle_row(&state, "board.shop", ba_pk, "shop", "active", now).await;

        let loaded_handles = avatars::load_admin_handles_for_pubkeys(
            &state,
            &[own_pk.to_string(), ba_pk.to_string()],
        )
        .await
        .unwrap();
        assert_eq!(
            loaded_handles.get(own_pk).map(String::as_str),
            Some("owner.personal")
        );
        assert_eq!(
            loaded_handles.get(ba_pk).map(String::as_str),
            Some("board.shop")
        );
    }

    #[tokio::test]
    async fn sprint_i1a_kind0_enrichment_across_all_seven_admin_endpoints() {
        let (state, app, clock, _rng, _tiles, owner, board, moderator, _educator, merchant, neighbor, _banned) =
            build_sprint_e_harness(serde_json::json!({ "elements": [] })).await;
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91));
        let now = clock.now_unix();

        let own_pk = owner.nostr_pubkey_hex64().to_string();
        let ba_pk = board.nostr_pubkey_hex64().to_string();
        let mod_pk = moderator.nostr_pubkey_hex64().to_string();
        let mer_pk = merchant.nostr_pubkey_hex64().to_string();
        let nei_pk = neighbor.nostr_pubkey_hex64().to_string();

        let own_sha = "11".repeat(32);
        let ba_sha = "22".repeat(32);
        let mer_sha = "33".repeat(32);

        // Seed kind:0 profiles & handles:
        // - Owner: full clean Blossom profile + active handle
        seed_test_kind0_row(
            &state,
            &format!("{}01", "a".repeat(62)),
            &own_pk,
            now - 100,
            &serde_json::json!({
                "display_name": "Chief Steward",
                "nip05": "chief@kijiji-e1.example",
                "picture": format!("{TEST_MEDIA}/blossom/{own_sha}")
            })
            .to_string(),
            None,
        )
        .await;
        seed_test_handle_row(&state, "chief.steward", &own_pk, "personal", "active", now).await;

        // - BoardAdmin: valid Blossom profile + handle
        seed_test_kind0_row(
            &state,
            &format!("{}02", "a".repeat(62)),
            &ba_pk,
            now - 90,
            &serde_json::json!({
                "display_name": "Board Reviewer",
                "nip05": "board@kijiji-e1.example",
                "picture": format!("{TEST_MEDIA}/blossom/{ba_sha}")
            })
            .to_string(),
            None,
        )
        .await;
        seed_test_handle_row(&state, "board.rev", &ba_pk, "personal", "active", now).await;

        // - VerifiedMerchant: HTML + BiDi in display_name/nip05 + valid Blossom picture + shop handle
        seed_test_kind0_row(
            &state,
            &format!("{}03", "a".repeat(62)),
            &mer_pk,
            now - 80,
            &serde_json::json!({
                "display_name": "<b>Mama\u{202E}Grace</b>  Shop",
                "nip05": "<mama\u{2066}@kijiji-e1.example>",
                "picture": format!("{TEST_MEDIA}/blossom/{mer_sha}")
            })
            .to_string(),
            None,
        )
        .await;
        seed_test_handle_row(&state, "mama.grace", &mer_pk, "shop", "active", now).await;

        // - Neighbor: fallback `name` + external non-Blossom `picture` (MUST project avatar_sha256: null!)
        seed_test_kind0_row(
            &state,
            &format!("{}04", "a".repeat(62)),
            &nei_pk,
            now - 70,
            &serde_json::json!({
                "name": "Neighbor Samuel",
                "nip05": "samuel@external.example",
                "picture": "https://primal.b-cdn.net/avatar/samuel.jpg"
            })
            .to_string(),
            None,
        )
        .await;
        seed_test_handle_row(&state, "samuel.n", &nei_pk, "personal", "active", now).await;

        // - Moderator: deliberately NO kind:0 and NO handle (all enrichment keys MUST still emit explicit null!)

        let (own_tok, _own_csrf, _) = qr_login_helper(&app, &clock, &owner, "i1a-own", ip).await;
        let (mod_tok, _mod_csrf, _) = qr_login_helper(&app, &clock, &moderator, "i1a-mod", ip).await;
        let own_b = format!("Bearer {own_tok}");
        let mod_b = format!("Bearer {mod_tok}");

        // --- Endpoint 1: GET /api/v1/admin/me ---
        let (st_me_own, j_me_own) =
            send_admin_req(&app, Method::GET, "/api/v1/admin/me", Some(&own_b), None, None, None, "", ip).await;
        assert_eq!(st_me_own, StatusCode::OK);
        assert_eq!(j_me_own["display_name"], "Chief Steward");
        assert_eq!(j_me_own["nip05"], "chief@kijiji-e1.example");
        assert_eq!(j_me_own["avatar_sha256"], own_sha);
        assert_eq!(j_me_own["primary_handle"], "chief.steward");

        let (st_me_mod, j_me_mod) =
            send_admin_req(&app, Method::GET, "/api/v1/admin/me", Some(&mod_b), None, None, None, "", ip).await;
        assert_eq!(st_me_mod, StatusCode::OK);
        let mod_me_obj = j_me_mod.as_object().unwrap();
        for key in ["display_name", "nip05", "avatar_sha256", "primary_handle"] {
            assert_eq!(
                mod_me_obj.get(key),
                Some(&Value::Null),
                "/admin/me MUST emit explicit null for absent {key}"
            );
        }

        // --- Endpoint 2: GET /api/v1/admin/members ---
        let (st_members, j_members) =
            send_admin_req(&app, Method::GET, "/api/v1/admin/members", Some(&own_b), None, None, None, "", ip).await;
        assert_eq!(st_members, StatusCode::OK);
        let members_arr = j_members["members"].as_array().unwrap();
        let find_member = |pk: &str| {
            members_arr
                .iter()
                .find(|m| m["pubkey_hex64"].as_str() == Some(pk))
                .unwrap()
        };
        let mer_member = find_member(&mer_pk);
        assert_eq!(mer_member["display_name"], "bMamaGrace/b Shop");
        assert_eq!(mer_member["nip05"], "mama@kijiji-e1.example");
        assert_eq!(mer_member["avatar_sha256"], mer_sha);
        assert_eq!(mer_member["primary_handle"], "mama.grace");

        let nei_member = find_member(&nei_pk);
        assert_eq!(nei_member["display_name"], "Neighbor Samuel");
        assert_eq!(nei_member["nip05"], "samuel@external.example");
        assert_eq!(
            nei_member.as_object().unwrap().get("avatar_sha256"),
            Some(&Value::Null),
            "external non-Blossom picture URL MUST project explicit avatar_sha256: null"
        );
        assert_eq!(nei_member["primary_handle"], "samuel.n");

        let mod_member_obj = find_member(&mod_pk).as_object().unwrap();
        for key in ["display_name", "nip05", "avatar_sha256", "primary_handle"] {
            assert_eq!(
                mod_member_obj.get(key),
                Some(&Value::Null),
                "/admin/members MUST emit explicit null for absent {key}"
            );
        }

        // --- Endpoint 3: GET /api/v1/admin/merchants ---
        let (st_merchants, j_merchants) =
            send_admin_req(&app, Method::GET, "/api/v1/admin/merchants", Some(&own_b), None, None, None, "", ip).await;
        assert_eq!(st_merchants, StatusCode::OK);
        let vm = j_merchants["verified_merchants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["merchant_pubkey"].as_str() == Some(mer_pk.as_str()))
            .unwrap();
        assert_eq!(vm["primary_handle"], "mama.grace");
        assert_eq!(vm["display_name"], "bMamaGrace/b Shop");
        assert_eq!(vm["nip05"], "mama@kijiji-e1.example");
        assert_eq!(vm["avatar_sha256"], mer_sha);

        // --- Endpoint 4: GET /api/v1/admin/merchants/claims ---
        state
            .pool
            .execute(
                "INSERT INTO merchant_verification_claims \
                 (claim_id, claimant_pubkey, osm_node_id, requested_shop_name, requested_category, \
                  requested_landmark, requested_lat_e5, requested_lon_e5, steward_note, status, \
                  reviewed_by_pubkey, review_reason, created_at_unix, updated_at_unix) \
                 VALUES ('mcl_000000000000000000000001', ?1, NULL, 'Samuel Bakery', 'food', \
                         'Corner Market', -129210, 3682190, 'Please verify', 'pending', \
                         NULL, '', ?2, ?2)",
                &[BindParam::Text(&nei_pk), BindParam::I64(now - 30)],
            )
            .await
            .unwrap();
        state
            .pool
            .execute(
                "INSERT INTO merchant_verification_claims \
                 (claim_id, claimant_pubkey, osm_node_id, requested_shop_name, requested_category, \
                  requested_landmark, requested_lat_e5, requested_lon_e5, steward_note, status, \
                  reviewed_by_pubkey, review_reason, created_at_unix, updated_at_unix) \
                 VALUES ('mcl_000000000000000000000002', ?1, NULL, 'Mama Grace Shop', 'groceries', \
                         'Main Road', -129200, 3682200, '', 'approved', \
                         ?2, 'Verified in person', ?3, ?4)",
                &[
                    BindParam::Text(&mer_pk),
                    BindParam::Text(&ba_pk),
                    BindParam::I64(now - 60),
                    BindParam::I64(now - 10),
                ],
            )
            .await
            .unwrap();

        let (st_claims, j_claims) = send_admin_req(
            &app,
            Method::GET,
            "/api/v1/admin/merchants/claims",
            Some(&own_b),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_claims, StatusCode::OK);
        let claims_arr = j_claims["claims"].as_array().unwrap();
        let pending_claim = claims_arr
            .iter()
            .find(|c| c["claim_id"] == "mcl_000000000000000000000001")
            .unwrap();
        assert_eq!(pending_claim["claimant_display_name"], "Neighbor Samuel");
        assert_eq!(pending_claim["claimant_nip05"], "samuel@external.example");
        assert_eq!(
            pending_claim.as_object().unwrap().get("claimant_avatar_sha256"),
            Some(&Value::Null)
        );
        for k in [
            "reviewed_by_display_name",
            "reviewed_by_handle",
            "reviewed_by_avatar_sha256",
        ] {
            assert_eq!(
                pending_claim.as_object().unwrap().get(k),
                Some(&Value::Null),
                "unreviewed pending claim MUST emit explicit null for {k}"
            );
        }

        let reviewed_claim = claims_arr
            .iter()
            .find(|c| c["claim_id"] == "mcl_000000000000000000000002")
            .unwrap();
        assert_eq!(reviewed_claim["claimant_display_name"], "bMamaGrace/b Shop");
        assert_eq!(reviewed_claim["claimant_nip05"], "mama@kijiji-e1.example");
        assert_eq!(reviewed_claim["claimant_avatar_sha256"], mer_sha);
        assert_eq!(reviewed_claim["reviewed_by_display_name"], "Board Reviewer");
        assert_eq!(reviewed_claim["reviewed_by_handle"], "board.rev");
        assert_eq!(reviewed_claim["reviewed_by_avatar_sha256"], ba_sha);

        // --- Endpoint 5: GET /api/v1/admin/townsquare ---
        let ann_id = format!("{}01", "b".repeat(62));
        let post_id = format!("{}02", "b".repeat(62));
        state
            .pool
            .execute(
                "INSERT INTO nostr_events \
                 (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, 1, '[[\"-\"],[\"h\",\"announcements\"],[\"t\",\"announcement\"]]', \
                         'Market opens Saturday', ?4, 'announcements', NULL)",
                &[
                    BindParam::Text(&ann_id),
                    BindParam::Text(&own_pk),
                    BindParam::I64(now - 25),
                    BindParam::Text(&"00".repeat(64)),
                ],
            )
            .await
            .unwrap();
        state
            .pool
            .execute(
                "INSERT INTO nostr_events \
                 (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, 1, '[[\"-\"],[\"h\",\"general\"]]', \
                         'Fresh avocados available', ?4, 'general', NULL)",
                &[
                    BindParam::Text(&post_id),
                    BindParam::Text(&mer_pk),
                    BindParam::I64(now - 20),
                    BindParam::Text(&"00".repeat(64)),
                ],
            )
            .await
            .unwrap();
        state
            .pool
            .execute(
                "INSERT INTO townsquare_report_signals \
                 (signal_id, target_event_id, category, reporter_dedup_hash, status, \
                  resolved_by_pubkey, resolved_at_unix, created_at_unix) \
                 VALUES ('rsg_000000000000000000000001', ?1, 'spam', ?2, 'pending', NULL, NULL, ?3)",
                &[
                    BindParam::Text(&post_id),
                    BindParam::Text(&"cc".repeat(32)),
                    BindParam::I64(now - 15),
                ],
            )
            .await
            .unwrap();

        let (st_ts, j_ts) = send_admin_req(
            &app,
            Method::GET,
            "/api/v1/admin/townsquare",
            Some(&own_b),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_ts, StatusCode::OK);
        let ann = j_ts["announcements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["event_id"] == ann_id)
            .unwrap();
        assert_eq!(ann["author_display_name"], "Chief Steward");
        assert_eq!(ann["author_handle"], "chief.steward");
        assert_eq!(ann["author_avatar_sha256"], own_sha);

        let rep = j_ts["reported_posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["event_id"] == post_id)
            .unwrap();
        assert_eq!(rep["author_display_name"], "bMamaGrace/b Shop");
        assert_eq!(rep["author_handle"], "mama.grace");
        assert_eq!(rep["author_avatar_sha256"], mer_sha);

        let rec = j_ts["recent_posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["event_id"] == post_id)
            .unwrap();
        assert_eq!(rec["author_display_name"], "bMamaGrace/b Shop");
        assert_eq!(rec["author_handle"], "mama.grace");
        assert_eq!(rec["author_avatar_sha256"], mer_sha);

        // --- Endpoint 6: GET /api/v1/admin/chats & GET /api/v1/admin/chats/groups/{slug}/messages ---
        let grp_slug = "group-i1a-harvest";
        let grp_ev = owner
            .sign_nostr_event(
                now - 15,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("kijiji/group/{grp_slug}")],
                ],
                serde_json::json!({
                    "slug": grp_slug,
                    "name": "Harvest Crew",
                    "description": "Weekly produce coordination",
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-i1a-grp",
            )
            .unwrap();
        let grp_tags = serde_json::to_string(&grp_ev.tags).unwrap();
        state
            .pool
            .execute(
                "INSERT INTO nostr_events \
                 (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, 30078, ?4, ?5, ?6, ?7, NULL)",
                &[
                    BindParam::Text(&grp_ev.id),
                    BindParam::Text(&grp_ev.pubkey),
                    BindParam::I64(grp_ev.created_at),
                    BindParam::Text(&grp_tags),
                    BindParam::Text(&grp_ev.content),
                    BindParam::Text(&grp_ev.sig),
                    BindParam::Text(grp_slug),
                ],
            )
            .await
            .unwrap();

        let grp_null_slug = "group-i1a-quiet";
        let grp_null_ev = moderator
            .sign_nostr_event(
                now - 14,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("kijiji/group/{grp_null_slug}")],
                ],
                serde_json::json!({
                    "slug": grp_null_slug,
                    "name": "Quiet Study",
                    "description": "Unenriched creator group",
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-i1a-grp-null",
            )
            .unwrap();
        let grp_null_tags = serde_json::to_string(&grp_null_ev.tags).unwrap();
        state
            .pool
            .execute(
                "INSERT INTO nostr_events \
                 (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, 30078, ?4, ?5, ?6, ?7, NULL)",
                &[
                    BindParam::Text(&grp_null_ev.id),
                    BindParam::Text(&grp_null_ev.pubkey),
                    BindParam::I64(grp_null_ev.created_at),
                    BindParam::Text(&grp_null_tags),
                    BindParam::Text(&grp_null_ev.content),
                    BindParam::Text(&grp_null_ev.sig),
                    BindParam::Text(grp_null_slug),
                ],
            )
            .await
            .unwrap();

        state
            .refresh_community_groups_and_member_acls("t-i1a-grp-refresh")
            .await
            .unwrap();

        let msg_mer_id = format!("{}03", "c".repeat(62));
        let msg_mod_id = format!("{}04", "c".repeat(62));
        state
            .pool
            .execute(
                "INSERT INTO nostr_events \
                 (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, 9, '[[\"-\"],[\"h\",\"group-i1a-harvest\"]]', \
                         'Tomato crates ready', ?4, ?5, NULL)",
                &[
                    BindParam::Text(&msg_mer_id),
                    BindParam::Text(&mer_pk),
                    BindParam::I64(now - 10),
                    BindParam::Text(&"00".repeat(64)),
                    BindParam::Text(grp_slug),
                ],
            )
            .await
            .unwrap();
        state
            .pool
            .execute(
                "INSERT INTO nostr_events \
                 (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, 9, '[[\"-\"],[\"h\",\"group-i1a-harvest\"]]', \
                         'Copy that', ?4, ?5, NULL)",
                &[
                    BindParam::Text(&msg_mod_id),
                    BindParam::Text(&mod_pk),
                    BindParam::I64(now - 5),
                    BindParam::Text(&"00".repeat(64)),
                    BindParam::Text(grp_slug),
                ],
            )
            .await
            .unwrap();

        let (st_chats, j_chats) = send_admin_req(
            &app,
            Method::GET,
            "/api/v1/admin/chats",
            Some(&own_b),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_chats, StatusCode::OK);
        let grp_dto = j_chats["community_groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["slug"] == grp_slug)
            .unwrap();
        assert_eq!(grp_dto["creator_display_name"], "Chief Steward");
        assert_eq!(grp_dto["creator_handle"], "chief.steward");
        assert_eq!(grp_dto["creator_avatar_sha256"], own_sha);

        let grp_null_obj = j_chats["community_groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["slug"] == grp_null_slug)
            .unwrap()
            .as_object()
            .unwrap();
        for key in [
            "creator_display_name",
            "creator_handle",
            "creator_avatar_sha256",
        ] {
            assert_eq!(
                grp_null_obj.get(key),
                Some(&Value::Null),
                "unenriched group creator MUST emit explicit null for {key}"
            );
        }

        let (st_msgs, j_msgs) = send_admin_req(
            &app,
            Method::GET,
            &format!("/api/v1/admin/chats/groups/{grp_slug}/messages"),
            Some(&own_b),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_msgs, StatusCode::OK);
        let msgs_arr = j_msgs["messages"].as_array().unwrap();
        let mer_msg = msgs_arr.iter().find(|m| m["event_id"] == msg_mer_id).unwrap();
        assert_eq!(mer_msg["author_display_name"], "bMamaGrace/b Shop");
        assert_eq!(mer_msg["author_handle"], "mama.grace");
        assert_eq!(mer_msg["author_avatar_sha256"], mer_sha);

        let mod_msg_obj = msgs_arr
            .iter()
            .find(|m| m["event_id"] == msg_mod_id)
            .unwrap()
            .as_object()
            .unwrap();
        for key in ["author_display_name", "author_handle", "author_avatar_sha256"] {
            assert_eq!(
                mod_msg_obj.get(key),
                Some(&Value::Null),
                "unenriched group message author MUST emit explicit null for {key}"
            );
        }

        // --- Endpoint 7: GET /api/v1/admin/audit-log ---
        let (st_audit, j_audit) = send_admin_req(
            &app,
            Method::GET,
            "/api/v1/admin/audit-log",
            Some(&own_b),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_audit, StatusCode::OK);
        let audit_entries = j_audit["entries"].as_array().unwrap();
        let own_audit = audit_entries
            .iter()
            .find(|e| e["steward_pubkey"].as_str() == Some(own_pk.as_str()))
            .unwrap();
        assert_eq!(own_audit["steward_display_name"], "Chief Steward");
        assert_eq!(own_audit["steward_handle"], "chief.steward");
        assert_eq!(own_audit["steward_avatar_sha256"], own_sha);

        let mod_audit_obj = audit_entries
            .iter()
            .find(|e| e["steward_pubkey"].as_str() == Some(mod_pk.as_str()))
            .unwrap()
            .as_object()
            .unwrap();
        for key in [
            "steward_display_name",
            "steward_handle",
            "steward_avatar_sha256",
        ] {
            assert_eq!(
                mod_audit_obj.get(key),
                Some(&Value::Null),
                "unenriched audit steward MUST emit explicit null for {key}"
            );
        }
    }

    #[tokio::test]
    async fn sprint_i1a_same_origin_blossom_avatar_rbac_integrity_and_headers() {
        let (state, app, clock, rng, _tiles, owner, board, moderator, educator, merchant, neighbor, banned) =
            build_sprint_e_harness(serde_json::json!({ "elements": [] })).await;
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 92));
        let now = clock.now_unix();

        let (own_tok, _, _) = qr_login_helper(&app, &clock, &owner, "av-own", ip).await;
        let (ba_tok, _, _) = qr_login_helper(&app, &clock, &board, "av-ba", ip).await;
        let (mod_tok, _, _) = qr_login_helper(&app, &clock, &moderator, "av-mod", ip).await;
        let (edu_tok, _, _) = qr_login_helper(&app, &clock, &educator, "av-edu", ip).await;
        let own_b = format!("Bearer {own_tok}");
        let ba_b = format!("Bearer {ba_tok}");
        let mod_b = format!("Bearer {mod_tok}");
        let edu_b = format!("Bearer {edu_tok}");

        // Extra members for edge cases (banned merchant, B-2 blob, quarantined, denylisted, tombstoned, SVG, corrupted, external URL)
        let banned_merchant = SeparatedKeyVault::generate_new(rng.as_ref(), "880001", "t-bm").unwrap();
        let b2_member = SeparatedKeyVault::generate_new(rng.as_ref(), "880002", "t-b2").unwrap();
        let deny_member = SeparatedKeyVault::generate_new(rng.as_ref(), "880003", "t-dn").unwrap();
        let tomb_member = SeparatedKeyVault::generate_new(rng.as_ref(), "880004", "t-tb").unwrap();
        let svg_member = SeparatedKeyVault::generate_new(rng.as_ref(), "880005", "t-sv").unwrap();
        let gif_member = SeparatedKeyVault::generate_new(rng.as_ref(), "880006", "t-gf").unwrap();
        let quar_member = SeparatedKeyVault::generate_new(rng.as_ref(), "880007", "t-qr").unwrap();
        let corrupt_member = SeparatedKeyVault::generate_new(rng.as_ref(), "880008", "t-cr").unwrap();
        let ext_member = SeparatedKeyVault::generate_new(rng.as_ref(), "880009", "t-ex").unwrap();
        let non_member = SeparatedKeyVault::generate_new(rng.as_ref(), "880010", "t-nm").unwrap();
        let oversize_member = SeparatedKeyVault::generate_new(rng.as_ref(), "880011", "t-ov").unwrap();

        state
            .upsert_member(
                banned_merchant.nostr_pubkey_hex64(),
                &[CommunityRole::VerifiedMerchant],
                &[],
                true,
                "t",
            )
            .await
            .unwrap();
        for v in [
            &b2_member,
            &deny_member,
            &tomb_member,
            &svg_member,
            &gif_member,
            &quar_member,
            &corrupt_member,
            &ext_member,
            &oversize_member,
        ] {
            state
                .upsert_member(v.nostr_pubkey_hex64(), &[CommunityRole::Neighbor], &[], false, "t")
                .await
                .unwrap();
        }

        // Seed valid Class A (PNG), Class B-1 (JPEG), Class B-1 (WebP) avatars
        let png_bytes = test_minimal_png();
        let png_sha = sha256_hex(&png_bytes);
        seed_test_blossom_blob(
            &state,
            &png_sha,
            "A",
            "image/png",
            "CLEAN",
            Some(owner.nostr_pubkey_hex64()),
            &png_bytes,
        )
        .await;

        let jpeg_bytes = test_jpeg_with_exif_and_trailer(2, 2);
        let jpeg_sha = sha256_hex(&jpeg_bytes);
        // Intentionally store mismatched DB mime (`application/octet-stream`) to prove magic bytes drive Content-Type!
        seed_test_blossom_blob(
            &state,
            &jpeg_sha,
            "B-1",
            "application/octet-stream",
            "CLEAN",
            Some(merchant.nostr_pubkey_hex64()),
            &jpeg_bytes,
        )
        .await;

        let webp_bytes = test_minimal_webp();
        let webp_sha = sha256_hex(&webp_bytes);
        seed_test_blossom_blob(
            &state,
            &webp_sha,
            "B-1",
            "image/webp",
            "CLEAN",
            Some(neighbor.nostr_pubkey_hex64()),
            &webp_bytes,
        )
        .await;

        // Bind valid kind:0 events
        let bind_kind0 = |id_suffix: &str, pk: &str, sha: &str| {
            (
                format!("{}{id_suffix}", "d".repeat(62)),
                pk.to_string(),
                serde_json::json!({ "picture": format!("{TEST_MEDIA}/blossom/{sha}") }).to_string(),
            )
        };
        for (id, pk, content) in [
            bind_kind0("01", owner.nostr_pubkey_hex64(), &png_sha),
            bind_kind0("02", educator.nostr_pubkey_hex64(), &png_sha),
            bind_kind0("03", merchant.nostr_pubkey_hex64(), &jpeg_sha),
            bind_kind0("04", neighbor.nostr_pubkey_hex64(), &webp_sha),
            bind_kind0("05", banned_merchant.nostr_pubkey_hex64(), &jpeg_sha),
            bind_kind0("06", non_member.nostr_pubkey_hex64(), &png_sha),
        ] {
            seed_test_kind0_row(&state, &id, &pk, now - 10, &content, None).await;
        }

        // 1. Unauthenticated -> 401; bad bearer -> 401; Neighbor NIP-98 -> 403; banned admin NIP-98 -> 403
        let own_uri = format!("/api/v1/admin/avatars/{}", owner.nostr_pubkey_hex64());
        let (st_unauth, j_unauth) =
            send_admin_req(&app, Method::GET, &own_uri, None, None, None, None, "", ip).await;
        assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);
        assert_eq!(j_unauth["error"], "ADMIN_AUTH_REQUIRED");

        let (st_bad_tok, _) = send_admin_req(
            &app,
            Method::GET,
            &own_uri,
            Some("Bearer adm_00000000000000000000000000000000"),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_bad_tok, StatusCode::UNAUTHORIZED);

        let nei_nip98 = sign_nip98_bearer_header(&neighbor, TEST_ORIGIN, "GET", &own_uri, None, "av-n1", now);
        let (st_nei_auth, _) =
            send_admin_req(&app, Method::GET, &own_uri, Some(&nei_nip98), None, None, None, "", ip).await;
        assert_eq!(st_nei_auth, StatusCode::FORBIDDEN);

        let ban_nip98 = sign_nip98_bearer_header(&banned, TEST_ORIGIN, "GET", &own_uri, None, "av-b1", now);
        let (st_ban_auth, _) =
            send_admin_req(&app, Method::GET, &own_uri, Some(&ban_nip98), None, None, None, "", ip).await;
        assert_eq!(st_ban_auth, StatusCode::FORBIDDEN);

        // 2. Invalid pubkey -> 400 ADMIN_INVALID_PUBKEY; non-empty query -> 400 ADMIN_QUERY_PARAMS_FORBIDDEN; cross-site -> 403
        let (st_bad_pk, j_bad_pk) = send_admin_req(
            &app,
            Method::GET,
            "/api/v1/admin/avatars/NOT_A_VALID_HEX64",
            Some(&own_b),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_bad_pk, StatusCode::BAD_REQUEST);
        assert_eq!(j_bad_pk["error"], "ADMIN_INVALID_PUBKEY");

        let (st_query, j_query) = send_admin_req(
            &app,
            Method::GET,
            &format!("{own_uri}?url=https://evil.example"),
            Some(&own_b),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_query, StatusCode::BAD_REQUEST);
        assert_eq!(j_query["error"], "ADMIN_QUERY_PARAMS_FORBIDDEN");

        let (st_xsite, _) = send_admin_req(
            &app,
            Method::GET,
            &own_uri,
            Some(&own_b),
            None,
            Some("https://evil.example"),
            Some("cross-site"),
            "",
            ip,
        )
        .await;
        assert_eq!(st_xsite, StatusCode::FORBIDDEN);

        // 3. Class A (PNG), Class B-1 (JPEG + magic override), Class B-1 (WebP) -> 200 OK + all 6 headers + exact bytes
        let resp_png = send_admin_binary_req(
            &app,
            Method::GET,
            &own_uri,
            None,
            Some(&own_b),
            None,
            None,
            None,
            Vec::new(),
            ip,
        )
        .await;
        assert_avatar_200_security_headers(&resp_png, "image/png");
        assert_eq!(
            resp_png.into_body().collect().await.unwrap().to_bytes().as_ref(),
            png_bytes.as_slice()
        );

        let mer_uri = format!("/api/v1/admin/avatars/{}", merchant.nostr_pubkey_hex64());
        let resp_jpeg = send_admin_binary_req(
            &app,
            Method::GET,
            &mer_uri,
            None,
            Some(&ba_b),
            None,
            None,
            None,
            Vec::new(),
            ip,
        )
        .await;
        assert_avatar_200_security_headers(&resp_jpeg, "image/jpeg");
        assert_eq!(
            resp_jpeg.into_body().collect().await.unwrap().to_bytes().as_ref(),
            jpeg_bytes.as_slice()
        );

        let nei_uri = format!("/api/v1/admin/avatars/{}", neighbor.nostr_pubkey_hex64());
        let resp_webp = send_admin_binary_req(
            &app,
            Method::GET,
            &nei_uri,
            None,
            Some(&mod_b),
            None,
            None,
            None,
            Vec::new(),
            ip,
        )
        .await;
        assert_avatar_200_security_headers(&resp_webp, "image/webp");
        assert_eq!(
            resp_webp.into_body().collect().await.unwrap().to_bytes().as_ref(),
            webp_bytes.as_slice()
        );

        // Fresh single-use NIP-98 GET succeeds once, replay rejected 401
        let own_nip98 = sign_nip98_bearer_header(&owner, TEST_ORIGIN, "GET", &nei_uri, None, "av-own-n98", now);
        let resp_n98 = send_admin_binary_req(
            &app,
            Method::GET,
            &nei_uri,
            None,
            Some(&own_nip98),
            None,
            None,
            None,
            Vec::new(),
            ip,
        )
        .await;
        assert_avatar_200_security_headers(&resp_n98, "image/webp");
        let (st_n98_replay, _) =
            send_admin_req(&app, Method::GET, &nei_uri, Some(&own_nip98), None, None, None, "", ip).await;
        assert_eq!(st_n98_replay, StatusCode::UNAUTHORIZED);

        // 4. RBAC Isolation Matrix (`Educator` strictly own avatar + active non-banned VerifiedMerchant ONLY; uniform 404 otherwise)
        let edu_own_uri = format!("/api/v1/admin/avatars/{}", educator.nostr_pubkey_hex64());
        let resp_edu_self = send_admin_binary_req(
            &app,
            Method::GET,
            &edu_own_uri,
            None,
            Some(&edu_b),
            None,
            None,
            None,
            Vec::new(),
            ip,
        )
        .await;
        assert_avatar_200_security_headers(&resp_edu_self, "image/png");

        let resp_edu_mer = send_admin_binary_req(
            &app,
            Method::GET,
            &mer_uri,
            None,
            Some(&edu_b),
            None,
            None,
            None,
            Vec::new(),
            ip,
        )
        .await;
        assert_avatar_200_security_headers(&resp_edu_mer, "image/jpeg");

        let banned_mer_uri = format!("/api/v1/admin/avatars/{}", banned_merchant.nostr_pubkey_hex64());
        let non_member_uri = format!("/api/v1/admin/avatars/{}", non_member.nostr_pubkey_hex64());
        for (label, uri) in [
            ("educator->neighbor", nei_uri.as_str()),
            ("educator->owner", own_uri.as_str()),
            ("educator->banned-merchant", banned_mer_uri.as_str()),
            ("educator->non-member", non_member_uri.as_str()),
        ] {
            let (st, j) =
                send_admin_req(&app, Method::GET, uri, Some(&edu_b), None, None, None, "", ip).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{label} MUST return uniform 404");
            assert_eq!(j["error"], "ADMIN_AVATAR_NOT_FOUND", "{label} error code mismatch");
        }
        // Even Owner cannot fetch non-member avatar (uniform 404)
        let (st_own_nm, j_own_nm) = send_admin_req(
            &app,
            Method::GET,
            &non_member_uri,
            Some(&own_b),
            None,
            None,
            None,
            "",
            ip,
        )
        .await;
        assert_eq!(st_own_nm, StatusCode::NOT_FOUND);
        assert_eq!(j_own_nm["error"], "ADMIN_AVATAR_NOT_FOUND");

        // 5. Blob Integrity & Safety Gates (B-2, denylisted, tombstoned, non-CLEAN, corrupted hash, SVG/GIF, external URL, missing kind:0)
        // Class B-2 blob (even valid PNG bytes!) -> 404
        let mut b2_png = png_bytes.clone();
        b2_png.push(0x00);
        let b2_sha = sha256_hex(&b2_png);
        seed_test_blossom_blob(&state, &b2_sha, "B-2", "image/png", "CLEAN", None, &b2_png).await;
        let (id, pk, c) = bind_kind0("10", b2_member.nostr_pubkey_hex64(), &b2_sha);
        seed_test_kind0_row(&state, &id, &pk, now - 10, &c, None).await;

        // Denylisted Class B-1 blob -> 404
        let mut deny_png = png_bytes.clone();
        deny_png.push(0x01);
        let deny_sha = sha256_hex(&deny_png);
        seed_test_blossom_blob(
            &state,
            &deny_sha,
            "B-1",
            "image/png",
            "CLEAN",
            Some(deny_member.nostr_pubkey_hex64()),
            &deny_png,
        )
        .await;
        state
            .pool
            .execute(
                "INSERT INTO blossom_denylist (sha256, reason_code, added_at_unix) VALUES (?1, 'CSAM_TEST', ?2)",
                &[BindParam::Text(&deny_sha), BindParam::I64(now)],
            )
            .await
            .unwrap();
        let (id, pk, c) = bind_kind0("11", deny_member.nostr_pubkey_hex64(), &deny_sha);
        seed_test_kind0_row(&state, &id, &pk, now - 10, &c, None).await;

        // Tombstoned Class A blob -> 404
        let mut tomb_png = png_bytes.clone();
        tomb_png.push(0x02);
        let tomb_sha = sha256_hex(&tomb_png);
        seed_test_blossom_blob(
            &state,
            &tomb_sha,
            "A",
            "image/png",
            "CLEAN",
            Some(tomb_member.nostr_pubkey_hex64()),
            &tomb_png,
        )
        .await;
        state
            .pool
            .execute(
                "INSERT INTO backup_tombstone_ledger (artifact_type, artifact_id, purged_at_unix, reason_code) \
                 VALUES ('blob', ?1, ?2, 'PURGE_TEST')",
                &[BindParam::Text(&tomb_sha), BindParam::I64(now)],
            )
            .await
            .unwrap();
        let (id, pk, c) = bind_kind0("12", tomb_member.nostr_pubkey_hex64(), &tomb_sha);
        seed_test_kind0_row(&state, &id, &pk, now - 10, &c, None).await;

        // SVG bytes with spoofed image/png DB mime -> 404
        let svg_bytes = b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>";
        let svg_sha = sha256_hex(svg_bytes);
        seed_test_blossom_blob(
            &state,
            &svg_sha,
            "B-1",
            "image/png",
            "CLEAN",
            Some(svg_member.nostr_pubkey_hex64()),
            svg_bytes,
        )
        .await;
        let (id, pk, c) = bind_kind0("13", svg_member.nostr_pubkey_hex64(), &svg_sha);
        seed_test_kind0_row(&state, &id, &pk, now - 10, &c, None).await;

        // GIF bytes with spoofed image/png DB mime -> 404
        let gif_bytes = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;";
        let gif_sha = sha256_hex(gif_bytes);
        seed_test_blossom_blob(
            &state,
            &gif_sha,
            "B-1",
            "image/png",
            "CLEAN",
            Some(gif_member.nostr_pubkey_hex64()),
            gif_bytes,
        )
        .await;
        let (id, pk, c) = bind_kind0("14", gif_member.nostr_pubkey_hex64(), &gif_sha);
        seed_test_kind0_row(&state, &id, &pk, now - 10, &c, None).await;

        // QUARANTINED Class B-1 blob -> 404
        let mut quar_png = png_bytes.clone();
        quar_png.push(0x03);
        let quar_sha = sha256_hex(&quar_png);
        seed_test_blossom_blob(
            &state,
            &quar_sha,
            "B-1",
            "image/png",
            "QUARANTINED",
            Some(quar_member.nostr_pubkey_hex64()),
            &quar_png,
        )
        .await;
        let (id, pk, c) = bind_kind0("15", quar_member.nostr_pubkey_hex64(), &quar_sha);
        seed_test_kind0_row(&state, &id, &pk, now - 10, &c, None).await;

        // Corrupted payload (SHA-256 mismatch) -> 404
        let corrupt_sha = "44".repeat(32);
        seed_test_blossom_blob(
            &state,
            &corrupt_sha,
            "B-1",
            "image/png",
            "CLEAN",
            Some(corrupt_member.nostr_pubkey_hex64()),
            &png_bytes,
        )
        .await;
        let (id, pk, c) = bind_kind0("16", corrupt_member.nostr_pubkey_hex64(), &corrupt_sha);
        seed_test_kind0_row(&state, &id, &pk, now - 10, &c, None).await;

        // External non-Blossom URL -> 404
        seed_test_kind0_row(
            &state,
            &format!("{}17", "d".repeat(62)),
            ext_member.nostr_pubkey_hex64(),
            now - 10,
            &serde_json::json!({ "picture": "https://cdn.external.example/avatar.png" }).to_string(),
            None,
        )
        .await;

        // Oversized (> 2 MiB) valid PNG Class B-1 CLEAN blob -> uniform 404 (`CR-I1-03` / `SEC-I1-L1`)
        let mut oversize_png = png_bytes.clone();
        oversize_png.resize(avatars::ADMIN_AVATAR_MAX_BYTES + 1, 0x00);
        let oversize_sha = sha256_hex(&oversize_png);
        seed_test_blossom_blob(
            &state,
            &oversize_sha,
            "B-1",
            "image/png",
            "CLEAN",
            Some(oversize_member.nostr_pubkey_hex64()),
            &oversize_png,
        )
        .await;
        let (id, pk, c) = bind_kind0("18", oversize_member.nostr_pubkey_hex64(), &oversize_sha);
        seed_test_kind0_row(&state, &id, &pk, now - 10, &c, None).await;

        for (label, target_pk) in [
            ("class-b2", b2_member.nostr_pubkey_hex64()),
            ("denylisted", deny_member.nostr_pubkey_hex64()),
            ("tombstoned", tomb_member.nostr_pubkey_hex64()),
            ("svg-magic", svg_member.nostr_pubkey_hex64()),
            ("gif-magic", gif_member.nostr_pubkey_hex64()),
            ("quarantined", quar_member.nostr_pubkey_hex64()),
            ("sha256-mismatch", corrupt_member.nostr_pubkey_hex64()),
            ("external-url", ext_member.nostr_pubkey_hex64()),
            ("oversize-over-2mib", oversize_member.nostr_pubkey_hex64()),
            ("no-kind0", moderator.nostr_pubkey_hex64()),
        ] {
            let uri = format!("/api/v1/admin/avatars/{target_pk}");
            let (st, j) =
                send_admin_req(&app, Method::GET, &uri, Some(&own_b), None, None, None, "", ip).await;
            assert_eq!(
                st,
                StatusCode::NOT_FOUND,
                "{label} MUST fail closed with uniform 404"
            );
            assert_eq!(
                j["error"], "ADMIN_AVATAR_NOT_FOUND",
                "{label} MUST return ADMIN_AVATAR_NOT_FOUND"
            );
        }
    }
}
