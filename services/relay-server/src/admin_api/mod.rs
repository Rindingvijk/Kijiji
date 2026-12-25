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

/// Per-module capability flags derived live from active `community_members` roles (`ADR-0006` §4.3).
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
    let eligible = is_admin_dashboard_eligible(roles);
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
            extra_allowed_origins,
        }
    }

    /// Immediately evicts ALL active volatile RAM admin sessions for `pubkey` (called on logout,
    /// ban, or role demotion below admin-eligible standing).
    pub fn evict_sessions_for_pubkey(&self, pubkey: &str) -> usize {
        let Ok(mut map) = self.sessions.lock() else {
            return 0;
        };
        let before = map.len();
        map.retain(|_, rec| rec.pubkey != pubkey);
        before.saturating_sub(map.len())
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

/// `GET /api/v1/admin/me` — returns live verified admin identity, roles, and module capabilities.
async fn admin_me_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let admin = match authenticate_admin_read(&state, &headers, "/api/v1/admin/me").await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    admin_json_ok(
        StatusCode::OK,
        &serde_json::json!({
            "pubkey": admin.pubkey,
            "roles": admin.roles,
            "capabilities": admin.capabilities,
            "auth_method": admin.auth_method.as_str(),
            "community_slug": state.config.community_slug,
            "community_name": state.config.directory_card.name,
            "relay_origin": state.relay_https_origin,
            "expires_at_unix": admin.expires_at_unix,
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

    let mut verified_merchants = Vec::new();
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

        verified_merchants.push(serde_json::json!({
            "merchant_pubkey": pubkey,
            "has_storefront": lat_e5.is_some() && lon_e5.is_some(),
            "public_shop_lat_e5": lat_e5,
            "public_shop_lon_e5": lon_e5,
            "landmark_label": landmark_label,
            "shop_name": shop_name,
            "shop_category": shop_category,
            "publish_public_pin": publish_public_pin,
            "osm_node_id": osm_node_id,
            "osm_sync_consent": osm_sync_consent,
            "updated_at_unix": updated_at_unix,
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

    if tx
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
        .is_err()
    {
        let _ = tx.rollback().await;
        drop(_write_guard);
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
                    m.admitted_at_unix, m.updated_at_unix, m.is_banned, \
                    (SELECT h.handle_normalized FROM community_handles h \
                     WHERE h.pubkey_hex64 = m.pubkey_hex64 AND h.status = 'active' \
                     ORDER BY CASE WHEN h.profile_slot = 'personal' THEN 0 ELSE 1 END ASC LIMIT 1) AS primary_handle \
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

    let mut members = Vec::with_capacity(rows.len());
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
        let primary_handle = row.try_get_opt_string("primary_handle").ok().flatten();
        members.push(serde_json::json!({
            "pubkey_hex64": pubkey_hex64,
            "roles": roles,
            "enrolled_cohorts": enrolled_cohorts,
            "admitted_at_unix": admitted_at_unix,
            "updated_at_unix": updated_at_unix,
            "is_banned": is_banned,
            "primary_handle": primary_handle,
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

    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        entries.push(serde_json::json!({
            "seq": row.try_get_i64("seq").unwrap_or(0),
            "prev_hash": row.try_get_string("prev_hash").unwrap_or_default(),
            "steward_pubkey": row.try_get_string("steward_pubkey").unwrap_or_default(),
            "action": row.try_get_string("action").unwrap_or_default(),
            "target_ref": row.try_get_string("target_ref").unwrap_or_default(),
            "reason_code": row.try_get_string("reason_code").unwrap_or_default(),
            "timestamp_unix": row.try_get_i64("timestamp_unix").unwrap_or(0),
            "entry_hash": row.try_get_string("entry_hash").unwrap_or_default(),
        }));
    }

    admin_json_ok(StatusCode::OK, &serde_json::json!({ "entries": entries }))
}

/// Mounts all 21 Slice-1 `/api/v1/admin/*` routes with bounded `16 KiB` body limit onto the primary Axum router.
pub fn mount_admin_routes(router: Router<Arc<RelayAppState>>) -> Router<Arc<RelayAppState>> {
    let limit = DefaultBodyLimit::max(ADMIN_API_MAX_BODY_BYTES);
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
}
