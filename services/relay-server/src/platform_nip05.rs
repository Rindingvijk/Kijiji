//! Tier-1 Neutral Kijiji Platform `NIP-05` Registry Mode (`PCA_SERVER_MODE=platform_nip05`,
//! `ADR-0006` §18.4, `SEC-FC-11`).
//!
//! Runs strictly on the existing `services/relay-server` binary with **zero** new crates and
//! **zero** new DB migrations (reusing `community_handles` and `released_handle_cooldowns` from
//! `0002_handles_profiles_and_zaps.sql`).
//!
//! Security invariants:
//! - Mounts ONLY `GET /.well-known/nostr.json`, `PUT /api/v1/platform/nip05/{slot}`,
//!   `DELETE /api/v1/platform/nip05/{slot}`, `GET /healthz`, and `GET /readyz`.
//!   (`/ws`, `/admin/*`, `/blossom/*`, `/upload`, `/media/*`, `/metrics` all return `404`.)
//! - Zero-enumeration lookup: missing `name`, wildcard `*`, malformed input, unknown handle,
//!   or opted-out handle ALL return uniform `200 OK {"names":{}}`.
//! - Path-bound `NIP-98` (`kind:27235`) verification with `±60 s` skew, fail-closed `10_000`-entry
//!   `Nip98ReplayCache`, exact `u == https://<PCA_PLATFORM_DOMAIN>/api/v1/platform/nip05/{slot}`,
//!   and mandatory `payload` SHA-256 tag matching the raw `<= 4 KiB` body on `PUT`.
//! - Bounded volatile RAM rate limiters (`<= 10_000` entries, `<= 24 h` TTL):
//!   `60 req / 60 s` per IP on discovery; `10 req / 3600 s` per IP AND per pubkey on `PUT`/`DELETE`.
//! - Atomic `COUNT(*) < PCA_PLATFORM_MAX_HANDLES` inside `begin_write_tx()` on new inserts only so
//!   existing handle owners can always update, toggle opt-in/out, or release even when full.
//! - Anti-griefing 30-day `released_handle_cooldowns` recorded ONLY if the handle was `active`
//!   for `>= 24 h` prior to release/rename.

use crate::{
    auth_nip98::{verify_nip98_envelope_and_sig, Nip98ReplayCache},
    db::{BindParam, RelayDbPool},
    startup_preflight::PlatformNip05BootConfig,
    ws_transport::extract_public_discovery_ip_key,
};
use axum::{
    body::Bytes,
    extract::{rejection::QueryRejection, ConnectInfo, DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, put},
    Extension, Json, Router,
};
use core_ports::{ClockPort, TelemetryAndRedactionPort};
use core_protocol_engine::{
    handles_and_profiles::{confusable_skeleton, handle_skeleton, normalize_and_validate_handle},
    moderation_and_blossom::sha256_hex,
};
use core_redaction::RedactionGate;
use core_types::{
    ErrorCode, MAX_HANDLE_RENAMES_PER_30D, PRIVILEGED_HANDLE_COOLDOWN_SECONDS, SECONDS_PER_DAY,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

/// Hard request body byte ceiling for `PUT`/`DELETE /api/v1/platform/nip05/{slot}` (`4 KiB`).
pub const PLATFORM_NIP05_MAX_BODY_BYTES: usize = 4 * 1024;
/// Fail-closed `NIP-98` single-use replay cache entry cap (`10_000`).
pub const PLATFORM_NIP05_REPLAY_CACHE_CAP: usize = 10_000;
/// Discovery per-IP rate limit (`60 req / 60 s`).
pub const PLATFORM_NIP05_DISCOVERY_MAX_REQ: usize = 60;
/// Discovery rate-limit sliding window (`60 s`).
pub const PLATFORM_NIP05_DISCOVERY_WINDOW_SECS: i64 = 60;
/// Authenticated mutation (`PUT`/`DELETE`) rate limit (`10 req / 3600 s`) per IP & per pubkey.
pub const PLATFORM_NIP05_MUTATION_MAX_REQ: usize = 10;
/// Authenticated mutation rate-limit sliding window (`3600 s`).
pub const PLATFORM_NIP05_MUTATION_WINDOW_SECS: i64 = 3_600;
/// Maximum volatile RAM map entries per rate limiter (`10_000`).
pub const PLATFORM_NIP05_RATE_LIMITER_MAX_ENTRIES: usize = 10_000;
/// Maximum volatile RAM entry TTL (`24 h` = `86_400 s`).
pub const PLATFORM_NIP05_RATE_LIMITER_TTL_SECS: i64 = SECONDS_PER_DAY as i64;
/// Minimum continuous `active` duration (`24 h`) required before recording a 30-day release cooldown.
pub const PLATFORM_NIP05_COOLDOWN_MIN_ACTIVE_SECS: i64 = SECONDS_PER_DAY as i64;
/// Cooldown duration recorded for released/renamed handles active `>= 24 h` (`30 d`).
pub const PLATFORM_NIP05_COOLDOWN_DURATION_SECS: i64 = PRIVILEGED_HANDLE_COOLDOWN_SECONDS as i64;

/// Bounded sliding-window volatile RAM rate limiter (`<= max_entries`, `<= entry_ttl_secs` TTL).
/// Fails closed when saturated with fresh entries and returns exact `Retry-After` seconds (`>= 1`).
#[derive(Debug)]
struct BoundedWindowRateLimiter {
    entries: HashMap<String, (i64, Vec<i64>)>,
    max_requests: usize,
    window_secs: i64,
    max_entries: usize,
    entry_ttl_secs: i64,
}

impl BoundedWindowRateLimiter {
    fn new(
        max_requests: usize,
        window_secs: i64,
        max_entries: usize,
        entry_ttl_secs: i64,
    ) -> Self {
        Self {
            entries: HashMap::new(),
            max_requests: max_requests.max(1),
            window_secs: window_secs.max(1),
            max_entries: max_entries.max(1),
            entry_ttl_secs: entry_ttl_secs.max(1),
        }
    }

    fn try_consume(&mut self, key: &str, now_unix: i64) -> Result<(), i64> {
        if self.entries.len() >= self.max_entries && !self.entries.contains_key(key) {
            let ttl = self.entry_ttl_secs;
            self.entries
                .retain(|_, (last_seen, _)| now_unix.saturating_sub(*last_seen) < ttl);
            if self.entries.len() >= self.max_entries {
                return Err(self.window_secs);
            }
        }
        let (last_seen, timestamps) = self
            .entries
            .entry(key.to_string())
            .or_insert_with(|| (now_unix, Vec::new()));
        *last_seen = now_unix;
        let window = self.window_secs;
        timestamps.retain(|&ts| now_unix.saturating_sub(ts) < window);
        if timestamps.len() >= self.max_requests {
            let oldest = timestamps.iter().copied().min().unwrap_or(now_unix);
            let retry_after = oldest
                .saturating_add(window)
                .saturating_sub(now_unix)
                .max(1);
            return Err(retry_after);
        }
        timestamps.push(now_unix);
        Ok(())
    }
}

/// Runtime state strictly scoped to `PCA_SERVER_MODE=platform_nip05` (`SEC-FC-11`).
pub struct PlatformNip05State {
    pub pool: RelayDbPool,
    pub config: PlatformNip05BootConfig,
    pub redaction_gate: Arc<RedactionGate>,
    pub clock: Arc<dyn ClockPort>,
    platform_https_origin: String,
    nip98_replay_cache: Mutex<Nip98ReplayCache>,
    discovery_ip_limiter: Mutex<BoundedWindowRateLimiter>,
    mutation_ip_limiter: Mutex<BoundedWindowRateLimiter>,
    mutation_pubkey_limiter: Mutex<BoundedWindowRateLimiter>,
}

impl PlatformNip05State {
    #[must_use]
    pub fn new(
        pool: impl Into<RelayDbPool>,
        config: PlatformNip05BootConfig,
        redaction_gate: Arc<RedactionGate>,
        clock: Arc<dyn ClockPort>,
    ) -> Arc<Self> {
        let platform_https_origin = format!("https://{}", config.platform_domain);
        Arc::new(Self {
            pool: pool.into(),
            config,
            redaction_gate,
            clock,
            platform_https_origin,
            nip98_replay_cache: Mutex::new(Nip98ReplayCache::new(PLATFORM_NIP05_REPLAY_CACHE_CAP)),
            discovery_ip_limiter: Mutex::new(BoundedWindowRateLimiter::new(
                PLATFORM_NIP05_DISCOVERY_MAX_REQ,
                PLATFORM_NIP05_DISCOVERY_WINDOW_SECS,
                PLATFORM_NIP05_RATE_LIMITER_MAX_ENTRIES,
                PLATFORM_NIP05_RATE_LIMITER_TTL_SECS,
            )),
            mutation_ip_limiter: Mutex::new(BoundedWindowRateLimiter::new(
                PLATFORM_NIP05_MUTATION_MAX_REQ,
                PLATFORM_NIP05_MUTATION_WINDOW_SECS,
                PLATFORM_NIP05_RATE_LIMITER_MAX_ENTRIES,
                PLATFORM_NIP05_RATE_LIMITER_TTL_SECS,
            )),
            mutation_pubkey_limiter: Mutex::new(BoundedWindowRateLimiter::new(
                PLATFORM_NIP05_MUTATION_MAX_REQ,
                PLATFORM_NIP05_MUTATION_WINDOW_SECS,
                PLATFORM_NIP05_RATE_LIMITER_MAX_ENTRIES,
                PLATFORM_NIP05_RATE_LIMITER_TTL_SECS,
            )),
        })
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn new_with_custom_limits(
        pool: impl Into<RelayDbPool>,
        config: PlatformNip05BootConfig,
        redaction_gate: Arc<RedactionGate>,
        clock: Arc<dyn ClockPort>,
        replay_cap: usize,
        discovery_max_req: usize,
        mutation_max_req: usize,
        rate_map_cap: usize,
    ) -> Arc<Self> {
        let platform_https_origin = format!("https://{}", config.platform_domain);
        Arc::new(Self {
            pool: pool.into(),
            config,
            redaction_gate,
            clock,
            platform_https_origin,
            nip98_replay_cache: Mutex::new(Nip98ReplayCache::new(replay_cap)),
            discovery_ip_limiter: Mutex::new(BoundedWindowRateLimiter::new(
                discovery_max_req,
                PLATFORM_NIP05_DISCOVERY_WINDOW_SECS,
                rate_map_cap,
                PLATFORM_NIP05_RATE_LIMITER_TTL_SECS,
            )),
            mutation_ip_limiter: Mutex::new(BoundedWindowRateLimiter::new(
                mutation_max_req,
                PLATFORM_NIP05_MUTATION_WINDOW_SECS,
                rate_map_cap,
                PLATFORM_NIP05_RATE_LIMITER_TTL_SECS,
            )),
            mutation_pubkey_limiter: Mutex::new(BoundedWindowRateLimiter::new(
                mutation_max_req,
                PLATFORM_NIP05_MUTATION_WINDOW_SECS,
                rate_map_cap,
                PLATFORM_NIP05_RATE_LIMITER_TTL_SECS,
            )),
        })
    }
}

/// Builds the strictly isolated `platform_nip05` Axum router (`SEC-FC-11`):
/// mounts ONLY `/.well-known/nostr.json`, `/api/v1/platform/nip05/{slot}` (`PUT`/`DELETE`),
/// `/healthz`, and `/readyz`. All relay/Blossom/admin paths return `404`.
pub fn build_platform_nip05_router(state: Arc<PlatformNip05State>) -> Router {
    let mutation_routes = Router::new()
        .route(
            "/api/v1/platform/nip05/{slot}",
            put(platform_nip05_put_handler).delete(platform_nip05_delete_handler),
        )
        .layer(DefaultBodyLimit::max(PLATFORM_NIP05_MAX_BODY_BYTES));

    Router::new()
        .route("/.well-known/nostr.json", get(platform_nostr_json_handler))
        .route("/healthz", get(platform_health_live))
        .route("/readyz", get(platform_health_ready))
        .merge(mutation_routes)
        .with_state(state)
}

fn no_store_json(status: StatusCode, body: serde_json::Value) -> Response {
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

fn no_store_err(status: StatusCode, code: ErrorCode) -> Response {
    no_store_json(status, serde_json::json!({ "error": code.as_str() }))
}

fn rate_limited_response(retry_after_secs: i64) -> Response {
    let retry_hdr = HeaderValue::from_str(&retry_after_secs.max(1).to_string())
        .unwrap_or_else(|_| HeaderValue::from_static("60"));
    (
        StatusCode::TOO_MANY_REQUESTS,
        [
            (header::RETRY_AFTER, retry_hdr),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(serde_json::json!({ "error": ErrorCode::RelayRateLimited.as_str() })),
    )
        .into_response()
}

fn consume_rate_limit(
    limiter: &Mutex<BoundedWindowRateLimiter>,
    key: &str,
    now_unix: i64,
) -> Result<(), i64> {
    match limiter.lock() {
        Ok(mut guard) => guard.try_consume(key, now_unix),
        Err(_) => Err(60),
    }
}

#[derive(Deserialize)]
struct NostrJsonQuery {
    name: Option<String>,
}

/// Zero-enumeration `GET /.well-known/nostr.json?name=<handle>` (`SEC-FC-11`):
/// - Missing `name`, wildcard `*`, malformed query, unknown handle, or opted-out handle
///   ALL return uniform `200 OK {"names":{}}`.
/// - Queries `community_handles` directly (`WHERE handle_normalized = ? AND lnurl_domain = ?
///   AND status = 'active'`, zero `community_members` join).
/// - Emits `Access-Control-Allow-Origin: *`, `Cache-Control: public, max-age=60`,
///   and `X-Content-Type-Options: nosniff`.
async fn platform_nostr_json_handler(
    State(state): State<Arc<PlatformNip05State>>,
    query: Result<Query<NostrJsonQuery>, QueryRejection>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ip_key = extract_public_discovery_ip_key(
        &headers,
        connect_info.map(|Extension(ci)| ci),
        Some(state.config.trusted_proxy_ip),
    );
    let now = state.clock.now_unix();
    if let Err(retry_after) = consume_rate_limit(&state.discovery_ip_limiter, &ip_key, now) {
        return rate_limited_response(retry_after);
    }

    let public_headers = [
        (
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        ),
        (
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=60"),
        ),
        (
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ),
    ];

    let empty_response = || {
        (
            StatusCode::OK,
            public_headers.clone(),
            Json(serde_json::json!({ "names": {} })),
        )
            .into_response()
    };

    let Ok(Query(q)) = query else {
        return empty_response();
    };
    let Some(raw_name) = q.name.as_deref() else {
        return empty_response();
    };
    let Ok(norm_handle) = normalize_and_validate_handle(raw_name, "platform-nip05-lookup") else {
        return empty_response();
    };

    let pubkey_opt = state
        .pool
        .fetch_optional_scalar_string(
            "SELECT pubkey_hex64 \
             FROM community_handles \
             WHERE handle_normalized = ?1 \
               AND lnurl_domain = ?2 \
               AND status = 'active' \
             LIMIT 1",
            &[
                BindParam::Text(&norm_handle),
                BindParam::Text(&state.config.platform_domain),
            ],
        )
        .await
        .ok()
        .flatten();

    let Some(pubkey) = pubkey_opt else {
        return empty_response();
    };

    (
        StatusCode::OK,
        public_headers,
        Json(serde_json::json!({
            "names": { norm_handle: pubkey }
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlatformNip05PutRequest {
    handle: String,
    expose_public_nip05: bool,
    #[serde(default)]
    slot: Option<String>,
}

fn validate_path_slot(raw_slot: &str) -> Option<&'static str> {
    match raw_slot {
        "personal" => Some("personal"),
        "shop" => Some("shop"),
        _ => None,
    }
}

/// Authenticated self-service registration, rename, and opt-in/out endpoint:
/// `PUT /api/v1/platform/nip05/{slot}` (`slot` in `{"personal", "shop"}`, `SEC-FC-11`).
async fn platform_nip05_put_handler(
    State(state): State<Arc<PlatformNip05State>>,
    Path(raw_slot): Path<String>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    body: Bytes,
) -> Response {
    let Some(slot) = validate_path_slot(&raw_slot) else {
        return no_store_err(StatusCode::BAD_REQUEST, ErrorCode::HandleFormatInvalid);
    };

    let now = state.clock.now_unix();
    let ip_key = extract_public_discovery_ip_key(
        &headers,
        connect_info.map(|Extension(ci)| ci),
        Some(state.config.trusted_proxy_ip),
    );
    if let Err(retry_after) = consume_rate_limit(&state.mutation_ip_limiter, &ip_key, now) {
        return rate_limited_response(retry_after);
    }

    if body.len() > PLATFORM_NIP05_MAX_BODY_BYTES {
        return no_store_err(StatusCode::PAYLOAD_TOO_LARGE, ErrorCode::HandleFormatInvalid);
    }

    let body_sha = sha256_hex(&body);
    let expected_path = format!("/api/v1/platform/nip05/{slot}");
    let auth_ev = match verify_nip98_envelope_and_sig(
        &headers,
        now,
        &state.platform_https_origin,
        "PUT",
        &expected_path,
        Some(&body_sha),
        ErrorCode::RelayAuthChallengeFailed,
    ) {
        Ok(ev) => ev,
        Err((status, _)) => return no_store_err(status, ErrorCode::RelayAuthChallengeFailed),
    };

    // Enforce mandatory NIP-98 `payload` tag matching raw body SHA-256 (forbid `x`-only substitution).
    if auth_ev.tag_values("payload").as_slice() != [body_sha.as_str()] {
        return no_store_err(StatusCode::UNAUTHORIZED, ErrorCode::RelayAuthChallengeFailed);
    }

    let replay_ok = state
        .nip98_replay_cache
        .lock()
        .is_ok_and(|mut cache| cache.try_record(&auth_ev.id, now));
    if !replay_ok {
        return no_store_err(StatusCode::UNAUTHORIZED, ErrorCode::RelayAuthChallengeFailed);
    }

    let caller_pk = auth_ev.pubkey;
    if let Err(retry_after) = consume_rate_limit(&state.mutation_pubkey_limiter, &caller_pk, now) {
        return rate_limited_response(retry_after);
    }

    let Ok(req) = serde_json::from_slice::<PlatformNip05PutRequest>(&body) else {
        return no_store_err(StatusCode::BAD_REQUEST, ErrorCode::HandleFormatInvalid);
    };
    if let Some(ref body_slot) = req.slot {
        if body_slot != slot {
            return no_store_err(StatusCode::BAD_REQUEST, ErrorCode::HandleFormatInvalid);
        }
    }

    let norm_handle = match normalize_and_validate_handle(&req.handle, "platform-nip05-put") {
        Ok(h) => h,
        Err(err) => {
            let status = if err.code == ErrorCode::HandleReservedOrImpersonation {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            };
            return no_store_err(status, err.code);
        }
    };

    let skel = handle_skeleton(&norm_handle);
    let conf = confusable_skeleton(&norm_handle);
    let desired_status = if req.expose_public_nip05 {
        "active"
    } else {
        "reserved_pending_backup"
    };
    let domain = &state.config.platform_domain;

    let Ok(mut tx) = state.pool.begin_write_tx().await else {
        return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
    };

    // 1. Check 30-day `released_handle_cooldowns` against handle_skeleton AND confusable_skeleton
    let cooldown_hit = match tx
        .fetch_optional_scalar_string(
            "SELECT prior_pubkey_hex64 FROM released_handle_cooldowns \
             WHERE (handle_skeleton = ?1 OR confusable_skeleton = ?2) \
               AND cooldown_until_unix > ?3 \
             LIMIT 1",
            &[
                BindParam::Text(&skel),
                BindParam::Text(&conf),
                BindParam::I64(now),
            ],
        )
        .await
    {
        Ok(opt) => opt,
        Err(_) => {
            let _ = tx.rollback().await;
            return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
        }
    };
    if let Some(prior_pk) = cooldown_hit {
        if prior_pk != caller_pk {
            let _ = tx.rollback().await;
            return no_store_err(StatusCode::CONFLICT, ErrorCode::HandleReservedOrImpersonation);
        }
    }

    // 2. Check exact / handle_skeleton collision owned by another pubkey or another slot
    let collision_owner: Option<(String, String)> = match tx
        .fetch_optional(
            "SELECT pubkey_hex64, profile_slot FROM community_handles \
             WHERE handle_normalized = ?1 OR handle_skeleton = ?2 \
             LIMIT 1",
            &[BindParam::Text(&norm_handle), BindParam::Text(&skel)],
        )
        .await
    {
        Ok(Some(row)) => match (
            row.try_get_string("pubkey_hex64"),
            row.try_get_string("profile_slot"),
        ) {
            (Ok(pk), Ok(sl)) => Some((pk, sl)),
            _ => {
                let _ = tx.rollback().await;
                return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
            }
        },
        Ok(None) => None,
        Err(_) => {
            let _ = tx.rollback().await;
            return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
        }
    };
    if let Some((owner_pk, owner_slot)) = collision_owner {
        if owner_pk != caller_pk || owner_slot != slot {
            let _ = tx.rollback().await;
            return no_store_err(StatusCode::CONFLICT, ErrorCode::HandleAlreadyTaken);
        }
    }

    // 3. Check `confusable_skeleton` anti-squatting against all other registered handles/slots
    let confusable_rows = match tx
        .fetch_all(
            "SELECT pubkey_hex64, profile_slot FROM community_handles \
             WHERE confusable_skeleton = ?1",
            &[BindParam::Text(&conf)],
        )
        .await
    {
        Ok(rows) => rows,
        Err(_) => {
            let _ = tx.rollback().await;
            return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
        }
    };
    for row in confusable_rows {
        let (Ok(other_pk), Ok(other_slot)) = (
            row.try_get_string("pubkey_hex64"),
            row.try_get_string("profile_slot"),
        ) else {
            let _ = tx.rollback().await;
            return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
        };
        if other_pk != caller_pk || other_slot != slot {
            let _ = tx.rollback().await;
            return no_store_err(StatusCode::CONFLICT, ErrorCode::HandleReservedOrImpersonation);
        }
    }

    // 4. Inspect caller's existing `(pubkey_hex64, profile_slot)` row
    let existing_own = match tx
        .fetch_optional(
            "SELECT handle_normalized, handle_skeleton, confusable_skeleton, status, \
             rename_count_30d, last_renamed_at_unix, created_at_unix, updated_at_unix \
             FROM community_handles \
             WHERE pubkey_hex64 = ?1 AND profile_slot = ?2 \
             LIMIT 1",
            &[BindParam::Text(&caller_pk), BindParam::Text(slot)],
        )
        .await
    {
        Ok(opt) => opt,
        Err(_) => {
            let _ = tx.rollback().await;
            return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
        }
    };

    match existing_own {
        None => {
            // 4a. NEW INSERT ONLY: enforce atomic `COUNT(*) < PCA_PLATFORM_MAX_HANDLES` cap
            let current_count = match tx
                .fetch_scalar_i64("SELECT COUNT(*) FROM community_handles", &[])
                .await
            {
                Ok(c) => c,
                Err(_) => {
                    let _ = tx.rollback().await;
                    return no_store_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        ErrorCode::RelayUnreachable,
                    );
                }
            };
            if current_count < 0 || (current_count as u64) >= state.config.max_handles {
                let _ = tx.rollback().await;
                return no_store_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    ErrorCode::ProvisionRateLimited,
                );
            }

            if tx
                .execute(
                    "INSERT INTO community_handles \
                     (handle_normalized, handle_skeleton, confusable_skeleton, pubkey_hex64, \
                      profile_slot, status, lnurl_domain, lnurl_nostr_pubkey, reserved_until_unix, \
                      rename_count_30d, last_renamed_at_unix, created_at_unix, updated_at_unix) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL, 0, NULL, ?8, ?8)",
                    &[
                        BindParam::Text(&norm_handle),
                        BindParam::Text(&skel),
                        BindParam::Text(&conf),
                        BindParam::Text(&caller_pk),
                        BindParam::Text(slot),
                        BindParam::Text(desired_status),
                        BindParam::Text(domain),
                        BindParam::I64(now),
                    ],
                )
                .await
                .is_err()
            {
                let _ = tx.rollback().await;
                return no_store_err(StatusCode::CONFLICT, ErrorCode::HandleAlreadyTaken);
            }
        }
        Some(row) => {
            // 4b. EXISTING OWNER: allowed even when `COUNT(*) >= max_handles`!
            let (
                Ok(old_norm),
                Ok(old_skel),
                Ok(old_conf),
                Ok(old_status),
                Ok(old_count),
                Ok(old_last_renamed),
                Ok(old_created),
                Ok(old_updated),
            ) = (
                row.try_get_string("handle_normalized"),
                row.try_get_string("handle_skeleton"),
                row.try_get_string("confusable_skeleton"),
                row.try_get_string("status"),
                row.try_get_i32("rename_count_30d"),
                row.try_get_opt_i64("last_renamed_at_unix"),
                row.try_get_i64("created_at_unix"),
                row.try_get_i64("updated_at_unix"),
            ) else {
                let _ = tx.rollback().await;
                return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
            };

            if old_norm == norm_handle {
                // Preserve `updated_at_unix` on idempotent same-status sync so 24h active tenure isn't reset;
                // stamp `updated_at_unix = now` whenever toggling `active <-> reserved_pending_backup`.
                let next_updated = if old_status == desired_status {
                    old_updated
                } else {
                    now
                };
                if tx
                    .execute(
                        "UPDATE community_handles \
                         SET status = ?1, lnurl_domain = ?2, reserved_until_unix = NULL, updated_at_unix = ?3 \
                         WHERE pubkey_hex64 = ?4 AND profile_slot = ?5",
                        &[
                            BindParam::Text(desired_status),
                            BindParam::Text(domain),
                            BindParam::I64(next_updated),
                            BindParam::Text(&caller_pk),
                            BindParam::Text(slot),
                        ],
                    )
                    .await
                    .is_err()
                {
                    let _ = tx.rollback().await;
                    return no_store_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        ErrorCode::RelayUnreachable,
                    );
                }
            } else {
                // Rename: enforce `MAX_HANDLE_RENAMES_PER_30D (2)` rolling 30-day cap
                let rolling_window = (30 * SECONDS_PER_DAY) as i64;
                let within_window = old_last_renamed.is_some_and(|ts| {
                    let elapsed = now.saturating_sub(ts);
                    elapsed < 0 || elapsed < rolling_window
                });
                let effective_count: i32 = if within_window { old_count } else { 0 };
                if i64::from(effective_count) >= i64::from(MAX_HANDLE_RENAMES_PER_30D) {
                    let _ = tx.rollback().await;
                    return no_store_err(StatusCode::TOO_MANY_REQUESTS, ErrorCode::RelayRateLimited);
                }

                // Record 30-day cooldown on old handle ONLY if it was `active` for >= 24 h
                if old_skel != skel
                    && old_status == "active"
                    && now.saturating_sub(old_updated) >= PLATFORM_NIP05_COOLDOWN_MIN_ACTIVE_SECS
                {
                    let cooldown_until = now.saturating_add(PLATFORM_NIP05_COOLDOWN_DURATION_SECS);
                    if tx
                        .execute(
                            "INSERT INTO released_handle_cooldowns \
                             (handle_skeleton, confusable_skeleton, prior_pubkey_hex64, cooldown_until_unix) \
                             VALUES (?1, ?2, ?3, ?4) \
                             ON CONFLICT (handle_skeleton) DO UPDATE SET \
                             confusable_skeleton = excluded.confusable_skeleton, \
                             prior_pubkey_hex64 = excluded.prior_pubkey_hex64, \
                             cooldown_until_unix = excluded.cooldown_until_unix",
                            &[
                                BindParam::Text(&old_skel),
                                BindParam::Text(&old_conf),
                                BindParam::Text(&caller_pk),
                                BindParam::I64(cooldown_until),
                            ],
                        )
                        .await
                        .is_err()
                    {
                        let _ = tx.rollback().await;
                        return no_store_err(
                            StatusCode::SERVICE_UNAVAILABLE,
                            ErrorCode::RelayUnreachable,
                        );
                    }
                }

                if tx
                    .execute(
                        "DELETE FROM community_handles \
                         WHERE pubkey_hex64 = ?1 AND profile_slot = ?2",
                        &[BindParam::Text(&caller_pk), BindParam::Text(slot)],
                    )
                    .await
                    .is_err()
                {
                    let _ = tx.rollback().await;
                    return no_store_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        ErrorCode::RelayUnreachable,
                    );
                }

                if tx
                    .execute(
                        "INSERT INTO community_handles \
                         (handle_normalized, handle_skeleton, confusable_skeleton, pubkey_hex64, \
                          profile_slot, status, lnurl_domain, lnurl_nostr_pubkey, reserved_until_unix, \
                          rename_count_30d, last_renamed_at_unix, created_at_unix, updated_at_unix) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL, ?8, ?9, ?10, ?11)",
                        &[
                            BindParam::Text(&norm_handle),
                            BindParam::Text(&skel),
                            BindParam::Text(&conf),
                            BindParam::Text(&caller_pk),
                            BindParam::Text(slot),
                            BindParam::Text(desired_status),
                            BindParam::Text(domain),
                            BindParam::I32(effective_count + 1),
                            BindParam::OptI64(Some(now)),
                            BindParam::I64(old_created),
                            BindParam::I64(now),
                        ],
                    )
                    .await
                    .is_err()
                {
                    let _ = tx.rollback().await;
                    return no_store_err(StatusCode::CONFLICT, ErrorCode::HandleAlreadyTaken);
                }
            }
        }
    }

    if tx.commit().await.is_err() {
        return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
    }

    no_store_json(
        StatusCode::OK,
        serde_json::json!({
            "handle": norm_handle,
            "slot": slot,
            "domain": domain,
            "nip05": format!("{norm_handle}@{domain}"),
            "expose_public_nip05": req.expose_public_nip05,
            "status": desired_status,
        }),
    )
}

/// Authenticated self-service handle release endpoint:
/// `DELETE /api/v1/platform/nip05/{slot}` (`slot` in `{"personal", "shop"}`, `SEC-FC-11`).
/// Records a 30-day `released_handle_cooldowns` tombstone ONLY if the handle was `active`
/// for `>= 24 h` (preventing instant claim+delete cooldown griefing).
async fn platform_nip05_delete_handler(
    State(state): State<Arc<PlatformNip05State>>,
    Path(raw_slot): Path<String>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    body: Bytes,
) -> Response {
    let Some(slot) = validate_path_slot(&raw_slot) else {
        return no_store_err(StatusCode::BAD_REQUEST, ErrorCode::HandleFormatInvalid);
    };

    let now = state.clock.now_unix();
    let ip_key = extract_public_discovery_ip_key(
        &headers,
        connect_info.map(|Extension(ci)| ci),
        Some(state.config.trusted_proxy_ip),
    );
    if let Err(retry_after) = consume_rate_limit(&state.mutation_ip_limiter, &ip_key, now) {
        return rate_limited_response(retry_after);
    }

    if !body.is_empty() {
        return no_store_err(StatusCode::BAD_REQUEST, ErrorCode::HandleFormatInvalid);
    }

    let expected_path = format!("/api/v1/platform/nip05/{slot}");
    let auth_ev = match verify_nip98_envelope_and_sig(
        &headers,
        now,
        &state.platform_https_origin,
        "DELETE",
        &expected_path,
        None,
        ErrorCode::RelayAuthChallengeFailed,
    ) {
        Ok(ev) => ev,
        Err((status, _)) => return no_store_err(status, ErrorCode::RelayAuthChallengeFailed),
    };

    let replay_ok = state
        .nip98_replay_cache
        .lock()
        .is_ok_and(|mut cache| cache.try_record(&auth_ev.id, now));
    if !replay_ok {
        return no_store_err(StatusCode::UNAUTHORIZED, ErrorCode::RelayAuthChallengeFailed);
    }

    let caller_pk = auth_ev.pubkey;
    if let Err(retry_after) = consume_rate_limit(&state.mutation_pubkey_limiter, &caller_pk, now) {
        return rate_limited_response(retry_after);
    }

    let domain = &state.config.platform_domain;
    let Ok(mut tx) = state.pool.begin_write_tx().await else {
        return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
    };

    let existing = match tx
        .fetch_optional(
            "SELECT handle_normalized, handle_skeleton, confusable_skeleton, status, updated_at_unix \
             FROM community_handles \
             WHERE pubkey_hex64 = ?1 AND profile_slot = ?2 AND lnurl_domain = ?3 \
             LIMIT 1",
            &[
                BindParam::Text(&caller_pk),
                BindParam::Text(slot),
                BindParam::Text(domain),
            ],
        )
        .await
    {
        Ok(opt) => opt,
        Err(_) => {
            let _ = tx.rollback().await;
            return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
        }
    };

    let Some(row) = existing else {
        let _ = tx.rollback().await;
        return no_store_json(
            StatusCode::OK,
            serde_json::json!({
                "released": false,
                "slot": slot,
                "cooldown_recorded": false,
            }),
        );
    };

    let (Ok(old_norm), Ok(old_skel), Ok(old_conf), Ok(old_status), Ok(old_updated)) = (
        row.try_get_string("handle_normalized"),
        row.try_get_string("handle_skeleton"),
        row.try_get_string("confusable_skeleton"),
        row.try_get_string("status"),
        row.try_get_i64("updated_at_unix"),
    ) else {
        let _ = tx.rollback().await;
        return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
    };

    if tx
        .execute(
            "DELETE FROM community_handles \
             WHERE pubkey_hex64 = ?1 AND profile_slot = ?2 AND lnurl_domain = ?3",
            &[
                BindParam::Text(&caller_pk),
                BindParam::Text(slot),
                BindParam::Text(domain),
            ],
        )
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
    }

    let cooldown_recorded = old_status == "active"
        && now.saturating_sub(old_updated) >= PLATFORM_NIP05_COOLDOWN_MIN_ACTIVE_SECS;
    if cooldown_recorded {
        let cooldown_until = now.saturating_add(PLATFORM_NIP05_COOLDOWN_DURATION_SECS);
        if tx
            .execute(
                "INSERT INTO released_handle_cooldowns \
                 (handle_skeleton, confusable_skeleton, prior_pubkey_hex64, cooldown_until_unix) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT (handle_skeleton) DO UPDATE SET \
                 confusable_skeleton = excluded.confusable_skeleton, \
                 prior_pubkey_hex64 = excluded.prior_pubkey_hex64, \
                 cooldown_until_unix = excluded.cooldown_until_unix",
                &[
                    BindParam::Text(&old_skel),
                    BindParam::Text(&old_conf),
                    BindParam::Text(&caller_pk),
                    BindParam::I64(cooldown_until),
                ],
            )
            .await
            .is_err()
        {
            let _ = tx.rollback().await;
            return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
        }
    }

    if tx.commit().await.is_err() {
        return no_store_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable);
    }

    no_store_json(
        StatusCode::OK,
        serde_json::json!({
            "released": true,
            "slot": slot,
            "handle": old_norm,
            "cooldown_recorded": cooldown_recorded,
        }),
    )
}

/// Dedicated `platform_nip05` liveness probe (`GET /healthz`).
async fn platform_health_live() -> Response {
    no_store_json(
        StatusCode::OK,
        serde_json::json!({
            "status": "live",
            "mode": "platform_nip05",
        }),
    )
}

/// Dedicated `platform_nip05` readiness probe (`GET /readyz`, `SEC-FC-11`):
/// verifies DB connectivity, `community_handles` table readability, and `!redaction_halt`
/// (deliberately NOT checking `RelayBootConfig` or `blossom_blobs`).
async fn platform_health_ready(State(state): State<Arc<PlatformNip05State>>) -> Response {
    let db_ok = state.pool.fetch_scalar_i32("SELECT 1", &[]).await.is_ok();
    let handles_ok = if db_ok {
        state
            .pool
            .fetch_optional_scalar_i32("SELECT 1 FROM community_handles LIMIT 1", &[])
            .await
            .is_ok()
    } else {
        false
    };
    let redaction_halt = state.redaction_gate.is_redaction_halt_tripped();
    let db_backend = state.pool.backend_name();

    if db_ok && handles_ok && !redaction_halt {
        no_store_json(
            StatusCode::OK,
            serde_json::json!({
                "status": "ready",
                "mode": "platform_nip05",
                "redaction_halt": false,
                "db_backend": db_backend,
            }),
        )
    } else {
        no_store_json(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({
                "status": "not_ready",
                "mode": "platform_nip05",
                "redaction_halt": redaction_halt,
                "db_backend": db_backend,
            }),
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::db::init_sqlite_pool;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use core_custody::SeparatedKeyVault;
    use http_body_util::BodyExt;
    use std::net::{IpAddr, Ipv4Addr};
    use test_doubles::{SeededDeterministicRng, VirtualClock};
    use tower::ServiceExt;

    fn encode_b64_standard(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        let mut chunks = bytes.chunks_exact(3);
        for c in &mut chunks {
            let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
        let rem = chunks.remainder();
        if rem.len() == 1 {
            let n = (rem[0] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        } else if rem.len() == 2 {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        out
    }

    fn test_boot_config(max_handles: u64) -> PlatformNip05BootConfig {
        PlatformNip05BootConfig {
            platform_domain: "getkijiji.com".to_string(),
            trusted_proxy_ip: IpAddr::V4(Ipv4Addr::new(172, 30, 0, 2)),
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)),
            max_handles,
        }
    }

    fn sign_nip98_auth_header(
        vault: &SeparatedKeyVault,
        created_at: i64,
        method: &str,
        full_url: &str,
        body_bytes: Option<&[u8]>,
        nonce: &str,
    ) -> String {
        let mut tags = vec![
            vec!["method".to_string(), method.to_string()],
            vec!["u".to_string(), full_url.to_string()],
            vec!["nonce".to_string(), nonce.to_string()],
        ];
        if let Some(b) = body_bytes {
            tags.push(vec!["payload".to_string(), sha256_hex(b)]);
        }
        let ev = vault
            .sign_nostr_event(created_at, 27235, tags, String::new(), "t-pn-nip98")
            .unwrap();
        let json = serde_json::to_string(&ev).unwrap();
        format!("Nostr {}", encode_b64_standard(json.as_bytes()))
    }

    async fn read_json(resp: Response) -> serde_json::Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn req_with_proxy(
        method: Method,
        uri: &str,
        client_ip: &str,
        auth_hdr: Option<String>,
        body: Vec<u8>,
    ) -> Request<Body> {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("x-forwarded-for", client_ip)
            .header("content-type", "application/json");
        if let Some(auth) = auth_hdr {
            builder = builder.header(header::AUTHORIZATION, auth);
        }
        let mut req = builder.body(Body::from(body)).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((
                Ipv4Addr::new(172, 30, 0, 2),
                44321,
            ))));
        req
    }

    #[tokio::test]
    async fn platform_nip05_lookup_zero_enumeration_opt_in_out_and_isolated_routes() {
        let clock = Arc::new(VirtualClock::new(1_800_000_000));
        let rng = Arc::new(SeededDeterministicRng::new(42_001));
        let alice = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-alice").unwrap();
        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let state = PlatformNip05State::new(
            pool,
            test_boot_config(100_000),
            Arc::new(RedactionGate::new()),
            clock.clone(),
        );
        let app = build_platform_nip05_router(state);

        // 1. Disallowed relay/Blossom/admin routes MUST return 404
        for forbidden_path in [
            "/ws",
            "/admin/",
            "/admin/login",
            "/blossom/upload",
            "/upload",
            "/media/deadbeef",
            "/api/v1/handles/personal",
            "/metrics",
            "/",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(forbidden_path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "path {forbidden_path} must return 404 in platform_nip05 mode"
            );
        }

        // 2. Opt-in registration (`expose_public_nip05: true`) -> active & publicly discoverable
        let put_body = br#"{"handle":"Alice","expose_public_nip05":true,"slot":"personal"}"#.to_vec();
        let auth = sign_nip98_auth_header(
            &alice,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            Some(&put_body),
            "n1",
        );
        let put_resp = app
            .clone()
            .oneshot(req_with_proxy(
                Method::PUT,
                "/api/v1/platform/nip05/personal",
                "198.51.100.10",
                Some(auth),
                put_body,
            ))
            .await
            .unwrap();
        assert_eq!(put_resp.status(), StatusCode::OK);
        assert_eq!(
            put_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let put_json = read_json(put_resp).await;
        assert_eq!(put_json["handle"], "alice");
        assert_eq!(put_json["status"], "active");
        assert_eq!(put_json["nip05"], "alice@getkijiji.com");

        // Lookup active handle -> 200 OK {"names":{"alice":"<hex64>"}} + required headers
        let get_ok = app
            .clone()
            .oneshot(req_with_proxy(
                Method::GET,
                "/.well-known/nostr.json?name=alice",
                "198.51.100.11",
                None,
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(get_ok.status(), StatusCode::OK);
        assert_eq!(
            get_ok
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "*"
        );
        assert_eq!(
            get_ok.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=60"
        );
        assert_eq!(
            get_ok
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap(),
            "nosniff"
        );
        assert_eq!(
            read_json(get_ok).await,
            serde_json::json!({ "names": { "alice": alice.nostr_pubkey_hex64() } })
        );

        // 3. Opt-out (`expose_public_nip05: false`) -> status='reserved_pending_backup' -> uniform {"names":{}}
        let opt_out_body = br#"{"handle":"alice","expose_public_nip05":false}"#.to_vec();
        let auth_out = sign_nip98_auth_header(
            &alice,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            Some(&opt_out_body),
            "n2",
        );
        let out_resp = app
            .clone()
            .oneshot(req_with_proxy(
                Method::PUT,
                "/api/v1/platform/nip05/personal",
                "198.51.100.10",
                Some(auth_out),
                opt_out_body,
            ))
            .await
            .unwrap();
        assert_eq!(out_resp.status(), StatusCode::OK);
        assert_eq!(read_json(out_resp).await["status"], "reserved_pending_backup");

        // Zero-enumeration uniform 200 OK {"names":{}} for opted-out, unknown, missing, wildcard, malformed
        for uri in [
            "/.well-known/nostr.json?name=alice",
            "/.well-known/nostr.json?name=nobody",
            "/.well-known/nostr.json",
            "/.well-known/nostr.json?name=*",
            "/.well-known/nostr.json?name=admin",
            "/.well-known/nostr.json?name=a",
            "/.well-known/nostr.json?name=bad%20handle!",
        ] {
            let r = app
                .clone()
                .oneshot(req_with_proxy(Method::GET, uri, "198.51.100.12", None, vec![]))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "uri={uri}");
            assert_eq!(
                r.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
                "*"
            );
            assert_eq!(
                r.headers().get(header::CACHE_CONTROL).unwrap(),
                "public, max-age=60"
            );
            assert_eq!(
                r.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
                "nosniff"
            );
            assert_eq!(
                read_json(r).await,
                serde_json::json!({ "names": {} }),
                "uri={uri}"
            );
        }
    }

    #[tokio::test]
    async fn platform_nip05_nip98_binding_replay_body_slot_and_antisquatting_guards() {
        let clock = Arc::new(VirtualClock::new(1_800_010_000));
        let rng = Arc::new(SeededDeterministicRng::new(42_002));
        let alice = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-a2").unwrap();
        let bob = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-b2").unwrap();
        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let state = PlatformNip05State::new(
            pool,
            test_boot_config(100_000),
            Arc::new(RedactionGate::new()),
            clock.clone(),
        );
        let app = build_platform_nip05_router(state);

        // 1. Slot mismatch between path and optional JSON "slot" -> 400
        let mismatch_body = br#"{"handle":"mamagrace","expose_public_nip05":true,"slot":"shop"}"#.to_vec();
        let auth_m = sign_nip98_auth_header(
            &alice,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            Some(&mismatch_body),
            "m1",
        );
        let r_m = app
            .clone()
            .oneshot(req_with_proxy(
                Method::PUT,
                "/api/v1/platform/nip05/personal",
                "198.51.100.20",
                Some(auth_m),
                mismatch_body,
            ))
            .await
            .unwrap();
        assert_eq!(r_m.status(), StatusCode::BAD_REQUEST);

        // 2. Wrong path / wrong `u` tag (path-bound check!) -> 401
        let body_ok = br#"{"handle":"mamagrace","expose_public_nip05":true}"#.to_vec();
        let auth_wrong_u = sign_nip98_auth_header(
            &alice,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/shop",
            Some(&body_ok),
            "m2",
        );
        let r_wu = app
            .clone()
            .oneshot(req_with_proxy(
                Method::PUT,
                "/api/v1/platform/nip05/personal",
                "198.51.100.20",
                Some(auth_wrong_u),
                body_ok.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(r_wu.status(), StatusCode::UNAUTHORIZED);

        // 3. `x`-only tag without mandatory `payload` tag -> 401
        let ev_x_only = alice
            .sign_nostr_event(
                clock.now_unix(),
                27235,
                vec![
                    vec!["method".to_string(), "PUT".to_string()],
                    vec![
                        "u".to_string(),
                        "https://getkijiji.com/api/v1/platform/nip05/personal".to_string(),
                    ],
                    vec!["x".to_string(), sha256_hex(&body_ok)],
                ],
                String::new(),
                "t-x-only",
            )
            .unwrap();
        let auth_x_only = format!(
            "Nostr {}",
            encode_b64_standard(serde_json::to_string(&ev_x_only).unwrap().as_bytes())
        );
        let r_x = app
            .clone()
            .oneshot(req_with_proxy(
                Method::PUT,
                "/api/v1/platform/nip05/personal",
                "198.51.100.20",
                Some(auth_x_only),
                body_ok.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(r_x.status(), StatusCode::UNAUTHORIZED);

        // 4. Valid claim by Alice succeeds, replay of exact same NIP-98 event fails with 401!
        let auth_claim = sign_nip98_auth_header(
            &alice,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            Some(&body_ok),
            "m3",
        );
        let r_ok = app
            .clone()
            .oneshot(req_with_proxy(
                Method::PUT,
                "/api/v1/platform/nip05/personal",
                "198.51.100.20",
                Some(auth_claim.clone()),
                body_ok.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);

        let r_replay = app
            .clone()
            .oneshot(req_with_proxy(
                Method::PUT,
                "/api/v1/platform/nip05/personal",
                "198.51.100.20",
                Some(auth_claim),
                body_ok,
            ))
            .await
            .unwrap();
        assert_eq!(r_replay.status(), StatusCode::UNAUTHORIZED);

        // 5. Reserved handle rejected (403)
        let reserved_body = br#"{"handle":"adm1n","expose_public_nip05":true}"#.to_vec();
        let auth_res = sign_nip98_auth_header(
            &bob,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            Some(&reserved_body),
            "b1",
        );
        let r_res = app
            .clone()
            .oneshot(req_with_proxy(
                Method::PUT,
                "/api/v1/platform/nip05/personal",
                "198.51.100.21",
                Some(auth_res),
                reserved_body,
            ))
            .await
            .unwrap();
        assert_eq!(r_res.status(), StatusCode::FORBIDDEN);

        // 6. `handle_skeleton` collision (`mama.grace`) rejected (409 HandleAlreadyTaken)
        let skel_body = br#"{"handle":"mama.grace","expose_public_nip05":true}"#.to_vec();
        let auth_skel = sign_nip98_auth_header(
            &bob,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            Some(&skel_body),
            "b2",
        );
        let r_skel = app
            .clone()
            .oneshot(req_with_proxy(
                Method::PUT,
                "/api/v1/platform/nip05/personal",
                "198.51.100.21",
                Some(auth_skel),
                skel_body,
            ))
            .await
            .unwrap();
        assert_eq!(r_skel.status(), StatusCode::CONFLICT);
        assert_eq!(read_json(r_skel).await["error"], "HANDLE_ALREADY_TAKEN");

        // 7. `confusable_skeleton` anti-squatting (`m4magr4ce`) rejected (409 HandleReservedOrImpersonation)
        let conf_body = br#"{"handle":"m4magr4ce","expose_public_nip05":true}"#.to_vec();
        let auth_conf = sign_nip98_auth_header(
            &bob,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            Some(&conf_body),
            "b3",
        );
        let r_conf = app
            .clone()
            .oneshot(req_with_proxy(
                Method::PUT,
                "/api/v1/platform/nip05/personal",
                "198.51.100.21",
                Some(auth_conf),
                conf_body,
            ))
            .await
            .unwrap();
        assert_eq!(r_conf.status(), StatusCode::CONFLICT);
        assert_eq!(
            read_json(r_conf).await["error"],
            "HANDLE_RESERVED_OR_IMPERSONATION"
        );

        // 8. Oversized body (> 4 KiB) rejected before auth/parse (413)
        let huge_body = vec![b'a'; PLATFORM_NIP05_MAX_BODY_BYTES + 1];
        let r_huge = app
            .clone()
            .oneshot(req_with_proxy(
                Method::PUT,
                "/api/v1/platform/nip05/personal",
                "198.51.100.22",
                None,
                huge_body,
            ))
            .await
            .unwrap();
        assert_eq!(r_huge.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn platform_nip05_max_handles_cap_allows_existing_owner_updates_and_enforces_rename_limit() {
        let clock = Arc::new(VirtualClock::new(1_800_020_000));
        let rng = Arc::new(SeededDeterministicRng::new(42_003));
        let alice = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-a3").unwrap();
        let bob = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-b3").unwrap();
        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        // Global cap = 1 handle!
        let state = PlatformNip05State::new(
            pool,
            test_boot_config(1),
            Arc::new(RedactionGate::new()),
            clock.clone(),
        );
        let app = build_platform_nip05_router(state);

        // 1. Alice claims the 1 allowed slot
        let b1 = br#"{"handle":"kofi","expose_public_nip05":true}"#.to_vec();
        let a1 = sign_nip98_auth_header(
            &alice,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            Some(&b1),
            "c1",
        );
        assert_eq!(
            app.clone()
                .oneshot(req_with_proxy(
                    Method::PUT,
                    "/api/v1/platform/nip05/personal",
                    "198.51.100.30",
                    Some(a1),
                    b1,
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // 2. Bob's NEW insert fails closed (503 PROVISION_RATE_LIMITED) because cap == 1 is reached
        let bb = br#"{"handle":"zuri","expose_public_nip05":true}"#.to_vec();
        let ab = sign_nip98_auth_header(
            &bob,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            Some(&bb),
            "c2",
        );
        let r_bob = app
            .clone()
            .oneshot(req_with_proxy(
                Method::PUT,
                "/api/v1/platform/nip05/personal",
                "198.51.100.31",
                Some(ab),
                bb,
            ))
            .await
            .unwrap();
        assert_eq!(r_bob.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(read_json(r_bob).await["error"], "PROVISION_RATE_LIMITED");

        // 3. Existing owner Alice CAN still toggle opt-out & rename (up to 2 renames/30d) while full!
        let b_toggle = br#"{"handle":"kofi","expose_public_nip05":false}"#.to_vec();
        let a_toggle = sign_nip98_auth_header(
            &alice,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            Some(&b_toggle),
            "c3",
        );
        assert_eq!(
            app.clone()
                .oneshot(req_with_proxy(
                    Method::PUT,
                    "/api/v1/platform/nip05/personal",
                    "198.51.100.30",
                    Some(a_toggle),
                    b_toggle,
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Rename 1 & 2 succeed; Rename 3 within 30 days hits 429 RELAY_RATE_LIMITED
        for (idx, new_handle, expected_status) in [
            ("r1", "kofi.two", StatusCode::OK),
            ("r2", "kofi.three", StatusCode::OK),
            ("r3", "kofi.four", StatusCode::TOO_MANY_REQUESTS),
        ] {
            let body = format!(r#"{{"handle":"{new_handle}","expose_public_nip05":true}}"#)
                .into_bytes();
            let auth = sign_nip98_auth_header(
                &alice,
                clock.now_unix(),
                "PUT",
                "https://getkijiji.com/api/v1/platform/nip05/personal",
                Some(&body),
                idx,
            );
            let resp = app
                .clone()
                .oneshot(req_with_proxy(
                    Method::PUT,
                    "/api/v1/platform/nip05/personal",
                    "198.51.100.30",
                    Some(auth),
                    body,
                ))
                .await
                .unwrap();
            assert_eq!(resp.status(), expected_status, "rename={new_handle}");
        }

        // Existing owner Alice can DELETE while full, freeing the 1 slot for Bob!
        let a_del = sign_nip98_auth_header(
            &alice,
            clock.now_unix(),
            "DELETE",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            None,
            "d1",
        );
        let r_del = app
            .clone()
            .oneshot(req_with_proxy(
                Method::DELETE,
                "/api/v1/platform/nip05/personal",
                "198.51.100.30",
                Some(a_del),
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(r_del.status(), StatusCode::OK);
        assert_eq!(
            r_del.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let del_json = read_json(r_del).await;
        assert_eq!(del_json["released"], true);
        // Active < 24h -> NO cooldown recorded!
        assert_eq!(del_json["cooldown_recorded"], false);

        // Bob can now claim `kofi.three` immediately (no handle-burning cooldown griefing!)
        let bb2 = br#"{"handle":"kofi.three","expose_public_nip05":true}"#.to_vec();
        let ab2 = sign_nip98_auth_header(
            &bob,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            Some(&bb2),
            "b-free",
        );
        assert_eq!(
            app.clone()
                .oneshot(req_with_proxy(
                    Method::PUT,
                    "/api/v1/platform/nip05/personal",
                    "198.51.100.31",
                    Some(ab2),
                    bb2,
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn platform_nip05_delete_records_30d_cooldown_strictly_after_24h_active() {
        let clock = Arc::new(VirtualClock::new(1_800_050_000));
        let rng = Arc::new(SeededDeterministicRng::new(42_004));
        let alice = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-a4").unwrap();
        let bob = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-b4").unwrap();
        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let state = PlatformNip05State::new(
            pool,
            test_boot_config(100_000),
            Arc::new(RedactionGate::new()),
            clock.clone(),
        );
        let app = build_platform_nip05_router(state);

        // Alice claims `amina` as active
        let b1 = br#"{"handle":"amina","expose_public_nip05":true}"#.to_vec();
        let a1 = sign_nip98_auth_header(
            &alice,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/shop",
            Some(&b1),
            "cd1",
        );
        assert_eq!(
            app.clone()
                .oneshot(req_with_proxy(
                    Method::PUT,
                    "/api/v1/platform/nip05/shop",
                    "198.51.100.40",
                    Some(a1),
                    b1,
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Advance >= 24h (86_400 s)
        clock.advance_seconds(86_400);

        // Alice releases `amina` -> 30-day cooldown MUST be recorded
        let a_del = sign_nip98_auth_header(
            &alice,
            clock.now_unix(),
            "DELETE",
            "https://getkijiji.com/api/v1/platform/nip05/shop",
            None,
            "cd2",
        );
        let r_del = app
            .clone()
            .oneshot(req_with_proxy(
                Method::DELETE,
                "/api/v1/platform/nip05/shop",
                "198.51.100.40",
                Some(a_del),
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(r_del.status(), StatusCode::OK);
        assert_eq!(read_json(r_del).await["cooldown_recorded"], true);

        // Bob is blocked from claiming `amina` (or confusable `am1na`) during 30d cooldown
        for attempt in ["amina", "am1na"] {
            let body = format!(r#"{{"handle":"{attempt}","expose_public_nip05":true}}"#).into_bytes();
            let auth = sign_nip98_auth_header(
                &bob,
                clock.now_unix(),
                "PUT",
                "https://getkijiji.com/api/v1/platform/nip05/shop",
                Some(&body),
                attempt,
            );
            let r = app
                .clone()
                .oneshot(req_with_proxy(
                    Method::PUT,
                    "/api/v1/platform/nip05/shop",
                    "198.51.100.41",
                    Some(auth),
                    body,
                ))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::CONFLICT, "attempt={attempt}");
            assert_eq!(read_json(r).await["error"], "HANDLE_RESERVED_OR_IMPERSONATION");
        }

        // Advance past 30d cooldown -> Bob can now claim `amina` cleanly!
        clock.advance_seconds(PLATFORM_NIP05_COOLDOWN_DURATION_SECS + 1);
        let b_after = br#"{"handle":"amina","expose_public_nip05":true}"#.to_vec();
        let a_after = sign_nip98_auth_header(
            &bob,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/shop",
            Some(&b_after),
            "cd-after",
        );
        assert_eq!(
            app.clone()
                .oneshot(req_with_proxy(
                    Method::PUT,
                    "/api/v1/platform/nip05/shop",
                    "198.51.100.41",
                    Some(a_after),
                    b_after,
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn platform_nip05_rate_limits_discovery_put_and_delete_with_retry_after() {
        let clock = Arc::new(VirtualClock::new(1_800_100_000));
        let rng = Arc::new(SeededDeterministicRng::new(42_005));
        let alice = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-a5").unwrap();
        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let state = PlatformNip05State::new_with_custom_limits(
            pool,
            test_boot_config(100_000),
            Arc::new(RedactionGate::new()),
            clock.clone(),
            100,
            2, // discovery: 2 req / 60s
            2, // mutation: 2 req / 3600s
            100,
        );
        let app = build_platform_nip05_router(state);

        // 1. Discovery rate limit returns 429 + Retry-After on 3rd request from same XFF IP
        for i in 0..3 {
            let r = app
                .clone()
                .oneshot(req_with_proxy(
                    Method::GET,
                    "/.well-known/nostr.json?name=alice",
                    "203.0.113.5",
                    None,
                    vec![],
                ))
                .await
                .unwrap();
            if i < 2 {
                assert_eq!(r.status(), StatusCode::OK);
            } else {
                assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
                assert!(r.headers().contains_key(header::RETRY_AFTER));
            }
        }

        // 2. Mutation per-pubkey rate limit across distinct IPs hits 429 on 3rd PUT/DELETE
        for (i, ip) in ["203.0.113.10", "203.0.113.11", "203.0.113.12"]
            .iter()
            .enumerate()
        {
            let auth = sign_nip98_auth_header(
                &alice,
                clock.now_unix(),
                "DELETE",
                "https://getkijiji.com/api/v1/platform/nip05/personal",
                None,
                &format!("rl-{i}"),
            );
            let r = app
                .clone()
                .oneshot(req_with_proxy(
                    Method::DELETE,
                    "/api/v1/platform/nip05/personal",
                    ip,
                    Some(auth),
                    vec![],
                ))
                .await
                .unwrap();
            if i < 2 {
                assert_eq!(r.status(), StatusCode::OK);
            } else {
                assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
                assert!(r.headers().contains_key(header::RETRY_AFTER));
                assert_eq!(r.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
            }
        }
    }

    #[tokio::test]
    async fn platform_nip05_healthz_and_readyz_reflect_db_handles_and_redaction_halt() {
        let clock = Arc::new(VirtualClock::new(1_800_200_000));
        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let redaction_gate = Arc::new(RedactionGate::new());
        let state = PlatformNip05State::new(
            pool.clone(),
            test_boot_config(100_000),
            redaction_gate.clone(),
            clock,
        );
        let app = build_platform_nip05_router(state);

        let hz = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hz.status(), StatusCode::OK);
        assert_eq!(read_json(hz).await["mode"], "platform_nip05");

        let rz_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rz_ok.status(), StatusCode::OK);
        let rz_body = read_json(rz_ok).await;
        assert_eq!(rz_body["status"], "ready");
        assert_eq!(rz_body["mode"], "platform_nip05");
        assert_eq!(rz_body["redaction_halt"], false);

        // Trip RedactionGate circuit breaker -> /readyz MUST fail closed with 503!
        let _ = redaction_gate.emit(core_ports::StructuredTelemetryRecord {
            timestamp_unix: 1_800_200_001,
            level: core_ports::TelemetryLevel::Error,
            module_boundary: "test".to_string(),
            trace_id: "t-halt".to_string(),
            error_code: None,
            build_commit_sha: "test".to_string(),
            component: "platform_nip05".to_string(),
            sanitized_context: std::collections::BTreeMap::from([(
                "email".to_string(),
                "leak@example.com".to_string(),
            )]),
        });
        assert!(redaction_gate.is_redaction_halt_tripped());
        let rz_halt = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rz_halt.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(read_json(rz_halt).await["redaction_halt"], true);
    }

    #[tokio::test]
    async fn platform_nip05_bounded_rate_map_saturation_eviction_and_opt_out_toggle_cooldown_griefing_guard()
    {
        // 1. BoundedWindowRateLimiter fails closed at cap and recovers after 24h TTL expiry
        let mut lim = BoundedWindowRateLimiter::new(5, 60, 2, PLATFORM_NIP05_RATE_LIMITER_TTL_SECS);
        assert!(lim.try_consume("ip-1", 1_000).is_ok());
        assert!(lim.try_consume("ip-2", 1_010).is_ok());
        assert!(lim.try_consume("ip-3", 1_020).is_err());
        // Advance past 24h TTL for ip-1 -> ip-1 evicted, ip-3 now admitted!
        assert!(lim.try_consume("ip-3", 1_000 + PLATFORM_NIP05_RATE_LIMITER_TTL_SECS).is_ok());

        // 2. Opt-out for 48h -> toggle active -> delete 1s later MUST NOT record 30d cooldown!
        let clock = Arc::new(VirtualClock::new(1_800_300_000));
        let rng = Arc::new(SeededDeterministicRng::new(42_006));
        let alice = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-a6").unwrap();
        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let state = PlatformNip05State::new(
            pool,
            test_boot_config(100_000),
            Arc::new(RedactionGate::new()),
            clock.clone(),
        );
        let app = build_platform_nip05_router(state);

        let b_opt_out = br#"{"handle":"nduta","expose_public_nip05":false}"#.to_vec();
        let a_opt_out = sign_nip98_auth_header(
            &alice,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            Some(&b_opt_out),
            "g1",
        );
        assert_eq!(
            app.clone()
                .oneshot(req_with_proxy(
                    Method::PUT,
                    "/api/v1/platform/nip05/personal",
                    "198.51.100.60",
                    Some(a_opt_out),
                    b_opt_out,
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        clock.advance_seconds(2 * 86_400);

        let b_opt_in = br#"{"handle":"nduta","expose_public_nip05":true}"#.to_vec();
        let a_opt_in = sign_nip98_auth_header(
            &alice,
            clock.now_unix(),
            "PUT",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            Some(&b_opt_in),
            "g2",
        );
        assert_eq!(
            app.clone()
                .oneshot(req_with_proxy(
                    Method::PUT,
                    "/api/v1/platform/nip05/personal",
                    "198.51.100.60",
                    Some(a_opt_in),
                    b_opt_in,
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        clock.advance_seconds(1);
        let a_del = sign_nip98_auth_header(
            &alice,
            clock.now_unix(),
            "DELETE",
            "https://getkijiji.com/api/v1/platform/nip05/personal",
            None,
            "g3",
        );
        let r_del = app
            .clone()
            .oneshot(req_with_proxy(
                Method::DELETE,
                "/api/v1/platform/nip05/personal",
                "198.51.100.60",
                Some(a_del),
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(r_del.status(), StatusCode::OK);
        assert_eq!(read_json(r_del).await["cooldown_recorded"], false);
    }
}
