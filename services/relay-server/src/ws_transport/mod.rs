//! Tier-2 Axum WebSocket Transport, SQLite WAL EventStore & Embedded Blossom HTTP Handler
//! (`services/relay-server/src/ws_transport/mod.rs`, `ADR-0004` Option B).
//!
//! Hardened against `SEC-P4S1-01`..`13` and `CR-P4S1-01`..`12`:
//! - Per-connection SQLite WAL/synchronous/foreign_keys/busy_timeout via `SqliteConnectOptions`
//! - Exact origin-bound `NIP-98`/`BUD-11` Blossom auth + body SHA-256 binding + 120s replay cache
//! - Zero unauthenticated Blossom existence/class/denylist oracles + `409 Conflict` on SHA collision
//! - Fail-closed raw `application/pdf` quarantine until jailed `pdf-sanitizer-worker` flattening
//! - Atomic SQLite transactions on Blossom delete, denylist purge, and 90d Class B-2 GC (`0` swallowed errors)
//! - Relay-side `kind:39000..=39003`/`13534`/`8`/`30009` governance gates, `NIP-99` Decision A1/A5 enforcement,
//!   `NIP-40` expiration persistence/filtering, `kind:1059` ephemeral gift-wrap + single-recipient isolation,
//!   bounded WS channels (`64`), max WS frame (`64 KiB`), RAII socket-counter drop guard, and race-free backfill!

use crate::{
    live_revocation::LiveSubscriptionRegistry,
    sovereign_export::parse_nip40_expiration,
    startup_preflight::{extract_strict_origin_host, run_startup_preflight, RelayServerConfig},
    tombstone_ledger::{is_tombstoned, record_tombstone_in_tx, TombstoneArtifactType},
};
use adapter_blossom_security::assert_image_metadata_clean;
use axum::{
    body::Bytes,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        DefaultBodyLimit, Path, State,
    },
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, put},
    Json, Router,
};
use core_custody::{is_canonical_lower_hex, verify_nostr_event_signature};
use core_ports::{ClockPort, EntropyPort};
use core_protocol_engine::{
    channel_acl::{
        can_read_event_for_pubkey, check_event_channel_writes, check_governance_kind_write,
        check_news_and_calendar_write, extract_event_channel_scopes, ChannelAclPolicy,
        KIND_NIP59_GIFT_WRAP,
    },
    commerce::validate_nip99_marketplace_event,
    directory_and_gps::enforce_zero_gps_on_event,
    moderation_and_blossom::{
        is_class_b2_hard_ttl_expired, sha256_hex, validate_media_bytes_and_mime,
        validate_static_pdf_no_active_objects, verify_delete_capability_token,
    },
    nip42::verify_nip42_auth_event,
    scope_firewall::validate_outbound_scope,
};
use core_types::{
    CircularEconomyNip11V1, CommunityRole, DomainError, ErrorCode, MediaClass, NostrEventEnvelope,
    RelayScope, HOMEWORK_AUDIO_MAX_BYTES, HOMEWORK_LEARNER_ACTIVE_CAP_BYTES,
    HOMEWORK_PHOTO_MAX_BYTES, HOMEWORK_UPLOAD_RATE_CAP_PER_24H, MEDIA_AUDIO_MAX_BYTES,
    MEDIA_IMAGE_MAX_BYTES, MEDIA_PDF_MAX_BYTES,
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
    QueryBuilder, Row, Sqlite, SqlitePool,
};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::str::FromStr;
use std::sync::{
    atomic::{AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::sync::mpsc;

const INITIAL_SCHEMA_SQL: &str =
    include_str!("../../../../migrations/relay_sqlite/0001_initial_schema.sql");

/// Hard WS frame size ceiling (`64 KiB`, `SEC-P4S1-09`).
const MAX_WS_FRAME_BYTES: usize = 64 * 1024;
/// Bounded per-socket outbound frame buffer preventing slow-consumer OOM on 1 GB BYOR nodes.
const WS_OUTBOUND_CHANNEL_CAPACITY: usize = 64;
/// Cap on simultaneous unauthenticated sockets pending `NIP-42` `AUTH`.
const MAX_UNAUTH_SOCKETS: usize = 100;
/// Maximum total frames allowed before completing `NIP-42` `AUTH` (`SEC-P4S2-05`).
const MAX_PRE_AUTH_FRAMES: usize = 4;
/// Single-use `NIP-98`/`BUD-11` auth event replay TTL (`120s`, covers `±60s` clock window).
const BLOSSOM_AUTH_REPLAY_TTL_SECONDS: i64 = 120;
/// Hard entry cap on `blossom_auth_replay` (fail-closed when saturated with unexpired tokens — `SEC-P4S2-08`).
const MAX_BLOSSOM_AUTH_REPLAY_ENTRIES: usize = 10_000;
/// Per-pubkey Blossom HTTP rate cap per 60s window (`SEC-P4S2-08`).
const BLOSSOM_HTTP_MAX_REQ_PER_MIN: usize = 60;
/// Maximum items in any `REQ` filter array (`kinds`/`authors`/`ids`) preventing SQLite variable-limit DoS (`CR-P4S2-08`).
const MAX_REQ_FILTER_ITEMS: usize = 256;
/// Maximum events returned by a single `REQ` backfill query.
const MAX_REQ_LIMIT: usize = 500;
const DEFAULT_REQ_LIMIT: usize = 200;

/// O(1)-amortized FIFO replay cache (`SEC-P4S2-08`). Never evicts unexpired single-use auth tokens.
#[derive(Default)]
struct BlossomReplayCache {
    order: VecDeque<(i64, String)>,
    seen: HashSet<String>,
}

/// Shared server state for the Community Relay + Embedded Blossom router.
pub struct RelayAppState {
    pub pool: SqlitePool,
    pub config: RelayServerConfig,
    pub blossom_host: String,
    pub nip11: CircularEconomyNip11V1,
    pub clock: Arc<dyn ClockPort>,
    pub entropy: Arc<dyn EntropyPort>,
    pub subscriptions: LiveSubscriptionRegistry,
    next_conn_id: AtomicU64,
    unauth_socket_count: AtomicUsize,
    active_sockets_per_pubkey: Mutex<BTreeMap<String, usize>>,
    event_window_per_pubkey: Mutex<BTreeMap<String, Vec<i64>>>,
    /// Per-pubkey Blossom HTTP 60s rate limiter (`SEC-P4S2-08`).
    blossom_rate_window_per_pubkey: Mutex<HashMap<String, Vec<i64>>>,
    /// Single-use `kind:27235` `event.id` replay guard (`SEC-P4S1-01`, `SEC-P4S2-08`).
    blossom_auth_replay: Mutex<BlossomReplayCache>,
    /// Volatile per-learner Class B-2 rolling 24h upload timestamps & cumulative bytes (zero DB pubkey link!).
    homework_quota_tracker: Mutex<HashMap<String, (Vec<i64>, u64)>>,
    strict_quarantine: Mutex<bool>,
}

impl RelayAppState {
    /// Runs the 7-point fail-closed boot preflight, bootstraps `owner_pubkey_hex64` if DB is fresh
    /// (`CR-P4S1-09`), and populates the unified live ACL registry.
    pub async fn try_new(
        pool: SqlitePool,
        config: RelayServerConfig,
        clock: Arc<dyn ClockPort>,
        entropy: Arc<dyn EntropyPort>,
        trace_id: &str,
    ) -> Result<Arc<Self>, DomainError> {
        let nip11 = run_startup_preflight(&config, trace_id)?;
        let blossom_host = extract_strict_origin_host(&config.blossom_url, "https://", trace_id)?;
        let state = Arc::new(Self {
            pool,
            config,
            blossom_host,
            nip11,
            clock,
            entropy,
            subscriptions: LiveSubscriptionRegistry::new(),
            next_conn_id: AtomicU64::new(1),
            unauth_socket_count: AtomicUsize::new(0),
            active_sockets_per_pubkey: Mutex::new(BTreeMap::new()),
            event_window_per_pubkey: Mutex::new(BTreeMap::new()),
            blossom_rate_window_per_pubkey: Mutex::new(HashMap::new()),
            blossom_auth_replay: Mutex::new(BlossomReplayCache::default()),
            homework_quota_tracker: Mutex::new(HashMap::new()),
            strict_quarantine: Mutex::new(false),
        });

        // Bootstrap configured OWNER_PUBKEY when starting on an empty community_members table (`CR-P4S1-09`)
        let member_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM community_members")
            .fetch_one(&state.pool)
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::ws_transport",
                    trace_id,
                )
            })?;
        if member_count == 0 {
            let owner_pk = state.config.boot.owner_pubkey_hex64.clone();
            state
                .upsert_member(&owner_pk, &[CommunityRole::Owner], &[], false, trace_id)
                .await?;
        } else {
            state.load_all_members_into_registry(trace_id).await?;
        }
        Ok(state)
    }

    pub fn set_strict_quarantine(&self, enabled: bool) {
        let mut g = self
            .strict_quarantine
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *g = enabled;
    }

    /// Fails CLOSED (`true` = quarantined) if the mutex is ever poisoned (`CR-P4S1-02`).
    fn is_strict_quarantine(&self) -> bool {
        self.strict_quarantine.lock().map(|g| *g).unwrap_or(true)
    }

    /// Per-pubkey sliding 60s event rate limiter strictly driven by `ClockPort`.
    fn try_consume_event_quota(&self, pubkey: &str, now_unix: i64) -> bool {
        let Ok(mut guard) = self.event_window_per_pubkey.lock() else {
            return false;
        };
        let window = guard.entry(pubkey.to_string()).or_default();
        window.retain(|&ts| now_unix.saturating_sub(ts) < 60);
        if window.len() >= self.config.events_per_minute_per_pubkey {
            return false;
        }
        window.push(now_unix);
        true
    }

    /// Per-pubkey Blossom HTTP 60s rate limiter (`SEC-P4S2-08`, `ClockPort`-driven).
    fn try_consume_blossom_http_quota(&self, pubkey: &str, now_unix: i64) -> bool {
        let Ok(mut guard) = self.blossom_rate_window_per_pubkey.lock() else {
            return false;
        };
        let window = guard.entry(pubkey.to_string()).or_default();
        window.retain(|&ts| now_unix.saturating_sub(ts) < 60);
        if window.len() >= BLOSSOM_HTTP_MAX_REQ_PER_MIN {
            return false;
        }
        window.push(now_unix);
        true
    }

    /// O(1)-amortized single-use `kind:27235` replay cache (`SEC-P4S1-01`, `SEC-P4S2-08`).
    /// Prunes ONLY expired entries from the front and fails CLOSED if saturated with unexpired tokens.
    fn try_record_blossom_auth_id(&self, event_id: &str, now_unix: i64) -> bool {
        let Ok(mut cache) = self.blossom_auth_replay.lock() else {
            return false;
        };
        while let Some((seen_at, _)) = cache.order.front() {
            if now_unix.saturating_sub(*seen_at) > BLOSSOM_AUTH_REPLAY_TTL_SECONDS {
                if let Some((_, expired_id)) = cache.order.pop_front() {
                    cache.seen.remove(&expired_id);
                }
            } else {
                break;
            }
        }
        if cache.seen.contains(event_id) {
            return false;
        }
        // Fail closed instead of evicting unexpired single-use auth tokens!
        if cache.seen.len() >= MAX_BLOSSOM_AUTH_REPLAY_ENTRIES {
            return false;
        }
        let id_owned = event_id.to_string();
        cache.seen.insert(id_owned.clone());
        cache.order.push_back((now_unix, id_owned));
        true
    }

    /// Exposes current replay-cache size for deterministic security-gate testing (`SEC-P4S1-FU2`).
    #[must_use]
    pub fn blossom_auth_replay_len(&self) -> usize {
        self.blossom_auth_replay
            .lock()
            .map(|g| g.seen.len())
            .unwrap_or(0)
    }

    /// Exposes current unauthenticated WS slot counter for RAII drop verification (`SEC-P4S1-FU2`).
    #[must_use]
    pub fn unauth_socket_count(&self) -> usize {
        self.unauth_socket_count.load(Ordering::SeqCst)
    }

    /// Volatile Class B-2 per-learner rate (`5 / 24h`) & active-byte (`25 MB`) quota tracker (`SEC-P4S1-09`).
    fn try_consume_homework_quota(&self, pubkey: &str, size_bytes: u64, now_unix: i64) -> bool {
        let Ok(mut guard) = self.homework_quota_tracker.lock() else {
            return false;
        };
        let (timestamps, active_bytes) = guard.entry(pubkey.to_string()).or_default();
        timestamps.retain(|&ts| now_unix.saturating_sub(ts) < 86_400);
        if (timestamps.len() as u32) >= HOMEWORK_UPLOAD_RATE_CAP_PER_24H {
            return false;
        }
        if active_bytes.saturating_add(size_bytes) > HOMEWORK_LEARNER_ACTIVE_CAP_BYTES {
            return false;
        }
        timestamps.push(now_unix);
        *active_bytes = active_bytes.saturating_add(size_bytes);
        true
    }

    /// Admits or updates a community member's roles and enrolled cohorts in SQLite WAL
    /// and atomically syncs the unified ACL & subscription registry (`SEC-P4S1-05`).
    pub async fn upsert_member(
        &self,
        pubkey_hex64: &str,
        roles: &[CommunityRole],
        enrolled_cohorts: &[String],
        is_banned: bool,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        self.upsert_member_full(
            pubkey_hex64,
            roles,
            enrolled_cohorts,
            None,
            None,
            is_banned,
            trace_id,
        )
        .await
    }

    /// Full member upsert including optional Merchant Owner `pinned_payout_target` or
    /// delegated `ShopManager` `delegated_shop_pubkey` (`SEC-P4S1-02`, Decision A1).
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_member_full(
        &self,
        pubkey_hex64: &str,
        roles: &[CommunityRole],
        enrolled_cohorts: &[String],
        pinned_payout_target: Option<&str>,
        delegated_shop_pubkey: Option<&str>,
        is_banned: bool,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let now = self.clock.now_unix();
        let roles_json = serde_json::to_string(roles).map_err(|_| {
            DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "relay-server::ws_transport",
                trace_id,
            )
        })?;
        let cohorts_json = serde_json::to_string(enrolled_cohorts).map_err(|_| {
            DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "relay-server::ws_transport",
                trace_id,
            )
        })?;
        sqlx::query(
            "INSERT INTO community_members \
             (pubkey_hex64, roles_json, enrolled_cohorts_json, pinned_payout_target, delegated_shop_pubkey, admitted_at_unix, updated_at_unix, is_banned) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7) \
             ON CONFLICT(pubkey_hex64) DO UPDATE SET \
             roles_json = excluded.roles_json, \
             enrolled_cohorts_json = excluded.enrolled_cohorts_json, \
             pinned_payout_target = COALESCE(excluded.pinned_payout_target, community_members.pinned_payout_target), \
             delegated_shop_pubkey = COALESCE(excluded.delegated_shop_pubkey, community_members.delegated_shop_pubkey), \
             updated_at_unix = excluded.updated_at_unix, \
             is_banned = excluded.is_banned",
        )
        .bind(pubkey_hex64)
        .bind(roles_json)
        .bind(cohorts_json)
        .bind(pinned_payout_target)
        .bind(delegated_shop_pubkey)
        .bind(now)
        .bind(if is_banned { 1i64 } else { 0i64 })
        .execute(&self.pool)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "relay-server::ws_transport",
                trace_id,
            )
        })?;

        let next_acl = if is_banned || roles.is_empty() {
            None
        } else {
            Some((
                roles.to_vec(),
                ChannelAclPolicy {
                    allow_shop_manager_in_merchants: self.config.allow_shop_manager_in_merchants,
                    enrolled_cohort_channels: enrolled_cohorts.to_vec(),
                },
            ))
        };
        let _ = self.subscriptions.apply_member_acl_update(
            &self.config.community_slug,
            pubkey_hex64,
            next_acl,
            None,
        );
        Ok(())
    }

    /// Atomically persists member revocation/ban in SQLite AND synchronously closes EVERY affected
    /// live WebSocket subscription inside the unified registry lock (`SEC-P4S1-05`, `NEG-13`).
    pub async fn revoke_member_access_live(
        &self,
        pubkey_hex64: &str,
        new_roles: &[CommunityRole],
        new_cohorts: &[String],
        is_banned: bool,
        revoked_scope: Option<&str>,
        trace_id: &str,
    ) -> Result<usize, DomainError> {
        let now = self.clock.now_unix();
        let roles_json = serde_json::to_string(new_roles).map_err(|_| {
            DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "relay-server::ws_transport",
                trace_id,
            )
        })?;
        let cohorts_json = serde_json::to_string(new_cohorts).map_err(|_| {
            DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "relay-server::ws_transport",
                trace_id,
            )
        })?;
        sqlx::query(
            "INSERT INTO community_members \
             (pubkey_hex64, roles_json, enrolled_cohorts_json, admitted_at_unix, updated_at_unix, is_banned) \
             VALUES (?1, ?2, ?3, ?4, ?4, ?5) \
             ON CONFLICT(pubkey_hex64) DO UPDATE SET \
             roles_json = excluded.roles_json, \
             enrolled_cohorts_json = excluded.enrolled_cohorts_json, \
             updated_at_unix = excluded.updated_at_unix, \
             is_banned = excluded.is_banned",
        )
        .bind(pubkey_hex64)
        .bind(roles_json)
        .bind(cohorts_json)
        .bind(now)
        .bind(if is_banned { 1i64 } else { 0i64 })
        .execute(&self.pool)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "relay-server::ws_transport",
                trace_id,
            )
        })?;

        let next_acl = if is_banned || new_roles.is_empty() {
            None
        } else {
            Some((
                new_roles.to_vec(),
                ChannelAclPolicy {
                    allow_shop_manager_in_merchants: self.config.allow_shop_manager_in_merchants,
                    enrolled_cohort_channels: new_cohorts.to_vec(),
                },
            ))
        };
        let closed = self.subscriptions.apply_member_acl_update(
            &self.config.community_slug,
            pubkey_hex64,
            next_acl,
            revoked_scope,
        );
        Ok(closed)
    }

    async fn load_all_members_into_registry(&self, trace_id: &str) -> Result<(), DomainError> {
        let rows = sqlx::query(
            "SELECT pubkey_hex64, roles_json, enrolled_cohorts_json, is_banned FROM community_members",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::ws_transport",
                trace_id,
            )
        })?;

        for row in rows {
            let is_banned: i64 = row.get("is_banned");
            let pk: String = row.get("pubkey_hex64");
            if is_banned != 0 {
                let _ = self.subscriptions.apply_member_acl_update(
                    &self.config.community_slug,
                    &pk,
                    None,
                    None,
                );
                continue;
            }
            let roles_json: String = row.get("roles_json");
            let cohorts_json: String = row.get("enrolled_cohorts_json");
            let roles: Vec<CommunityRole> = serde_json::from_str(&roles_json).map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::ws_transport",
                    trace_id,
                )
            })?;
            let cohorts: Vec<String> = serde_json::from_str(&cohorts_json).map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::ws_transport",
                    trace_id,
                )
            })?;
            let acl = if roles.is_empty() {
                None
            } else {
                Some((
                    roles,
                    ChannelAclPolicy {
                        allow_shop_manager_in_merchants: self
                            .config
                            .allow_shop_manager_in_merchants,
                        enrolled_cohort_channels: cohorts,
                    },
                ))
            };
            let _ = self.subscriptions.apply_member_acl_update(
                &self.config.community_slug,
                &pk,
                acl,
                None,
            );
        }
        Ok(())
    }

    /// Resolves `(owner_pinned_payout_target, expected_shop_pubkey, delegation_active)` for `NIP-99` (`SEC-P4S1-02`, `SEC-P4S1-FU1`).
    async fn resolve_merchant_pin_for_signer(
        &self,
        signer_pk: &str,
        signer_roles: &[CommunityRole],
    ) -> Result<(Option<String>, Option<String>, bool), DomainError> {
        let row = sqlx::query(
            "SELECT pinned_payout_target, delegated_shop_pubkey FROM community_members \
             WHERE pubkey_hex64 = ?1 AND is_banned = 0 LIMIT 1",
        )
        .bind(signer_pk)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "relay-server::ws_transport",
                "nip99-pin",
            )
        })?;
        let Some(row) = row else {
            return Ok((None, None, false));
        };

        if signer_roles.contains(&CommunityRole::VerifiedMerchant) {
            let pin: Option<String> = row.get("pinned_payout_target");
            return Ok((pin, Some(signer_pk.to_string()), true));
        }

        if signer_roles.contains(&CommunityRole::ShopManager) {
            let shop_pk: Option<String> = row.get("delegated_shop_pubkey");
            let Some(owner_pk) = shop_pk else {
                return Ok((None, None, false));
            };
            let owner_row = sqlx::query(
                "SELECT roles_json, pinned_payout_target, is_banned FROM community_members \
                 WHERE pubkey_hex64 = ?1 LIMIT 1",
            )
            .bind(&owner_pk)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::MerchantDelegationRevoked,
                    "relay-server::ws_transport",
                    "nip99-owner-pin",
                )
            })?;
            let Some(owner_row) = owner_row else {
                return Ok((None, None, false));
            };
            let banned: i64 = owner_row.get("is_banned");
            let owner_roles_json: String = owner_row.get("roles_json");
            let owner_roles: Vec<CommunityRole> =
                serde_json::from_str(&owner_roles_json).unwrap_or_default();
            if banned != 0 || !owner_roles.contains(&CommunityRole::VerifiedMerchant) {
                return Ok((None, None, false));
            }
            let pin: Option<String> = owner_row.get("pinned_payout_target");
            let has_pin = pin.is_some();
            return Ok((pin, Some(owner_pk), has_pin));
        }

        Ok((None, None, false))
    }

    fn try_acquire_pubkey_socket(&self, pubkey: &str) -> bool {
        let Ok(mut guard) = self.active_sockets_per_pubkey.lock() else {
            return false;
        };
        let count = guard.entry(pubkey.to_string()).or_insert(0);
        if *count >= self.config.max_connections_per_pubkey {
            return false;
        }
        *count += 1;
        true
    }

    fn release_pubkey_socket(&self, pubkey: &str) {
        let mut guard = self
            .active_sockets_per_pubkey
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = guard.get_mut(pubkey) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(pubkey);
            }
        }
    }

    /// Runs deterministic server-side `90d` Class B-2 Hard-TTL GC inside a single atomic SQLite
    /// transaction (`CR-P4S1-01`, `SEC-P3-01`, `0` swallowed SQL errors!).
    pub async fn run_class_b2_hard_ttl_gc(&self, trace_id: &str) -> Result<u64, DomainError> {
        let now = self.clock.now_unix();
        let rows = sqlx::query(
            "SELECT sha256, created_at_unix FROM blossom_blobs WHERE storage_class = 'B-2'",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomQuotaExceeded,
                "relay-server::blossom_gc",
                trace_id,
            )
        })?;

        let expired_shas: Vec<String> = rows
            .into_iter()
            .filter_map(|row| {
                let sha: String = row.get("sha256");
                let created_at: i64 = row.get("created_at_unix");
                if is_class_b2_hard_ttl_expired(created_at, now) {
                    Some(sha)
                } else {
                    None
                }
            })
            .collect();

        if expired_shas.is_empty() {
            return Ok(0);
        }

        let mut tx = self.pool.begin().await.map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomQuotaExceeded,
                "relay-server::blossom_gc",
                trace_id,
            )
        })?;

        for sha in &expired_shas {
            sqlx::query("DELETE FROM blossom_blobs WHERE sha256 = ?1")
                .bind(sha)
                .execute(&mut *tx)
                .await
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::BlossomQuotaExceeded,
                        "relay-server::blossom_gc",
                        trace_id,
                    )
                })?;
            record_tombstone_in_tx(
                &mut tx,
                TombstoneArtifactType::Blob,
                sha,
                now,
                "CLASS_B2_HARD_TTL_90D_GC",
                trace_id,
            )
            .await?;
        }

        tx.commit().await.map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomQuotaExceeded,
                "relay-server::blossom_gc",
                trace_id,
            )
        })?;
        Ok(expired_shas.len() as u64)
    }

    /// Atomically adds a SHA-256 hash to permanent deny-list, physically deletes blob, and records
    /// a tombstone inside ONE SQLite transaction (`CR-P4S1-01`, `BUD-09`, `0` swallowed errors!).
    pub async fn denylist_and_purge_blob(
        &self,
        sha256: &str,
        reason_code: &str,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let norm_sha = sha256.to_ascii_lowercase();
        if !is_canonical_lower_hex(&norm_sha, 64) {
            return Err(DomainError::new(
                ErrorCode::BlossomHashMismatch,
                "relay-server::blossom",
                trace_id,
            ));
        }
        let now = self.clock.now_unix();
        let mut tx = self.pool.begin().await.map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomHashDenylisted,
                "relay-server::blossom",
                trace_id,
            )
        })?;

        sqlx::query(
            "INSERT OR IGNORE INTO blossom_denylist (sha256, reason_code, added_at_unix) \
             VALUES (?1, ?2, ?3)",
        )
        .bind(&norm_sha)
        .bind(reason_code)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomHashDenylisted,
                "relay-server::blossom",
                trace_id,
            )
        })?;
        sqlx::query("DELETE FROM blossom_blobs WHERE lower(sha256) = ?1")
            .bind(&norm_sha)
            .execute(&mut *tx)
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::BlossomHashDenylisted,
                    "relay-server::blossom",
                    trace_id,
                )
            })?;
        record_tombstone_in_tx(
            &mut tx,
            TombstoneArtifactType::Blob,
            &norm_sha,
            now,
            reason_code,
            trace_id,
        )
        .await?;

        tx.commit().await.map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomHashDenylisted,
                "relay-server::blossom",
                trace_id,
            )
        })?;
        Ok(())
    }

    /// Atomically promotes a `QUARANTINED` raw `application/pdf` blob to `CLEAN` using the verified
    /// output bytes produced by the jailed `--network=none` `services/pdf-sanitizer-worker`
    /// (`SEC-P3-03`, `SEC-P4S1-FU3`, `SEC-P4S2-02`, `CR-P4S2-01`).
    ///
    /// Enforces `FF_INT06_STRICT_QUARANTINE`, defense-in-depth static PDF inspection, rejects Class B-2,
    /// AND checks BOTH `blossom_denylist` and immutable `backup_tombstone_ledger` (`0` Tombstone resurrections)!
    pub async fn promote_sanitized_pdf_to_clean(
        &self,
        quarantined_sha256: &str,
        sanitized_pdf_bytes: &[u8],
        trace_id: &str,
    ) -> Result<String, DomainError> {
        if self.is_strict_quarantine() {
            return Err(DomainError::new(
                ErrorCode::ModerationScanQuarantined,
                "relay-server::blossom_pdf_promote",
                trace_id,
            )
            .with_detail("FF_INT06_STRICT_QUARANTINE active; PDF promotion to CLEAN blocked fail-closed"));
        }

        let orig_sha = quarantined_sha256.to_ascii_lowercase();
        if !is_canonical_lower_hex(&orig_sha, 64)
            || !sanitized_pdf_bytes.starts_with(b"%PDF-")
            || (sanitized_pdf_bytes.len() as u64) > MEDIA_PDF_MAX_BYTES
        {
            return Err(DomainError::new(
                ErrorCode::BlossomMimeRejected,
                "relay-server::blossom_pdf_promote",
                trace_id,
            ));
        }

        // Defense-in-depth zero-lopdf static PDF check on worker output (`SEC-P4S2-02`)
        validate_static_pdf_no_active_objects(sanitized_pdf_bytes, trace_id)?;

        let new_sha = sha256_hex(sanitized_pdf_bytes);
        let new_size = i64::try_from(sanitized_pdf_bytes.len()).map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomQuotaExceeded,
                "relay-server::blossom_pdf_promote",
                trace_id,
            )
        })?;

        let mut tx = self.pool.begin().await.map_err(|_| {
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "relay-server::blossom_pdf_promote",
                trace_id,
            )
        })?;

        let existing = sqlx::query(
            "SELECT storage_class, mime, uploader_pubkey, scan_status, created_at_unix \
             FROM blossom_blobs WHERE sha256 = ?1 LIMIT 1",
        )
        .bind(&orig_sha)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "relay-server::blossom_pdf_promote",
                trace_id,
            )
        })?;
        let Some(row) = existing else {
            return Err(DomainError::new(
                ErrorCode::BlossomHashMismatch,
                "relay-server::blossom_pdf_promote",
                trace_id,
            ));
        };
        let storage_class: String = row.get("storage_class");
        let mime: String = row.get("mime");
        let scan_status: String = row.get("scan_status");
        if mime != "application/pdf" || scan_status != "QUARANTINED" || storage_class == "B-2" {
            return Err(DomainError::new(
                ErrorCode::BlossomMimeRejected,
                "relay-server::blossom_pdf_promote",
                trace_id,
            ));
        }

        // Reject promotion if either the original or sanitized hash is in `blossom_denylist`
        // OR `backup_tombstone_ledger` (`NEG-11`, `SEC-P4S2-02`, `CR-P4S2-01`)!
        let denied: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM blossom_denylist WHERE lower(sha256) IN (?1, ?2) LIMIT 1",
        )
        .bind(&orig_sha)
        .bind(&new_sha)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "relay-server::blossom_pdf_promote",
                trace_id,
            )
        })?;
        let tombstoned: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM backup_tombstone_ledger \
             WHERE artifact_type = 'blob' AND lower(artifact_id) IN (?1, ?2) LIMIT 1",
        )
        .bind(&orig_sha)
        .bind(&new_sha)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "relay-server::blossom_pdf_promote",
                trace_id,
            )
        })?;
        if denied.is_some() || tombstoned.is_some() {
            return Err(DomainError::new(
                ErrorCode::BlossomHashDenylisted,
                "relay-server::blossom_pdf_promote",
                trace_id,
            ));
        }

        let uploader_pubkey: Option<String> = row.get("uploader_pubkey");
        let created_at_unix: i64 = row.get("created_at_unix");

        sqlx::query("DELETE FROM blossom_blobs WHERE sha256 = ?1")
            .bind(&orig_sha)
            .execute(&mut *tx)
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "relay-server::blossom_pdf_promote",
                    trace_id,
                )
            })?;

        sqlx::query(
            "INSERT INTO blossom_blobs \
             (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
             VALUES (?1, ?2, 'application/pdf', ?3, ?4, NULL, 'CLEAN', ?5, ?6)",
        )
        .bind(&new_sha)
        .bind(&storage_class)
        .bind(new_size)
        .bind(&uploader_pubkey)
        .bind(created_at_unix)
        .bind(sanitized_pdf_bytes)
        .execute(&mut *tx)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomHashMismatch,
                "relay-server::blossom_pdf_promote",
                trace_id,
            )
        })?;

        tx.commit().await.map_err(|_| {
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "relay-server::blossom_pdf_promote",
                trace_id,
            )
        })?;
        Ok(new_sha)
    }
}

/// Initializes a SQLite WAL (or `sqlite::memory:`) pool with per-connection `PRAGMA`s and
/// `busy_timeout = 5s` (`CR-P4S1-08`), then applies the Tier-1 initial schema.
pub async fn init_sqlite_pool(database_url: &str) -> Result<SqlitePool, DomainError> {
    let is_mem = database_url.contains(":memory:");
    let max_conns = if is_mem { 1 } else { 8 };
    let opts = SqliteConnectOptions::from_str(database_url)
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::sqlite",
                "init-db-opts",
            )
            .with_detail("invalid SQLite database URL")
        })?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(max_conns)
        .connect_with(opts)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::sqlite",
                "init-db",
            )
            .with_detail("failed connecting SQLite pool")
        })?;

    for raw_stmt in INITIAL_SCHEMA_SQL.split(';') {
        let stmt = raw_stmt.trim();
        if stmt.is_empty() || stmt.to_ascii_uppercase().starts_with("PRAGMA ") {
            continue;
        }
        sqlx::query(stmt).execute(&pool).await.map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::sqlite",
                "init-schema",
            )
            .with_detail("failed applying relay_sqlite initial schema")
        })?;
    }
    Ok(pool)
}

/// Constructs the Axum router serving `NIP-11`, health checks, live `NIP-42` WebSocket,
/// and Embedded Blossom (with explicit `MEDIA_PDF_MAX_BYTES` body limit — `CR-P4S1-08`).
pub fn build_router(state: Arc<RelayAppState>) -> Router {
    let upload_route = put(blossom_upload_handler)
        .layer(DefaultBodyLimit::max(MEDIA_PDF_MAX_BYTES as usize));
    Router::new()
        .route("/", get(root_nip11_or_ws))
        .route("/ws", get(ws_upgrade_handler))
        .route("/health/live", get(health_live))
        .route("/health/ready", get(health_ready))
        .route("/blossom/upload", upload_route)
        .route(
            "/blossom/{sha256}",
            get(blossom_get_handler).delete(blossom_delete_handler),
        )
        .with_state(state)
}

async fn root_nip11_or_ws(
    State(state): State<Arc<RelayAppState>>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    if let Ok(upgrade) = ws {
        return accept_ws_upgrade(upgrade, state);
    }
    let body = serde_json::to_string(&state.nip11).unwrap_or_else(|_| "{}".to_string());
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/nostr+json"),
        )],
        body,
    )
        .into_response()
}

async fn ws_upgrade_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<RelayAppState>>,
) -> Response {
    accept_ws_upgrade(ws, state)
}

/// RAII guard for an unauthenticated WS slot allocated BEFORE `on_upgrade`, guaranteeing zero
/// counter leaks even if an HTTP WebSocket upgrade is aborted prior to `handle_ws_connection` (`SEC-P4S1-FU2`).
struct UnauthSlotGuard {
    state: Arc<RelayAppState>,
    active: bool,
}

impl UnauthSlotGuard {
    fn try_acquire(state: Arc<RelayAppState>) -> Option<Self> {
        let prev = state.unauth_socket_count.fetch_add(1, Ordering::SeqCst);
        if prev >= MAX_UNAUTH_SOCKETS {
            state.unauth_socket_count.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self {
            state,
            active: true,
        })
    }

    fn release_now(&mut self) {
        if self.active {
            self.state.unauth_socket_count.fetch_sub(1, Ordering::SeqCst);
            self.active = false;
        }
    }
}

impl Drop for UnauthSlotGuard {
    fn drop(&mut self) {
        self.release_now();
    }
}

fn accept_ws_upgrade(ws: WebSocketUpgrade, state: Arc<RelayAppState>) -> Response {
    let Some(unauth_guard) = UnauthSlotGuard::try_acquire(state.clone()) else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": ErrorCode::RelayRateLimited.as_str() })),
        )
            .into_response();
    };
    ws.max_message_size(MAX_WS_FRAME_BYTES)
        .on_upgrade(move |socket| handle_ws_connection(socket, state, unauth_guard))
}

async fn health_live() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "live" })))
}

async fn health_ready(State(state): State<Arc<RelayAppState>>) -> impl IntoResponse {
    match sqlx::query("SELECT 1").fetch_one(&state.pool).await {
        Ok(_) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ready",
                "community": state.config.community_slug,
                "active_subscriptions": state.subscriptions.active_subscription_count(),
            })),
        ),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "unavailable" })),
        ),
    }
}

/// RAII cleanup guard ensuring socket counters and active subscriptions NEVER leak on panic/abort (`SEC-P4S1-13`, `SEC-P4S1-FU2`).
struct WsConnectionGuard {
    state: Arc<RelayAppState>,
    conn_id: u64,
    unauth_guard: UnauthSlotGuard,
    authed_pubkey: Option<String>,
}

impl WsConnectionGuard {
    fn promote_to_authed(&mut self, pubkey: String) {
        self.unauth_guard.release_now();
        self.authed_pubkey = Some(pubkey);
    }
}

impl Drop for WsConnectionGuard {
    fn drop(&mut self) {
        self.unauth_guard.release_now();
        if let Some(ref pk) = self.authed_pubkey {
            self.state.subscriptions.unregister_connection(
                &self.state.config.community_slug,
                pk,
                self.conn_id,
            );
            self.state.release_pubkey_socket(pk);
        }
    }
}

struct ParsedReqFilter {
    requested_scopes: Vec<String>,
    kinds: Option<Vec<u16>>,
    authors: Option<Vec<String>>,
    ids: Option<Vec<String>>,
    since: Option<i64>,
    until: Option<i64>,
    limit: usize,
}

impl ParsedReqFilter {
    fn matches_event(&self, ev: &NostrEventEnvelope) -> bool {
        if let Some(ref kinds) = self.kinds {
            if !kinds.contains(&ev.kind) {
                return false;
            }
        }
        if let Some(ref authors) = self.authors {
            if !authors.contains(&ev.pubkey) {
                return false;
            }
        }
        if let Some(ref ids) = self.ids {
            if !ids.contains(&ev.id) {
                return false;
            }
        }
        if let Some(since) = self.since {
            if ev.created_at < since {
                return false;
            }
        }
        if let Some(until) = self.until {
            if ev.created_at > until {
                return false;
            }
        }
        if !self.requested_scopes.is_empty() {
            let ev_scopes = extract_event_channel_scopes(ev);
            if !self
                .requested_scopes
                .iter()
                .any(|sc| ev_scopes.contains(&sc.trim_start_matches('#')))
            {
                return false;
            }
        }
        true
    }
}

/// Strictly parses `REQ` filter objects (`CR-P4S1-04`, `SEC-P4S1-13` #3 — fails closed on malformed scope filters).
fn parse_req_filters(filters: &[Value]) -> Result<ParsedReqFilter, ErrorCode> {
    let mut requested_scopes = Vec::new();
    let mut kinds_acc: Option<Vec<u16>> = None;
    let mut authors_acc: Option<Vec<String>> = None;
    let mut ids_acc: Option<Vec<String>> = None;
    let mut since_acc: Option<i64> = None;
    let mut until_acc: Option<i64> = None;
    let mut limit = DEFAULT_REQ_LIMIT;

    for filt in filters {
        let Some(obj) = filt.as_object() else {
            return Err(ErrorCode::RelayChannelAclDenied);
        };
        for key in ["#h", "#d", "#cohort"] {
            if let Some(val) = obj.get(key) {
                let Some(arr) = val.as_array() else {
                    return Err(ErrorCode::RelayChannelAclDenied);
                };
                if arr.is_empty() {
                    return Err(ErrorCode::RelayChannelAclDenied);
                }
                for item in arr {
                    let Some(raw) = item.as_str() else {
                        return Err(ErrorCode::RelayChannelAclDenied);
                    };
                    let norm = raw.trim_start_matches('#').to_string();
                    if norm.is_empty() {
                        return Err(ErrorCode::RelayChannelAclDenied);
                    }
                    if !requested_scopes.contains(&norm) {
                        requested_scopes.push(norm);
                    }
                }
            }
        }
        if let Some(arr) = obj.get("kinds").and_then(Value::as_array) {
            let vec = kinds_acc.get_or_insert_with(Vec::new);
            for k in arr {
                if let Some(n) = k.as_u64().and_then(|u| u16::try_from(u).ok()) {
                    if vec.len() >= MAX_REQ_FILTER_ITEMS {
                        return Err(ErrorCode::RelayRateLimited);
                    }
                    vec.push(n);
                }
            }
        }
        if let Some(arr) = obj.get("authors").and_then(Value::as_array) {
            let vec = authors_acc.get_or_insert_with(Vec::new);
            for a in arr {
                if let Some(s) = a.as_str() {
                    if vec.len() >= MAX_REQ_FILTER_ITEMS {
                        return Err(ErrorCode::RelayRateLimited);
                    }
                    vec.push(s.to_string());
                }
            }
        }
        if let Some(arr) = obj.get("ids").and_then(Value::as_array) {
            let vec = ids_acc.get_or_insert_with(Vec::new);
            for id in arr {
                if let Some(s) = id.as_str() {
                    if vec.len() >= MAX_REQ_FILTER_ITEMS {
                        return Err(ErrorCode::RelayRateLimited);
                    }
                    vec.push(s.to_string());
                }
            }
        }
        if let Some(s) = obj.get("since").and_then(Value::as_i64) {
            since_acc = Some(since_acc.map_or(s, |prev| prev.min(s)));
        }
        if let Some(u) = obj.get("until").and_then(Value::as_i64) {
            until_acc = Some(until_acc.map_or(u, |prev| prev.max(u)));
        }
        if let Some(lim) = obj.get("limit").and_then(Value::as_u64) {
            limit = (lim as usize).clamp(1, MAX_REQ_LIMIT);
        }
    }

    Ok(ParsedReqFilter {
        requested_scopes,
        kinds: kinds_acc,
        authors: authors_acc,
        ids: ids_acc,
        since: since_acc,
        until: until_acc,
        limit,
    })
}

async fn handle_ws_connection(
    socket: WebSocket,
    state: Arc<RelayAppState>,
    unauth_guard: UnauthSlotGuard,
) {
    let conn_id = state.next_conn_id.fetch_add(1, Ordering::SeqCst);
    let mut conn_guard = WsConnectionGuard {
        state: state.clone(),
        conn_id,
        unauth_guard,
        authed_pubkey: None,
    };

    let challenge = hex::encode(state.entropy.random_32_bytes());
    let mut challenge_used = false;
    let pre_auth_deadline =
        tokio::time::Instant::now() + Duration::from_secs(state.config.pre_auth_timeout_secs);
    let mut pre_auth_frames: usize = 0;

    let (mut ws_sender, mut ws_receiver) = socket.split();
    let (tx, mut rx) = mpsc::channel::<String>(WS_OUTBOUND_CHANNEL_CAPACITY);

    let mut writer_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if ws_sender.send(Message::Text(frame.into())).await.is_err() {
                break;
            }
        }
    });

    // Immediately emit NIP-42 AUTH challenge on connect (`ADR-0004` §4.1)
    let _ = tx.try_send(serde_json::json!(["AUTH", challenge]).to_string());

    loop {
        let next_msg = if conn_guard.authed_pubkey.is_none() {
            // SEC-P4S2-05: Explicit wall-deadline check BEFORE polling receiver defeats continuous tiny-frame DoS!
            if tokio::time::Instant::now() >= pre_auth_deadline {
                let _ = tx.try_send(
                    serde_json::json!([
                        "NOTICE",
                        format!(
                            "auth-timeout: {}",
                            ErrorCode::RelayAuthChallengeFailed.as_str()
                        )
                    ])
                    .to_string(),
                );
                break;
            }
            match tokio::time::timeout_at(pre_auth_deadline, ws_receiver.next()).await {
                Ok(frame) => frame,
                Err(_) => {
                    let _ = tx.try_send(
                        serde_json::json!([
                            "NOTICE",
                            format!(
                                "auth-timeout: {}",
                                ErrorCode::RelayAuthChallengeFailed.as_str()
                            )
                        ])
                        .to_string(),
                    );
                    break;
                }
            }
        } else {
            ws_receiver.next().await
        };
        let Some(Ok(msg)) = next_msg else {
            break;
        };
        if conn_guard.authed_pubkey.is_none() {
            pre_auth_frames = pre_auth_frames.saturating_add(1);
            if pre_auth_frames > MAX_PRE_AUTH_FRAMES {
                let _ = tx.try_send(
                    serde_json::json!([
                        "NOTICE",
                        format!("rate-limited: {}", ErrorCode::RelayRateLimited.as_str())
                    ])
                    .to_string(),
                );
                break;
            }
        }
        let text = match msg {
            Message::Text(t) => t.to_string(),
            Message::Close(_) => break,
            _ if conn_guard.authed_pubkey.is_none() => break,
            _ => continue,
        };
        let Ok(parsed) = serde_json::from_str::<Vec<Value>>(&text) else {
            let _ = tx.try_send(serde_json::json!(["NOTICE", "invalid JSON frame"]).to_string());
            continue;
        };
        let Some(cmd) = parsed.first().and_then(Value::as_str) else {
            continue;
        };

        match cmd {
            "AUTH" => {
                let Some(ev_val) = parsed.get(1) else {
                    break;
                };
                let Ok(auth_ev) = serde_json::from_value::<NostrEventEnvelope>(ev_val.clone())
                else {
                    let _ = tx.try_send(
                        serde_json::json!(["NOTICE", "malformed AUTH event"]).to_string(),
                    );
                    break;
                };
                let now = state.clock.now_unix();
                let auth_check = verify_nip42_auth_event(
                    &auth_ev,
                    &state.config.boot.canonical_wss_url,
                    &challenge,
                    challenge_used,
                    now,
                    "ws-nip42",
                )
                .and_then(|()| verify_nostr_event_signature(&auth_ev, "ws-nip42-sig"));

                if let Err(err) = auth_check {
                    let _ = tx.try_send(
                        serde_json::json!([
                            "OK",
                            auth_ev.id,
                            false,
                            format!("restricted: {}", err.code.as_str())
                        ])
                        .to_string(),
                    );
                    // Close after failed AUTH to block single-socket pubkey enumeration (`SEC-P4S1-09`)
                    break;
                }

                // Closed membership check (`REQUIRE_RELAY_MEMBERSHIP=true`)
                if state.subscriptions.get_member_acl(&auth_ev.pubkey).is_none() {
                    let _ = tx.try_send(
                        serde_json::json!([
                            "OK",
                            auth_ev.id,
                            false,
                            format!("restricted: {}", ErrorCode::RelayMembershipDenied.as_str())
                        ])
                        .to_string(),
                    );
                    break;
                }

                // CGNAT-safe per-pubkey socket cap (`<= 5` per pubkey)
                if conn_guard.authed_pubkey.is_none()
                    && !state.try_acquire_pubkey_socket(&auth_ev.pubkey)
                {
                    let _ = tx.try_send(
                        serde_json::json!([
                            "OK",
                            auth_ev.id,
                            false,
                            format!("rate-limited: {}", ErrorCode::RelayRateLimited.as_str())
                        ])
                        .to_string(),
                    );
                    break;
                }

                challenge_used = true;
                conn_guard.promote_to_authed(auth_ev.pubkey.clone());
                let _ = tx.try_send(serde_json::json!(["OK", auth_ev.id, true, ""]).to_string());
            }
            "REQ" => {
                let Some(sub_id) = parsed.get(1).and_then(Value::as_str) else {
                    continue;
                };
                let Some(ref pubkey) = conn_guard.authed_pubkey else {
                    let _ = tx.try_send(
                        serde_json::json!([
                            "CLOSED",
                            sub_id,
                            format!(
                                "auth-required: {}",
                                ErrorCode::RelayAuthChallengeFailed.as_str()
                            )
                        ])
                        .to_string(),
                    );
                    continue;
                };

                let filter = match parse_req_filters(&parsed[2..]) {
                    Ok(f) => f,
                    Err(code) => {
                        let _ = tx.try_send(
                            serde_json::json!([
                                "CLOSED",
                                sub_id,
                                format!("restricted: {}", code.as_str())
                            ])
                            .to_string(),
                        );
                        continue;
                    }
                };

                // Atomically verify ACL + per-connection sub cap (`<= 20`) & obtain generation token (`SEC-P4S1-05`)
                let (sub_gen, roles, policy) = match state.subscriptions.try_register_subscription(
                    &state.config.community_slug,
                    pubkey,
                    conn_id,
                    sub_id.to_string(),
                    filter.requested_scopes.clone(),
                    filter.kinds.clone(),
                    tx.clone(),
                    "ws-req-reg",
                ) {
                    Ok(ok) => ok,
                    Err(err) => {
                        let _ = tx.try_send(
                            serde_json::json!([
                                "CLOSED",
                                sub_id,
                                format!("restricted: {}", err.code.as_str())
                            ])
                            .to_string(),
                        );
                        continue;
                    }
                };

                // Query newest non-expired events from SQLite WAL with SQL WHERE pushdown (`CR` carry-forward)
                // and fail-closed DB error handling (`CR-P4S1-04`).
                let now = state.clock.now_unix();
                let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
                    "SELECT id, pubkey, created_at, kind, tags_json, content, sig \
                     FROM nostr_events \
                     WHERE (expiration_unix IS NULL OR expiration_unix > ",
                );
                qb.push_bind(now);
                qb.push(")");
                if let Some(ref kinds) = filter.kinds {
                    if !kinds.is_empty() {
                        qb.push(" AND kind IN (");
                        let mut sep = qb.separated(", ");
                        for &k in kinds {
                            sep.push_bind(i64::from(k));
                        }
                        qb.push(")");
                    }
                }
                if let Some(ref authors) = filter.authors {
                    if !authors.is_empty() {
                        qb.push(" AND pubkey IN (");
                        let mut sep = qb.separated(", ");
                        for a in authors {
                            sep.push_bind(a);
                        }
                        qb.push(")");
                    }
                }
                if let Some(ref ids) = filter.ids {
                    if !ids.is_empty() {
                        qb.push(" AND id IN (");
                        let mut sep = qb.separated(", ");
                        for id in ids {
                            sep.push_bind(id);
                        }
                        qb.push(")");
                    }
                }
                if let Some(since) = filter.since {
                    qb.push(" AND created_at >= ").push_bind(since);
                }
                if let Some(until) = filter.until {
                    qb.push(" AND created_at <= ").push_bind(until);
                }
                qb.push(" ORDER BY created_at DESC, id ASC");

                let db_rows = qb.build().fetch_all(&state.pool).await;

                let Ok(rows) = db_rows else {
                    state.subscriptions.unregister_subscription(
                        &state.config.community_slug,
                        pubkey,
                        conn_id,
                        sub_id,
                    );
                    let _ = tx.try_send(
                        serde_json::json!([
                            "CLOSED",
                            sub_id,
                            format!("error: {}", ErrorCode::RelayUnreachable.as_str())
                        ])
                        .to_string(),
                    );
                    continue;
                };

                let mut matched = Vec::new();
                for row in rows {
                    if matched.len() >= filter.limit {
                        break;
                    }
                    let tags_json: String = row.get("tags_json");
                    let Ok(tags) = serde_json::from_str::<Vec<Vec<String>>>(&tags_json) else {
                        continue;
                    };
                    let kind_i64: i64 = row.get("kind");
                    let Ok(kind) = u16::try_from(kind_i64) else {
                        continue;
                    };
                    let ev = NostrEventEnvelope {
                        id: row.get("id"),
                        pubkey: row.get("pubkey"),
                        created_at: row.get("created_at"),
                        kind,
                        tags,
                        content: row.get("content"),
                        sig: row.get("sig"),
                    };
                    if !can_read_event_for_pubkey(&ev, pubkey, &roles, &policy) {
                        continue;
                    }
                    if !filter.matches_event(&ev) {
                        continue;
                    }
                    matched.push(ev);
                }

                // Emit chronologically while verifying `sub_gen` is STILL alive under unified lock (`SEC-P4S1-05`)!
                matched.reverse();
                let mut still_alive = true;
                for ev in &matched {
                    let frame = serde_json::json!(["EVENT", sub_id, ev]).to_string();
                    if !state.subscriptions.send_backfill_frame_if_alive(
                        &state.config.community_slug,
                        pubkey,
                        conn_id,
                        sub_id,
                        sub_gen,
                        Some(ev),
                        frame,
                    ) {
                        still_alive = false;
                        break;
                    }
                }
                if still_alive {
                    let _ = state.subscriptions.send_backfill_frame_if_alive(
                        &state.config.community_slug,
                        pubkey,
                        conn_id,
                        sub_id,
                        sub_gen,
                        None,
                        serde_json::json!(["EOSE", sub_id]).to_string(),
                    );
                }
            }
            "CLOSE" => {
                if let (Some(ref pubkey), Some(sub_id)) = (
                    &conn_guard.authed_pubkey,
                    parsed.get(1).and_then(Value::as_str),
                ) {
                    state.subscriptions.unregister_subscription(
                        &state.config.community_slug,
                        pubkey,
                        conn_id,
                        sub_id,
                    );
                }
            }
            "EVENT" => {
                let Some(ev_val) = parsed.get(1) else {
                    continue;
                };
                let Ok(ev) = serde_json::from_value::<NostrEventEnvelope>(ev_val.clone()) else {
                    continue;
                };
                let Some(ref authed_pk) = conn_guard.authed_pubkey else {
                    let _ = tx.try_send(
                        serde_json::json!([
                            "OK",
                            ev.id,
                            false,
                            format!(
                                "auth-required: {}",
                                ErrorCode::RelayAuthChallengeFailed.as_str()
                            )
                        ])
                        .to_string(),
                    );
                    continue;
                };

                let Some((roles, policy)) = state.subscriptions.get_member_acl(authed_pk) else {
                    let _ = tx.try_send(
                        serde_json::json!([
                            "OK",
                            ev.id,
                            false,
                            format!("restricted: {}", ErrorCode::RelayMembershipDenied.as_str())
                        ])
                        .to_string(),
                    );
                    continue;
                };

                let now = state.clock.now_unix();
                if !state.try_consume_event_quota(authed_pk, now) {
                    let _ = tx.try_send(
                        serde_json::json!([
                            "OK",
                            ev.id,
                            false,
                            format!("rate-limited: {}", ErrorCode::RelayRateLimited.as_str())
                        ])
                        .to_string(),
                    );
                    continue;
                }

                // Reject ephemeral auth kinds from event persistence
                if matches!(ev.kind, 22242 | 27235) {
                    let _ = tx.try_send(
                        serde_json::json!([
                            "OK",
                            ev.id,
                            false,
                            format!("blocked: {}", ErrorCode::RelayKindUnsupported.as_str())
                        ])
                        .to_string(),
                    );
                    continue;
                }

                // SEC-P4S1-04 & CR-P4S1-07: `kind:1059` (NIP-59 gift wrap) MUST use ephemeral outer key
                // (`ev.pubkey != authed_pk`) and carry exactly ONE `p`-tag pointing to an admitted member!
                if ev.kind == KIND_NIP59_GIFT_WRAP {
                    let p_tags = ev.tag_values("p");
                    let target_admitted = p_tags.len() == 1
                        && state.subscriptions.get_member_acl(p_tags[0]).is_some();
                    if ev.pubkey == *authed_pk || !target_admitted {
                        let _ = tx.try_send(
                            serde_json::json!([
                                "OK",
                                ev.id,
                                false,
                                format!("blocked: {}", ErrorCode::RelayChannelAclDenied.as_str())
                            ])
                            .to_string(),
                        );
                        continue;
                    }
                } else if ev.pubkey != *authed_pk {
                    let _ = tx.try_send(
                        serde_json::json!([
                            "OK",
                            ev.id,
                            false,
                            format!(
                                "restricted: {}",
                                ErrorCode::RelayAuthChallengeFailed.as_str()
                            )
                        ])
                        .to_string(),
                    );
                    continue;
                }

                // CoreProtocolEngine policy pipeline + BIP-340 verify + Governance gates (`SEC-P4S1-02`) + NIP-40
                let policy_result = validate_outbound_scope(
                    &ev,
                    RelayScope::LocalCommunity,
                    RelayScope::LocalCommunity,
                    &[],
                    "ws-event-scope",
                )
                .and_then(|()| verify_nostr_event_signature(&ev, "ws-event-sig"))
                .and_then(|()| check_governance_kind_write(&ev, &roles, "ws-event-gov"))
                .and_then(|()| check_event_channel_writes(&ev, &roles, &policy, "ws-event-acl"))
                .and_then(|()| check_news_and_calendar_write(&ev, &roles, "ws-event-news"))
                .and_then(|()| enforce_zero_gps_on_event(&ev, "ws-event-gps"))
                .and_then(|()| parse_nip40_expiration(&ev, "ws-event-exp"));

                let expiration_unix = match policy_result {
                    Ok(exp) => exp,
                    Err(err) => {
                        let _ = tx.try_send(
                            serde_json::json!([
                                "OK",
                                ev.id,
                                false,
                                format!("blocked: {}", err.code.as_str())
                            ])
                            .to_string(),
                        );
                        continue;
                    }
                };

                // Reject already-expired NIP-40 events on ingest (`CR-P4S1-04`)
                if expiration_unix.is_some_and(|exp| exp <= now) {
                    let _ = tx.try_send(
                        serde_json::json!([
                            "OK",
                            ev.id,
                            false,
                            format!(
                                "blocked: {}",
                                ErrorCode::MarketplaceExpiryOutOfBounds.as_str()
                            )
                        ])
                        .to_string(),
                    );
                    continue;
                }

                // SEC-P4S1-02 & SEC-P4S1-FU1: Wire NIP-99 (`kind:30402`/`30403`) Decision A1 anti-swap,
                // delegated `ShopManager` `shop`-tag ownership binding, & Decision A5 caps on relay!
                if matches!(ev.kind, 30402 | 30403) {
                    let (owner_pin, expected_shop_pk, delegation_active) = match state
                        .resolve_merchant_pin_for_signer(authed_pk, &roles)
                        .await
                    {
                        Ok(res) => res,
                        Err(err) => {
                            let _ = tx.try_send(
                                serde_json::json!([
                                    "OK",
                                    ev.id,
                                    false,
                                    format!("blocked: {}", err.code.as_str())
                                ])
                                .to_string(),
                            );
                            continue;
                        }
                    };
                    // SEC-P4S1-FU1 & SEC-P4S2-09: Enforce strict `shop`-tag ownership binding across ALL merchant roles!
                    // - `VerifiedMerchant` (including dual-role): `shop` tags must be empty OR single `[authed_pk]`.
                    // - Delegated `ShopManager` (only): `shop` tags must be single `[expected_shop_pk]`.
                    let is_verified_merchant_discount =
                        ev.first_tag_value("listing_type") == Some("verified_merchant_discount");
                    if is_verified_merchant_discount {
                        let shop_tags = ev.tag_values("shop");
                        let shop_valid = if roles.contains(&CommunityRole::VerifiedMerchant) {
                            shop_tags.is_empty()
                                || (shop_tags.len() == 1 && shop_tags[0] == authed_pk.as_str())
                        } else if roles.contains(&CommunityRole::ShopManager) {
                            expected_shop_pk
                                .as_deref()
                                .is_some_and(|exp| shop_tags.len() == 1 && shop_tags[0] == exp)
                        } else {
                            true
                        };
                        if !shop_valid {
                            let _ = tx.try_send(
                                serde_json::json!([
                                    "OK",
                                    ev.id,
                                    false,
                                    format!(
                                        "blocked: {}",
                                        ErrorCode::MerchantDelegationRevoked.as_str()
                                    )
                                ])
                                .to_string(),
                            );
                            continue;
                        }
                    }
                    let active_discounts: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM nostr_events \
                         WHERE pubkey = ?1 AND kind IN (30402, 30403) \
                           AND (expiration_unix IS NULL OR expiration_unix > ?2)",
                    )
                    .bind(authed_pk)
                    .bind(now)
                    .fetch_one(&state.pool)
                    .await
                    .unwrap_or(i64::MAX);
                    let broadcasts_24h: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM nostr_events \
                         WHERE pubkey = ?1 AND kind IN (30402, 30403) \
                           AND created_at >= ?2",
                    )
                    .bind(authed_pk)
                    .bind(now.saturating_sub(86_400))
                    .fetch_one(&state.pool)
                    .await
                    .unwrap_or(i64::MAX);
                    let is_promo = ev
                        .tag_values("h")
                        .iter()
                        .any(|h| h.trim_start_matches('#') == "discounts");

                    if let Err(err) = validate_nip99_marketplace_event(
                        &ev,
                        &roles,
                        owner_pin.as_deref(),
                        delegation_active,
                        usize::try_from(active_discounts).unwrap_or(usize::MAX),
                        usize::try_from(broadcasts_24h).unwrap_or(usize::MAX),
                        is_promo,
                        now,
                        "ws-event-nip99",
                    ) {
                        let _ = tx.try_send(
                            serde_json::json!([
                                "OK",
                                ev.id,
                                false,
                                format!("blocked: {}", err.code.as_str())
                            ])
                            .to_string(),
                        );
                        continue;
                    }
                }

                if is_tombstoned(&state.pool, TombstoneArtifactType::Event, &ev.id, "ws-tomb")
                    .await
                    .unwrap_or(true)
                {
                    let _ = tx.try_send(
                        serde_json::json!([
                            "OK",
                            ev.id,
                            false,
                            format!(
                                "blocked: {}",
                                ErrorCode::ExportBundleIntegrityFailed.as_str()
                            )
                        ])
                        .to_string(),
                    );
                    continue;
                }

                let Ok(tags_json) = serde_json::to_string(&ev.tags) else {
                    let _ = tx.try_send(
                        serde_json::json!([
                            "OK",
                            ev.id,
                            false,
                            format!("error: {}", ErrorCode::RelayUnreachable.as_str())
                        ])
                        .to_string(),
                    );
                    continue;
                };
                let scope = extract_event_channel_scopes(&ev)
                    .first()
                    .map(|s| (*s).to_string());
                let inserted = sqlx::query(
                    "INSERT OR IGNORE INTO nostr_events \
                     (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                )
                .bind(&ev.id)
                .bind(&ev.pubkey)
                .bind(ev.created_at)
                .bind(i64::from(ev.kind))
                .bind(tags_json)
                .bind(&ev.content)
                .bind(&ev.sig)
                .bind(scope)
                .bind(expiration_unix)
                .execute(&state.pool)
                .await;

                if inserted.is_err() {
                    let _ = tx.try_send(
                        serde_json::json!([
                            "OK",
                            ev.id,
                            false,
                            format!("error: {}", ErrorCode::RelayUnreachable.as_str())
                        ])
                        .to_string(),
                    );
                    continue;
                }

                let _ = tx.try_send(serde_json::json!(["OK", ev.id, true, ""]).to_string());

                // Atomic lock-protected broadcast enforcing `can_read_event_for_pubkey` (`SEC-P4S1-04`, `SEC-P4S1-05`)
                state
                    .subscriptions
                    .broadcast_authorized_event(&state.config.community_slug, &ev);
            }
            _ => {}
        }
    }

    drop(conn_guard);
    drop(tx);
    // SEC-P4S2-05: Bound writer flush wait on disconnect so TCP zero-window tarpit peers cannot leak tasks/FDs!
    if tokio::time::timeout(Duration::from_millis(250), &mut writer_task)
        .await
        .is_err()
    {
        writer_task.abort();
    }
}

// =========================================================================
// Embedded Blossom HTTP API (`PUT /blossom/upload`, `GET/DELETE /blossom/{sha256}`)
// ZERO in-process PDF parsing (`SEC-P3-03`); strict origin/payload/replay binding (`SEC-P4S1-01`);
// zero unauthenticated existence/class/denylist oracles (`SEC-P4S1-07`); fail-closed PDF quarantine (`SEC-P4S1-06`)!
// =========================================================================

#[derive(Debug, Serialize, Deserialize)]
pub struct BlossomUploadResponse {
    pub sha256: String,
    pub storage_class: MediaClass,
    pub mime: String,
    pub size_bytes: u64,
    pub uploader_pubkey: Option<String>,
    pub scan_status: String,
}

fn auth_err(status: StatusCode, code: ErrorCode) -> (StatusCode, Json<Value>) {
    (status, Json(serde_json::json!({ "error": code.as_str() })))
}

/// Enforces dedicated isolated media `Host` header when `enforce_blossom_host_header` is active
/// (`SEC-P4S1-FU3`, `SEC-P4S2-09`, `CR-P4S2-08`): requires exactly one `Host` header, rejects
/// whitespace/control chars/`@`/`\`, and validates optional `:port` as numeric `u16`.
fn verify_blossom_host_header(
    headers: &HeaderMap,
    state: &RelayAppState,
) -> Result<(), (StatusCode, Json<Value>)> {
    if !state.config.enforce_blossom_host_header {
        return Ok(());
    }
    let mut host_iter = headers.get_all(header::HOST).iter();
    let Some(first_val) = host_iter.next() else {
        return Err(auth_err(
            StatusCode::MISDIRECTED_REQUEST,
            ErrorCode::RelayFailClosedMisconfigured,
        ));
    };
    if host_iter.next().is_some() {
        return Err(auth_err(
            StatusCode::MISDIRECTED_REQUEST,
            ErrorCode::RelayFailClosedMisconfigured,
        ));
    }
    let raw_host = first_val.to_str().unwrap_or("");
    if raw_host.is_empty()
        || raw_host
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'@')
    {
        return Err(auth_err(
            StatusCode::MISDIRECTED_REQUEST,
            ErrorCode::RelayFailClosedMisconfigured,
        ));
    }
    let host_part = if let Some((h, port_str)) = raw_host.rsplit_once(':') {
        if port_str.parse::<u16>().is_err() {
            return Err(auth_err(
                StatusCode::MISDIRECTED_REQUEST,
                ErrorCode::RelayFailClosedMisconfigured,
            ));
        }
        h
    } else {
        raw_host
    };
    let bare_host = host_part.trim_end_matches('.').to_ascii_lowercase();
    if bare_host != state.blossom_host {
        return Err(auth_err(
            StatusCode::MISDIRECTED_REQUEST,
            ErrorCode::RelayFailClosedMisconfigured,
        ));
    }
    Ok(())
}

/// Strictly authenticates `X-Nostr-Auth` (`kind:27235` `NIP-98` / `BUD-11`) bound to:
/// 1. Exact canonical `state.config.blossom_url + expected_path` (zero cross-origin replay / query smuggling)
/// 2. Exact single `method` & single `u` tag (zero duplicate-tag smuggling)
/// 3. Optional body SHA-256 binding (`payload` or `x` tag on `PUT`)
/// 4. `±60s` clock skew + real BIP-340 Schnorr signature + membership ACL BEFORE bounded 120s replay cache (`SEC-P4S1-FU2`)!
async fn authenticate_blossom_member(
    headers: &HeaderMap,
    state: &RelayAppState,
    expected_method: &str,
    expected_path: &str,
    expected_body_sha256: Option<&str>,
) -> Result<(String, Vec<CommunityRole>), (StatusCode, Json<Value>)> {
    let raw_hdr = headers
        .get("x-nostr-auth")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| auth_err(StatusCode::UNAUTHORIZED, ErrorCode::RelayAuthChallengeFailed))?;
    let auth_ev: NostrEventEnvelope = serde_json::from_str(raw_hdr)
        .map_err(|_| auth_err(StatusCode::UNAUTHORIZED, ErrorCode::RelayAuthChallengeFailed))?;

    if auth_ev.kind != 27235 {
        return Err(auth_err(
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        ));
    }

    let now = state.clock.now_unix();
    if auth_ev.created_at.abs_diff(now) > 60 {
        return Err(auth_err(
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        ));
    }

    let method_tags = auth_ev.tag_values("method");
    if method_tags.len() != 1 || method_tags[0] != expected_method {
        return Err(auth_err(
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        ));
    }

    // SEC-P4S1-01 & CR-P4S1-03: Exact canonical origin + path match (defeats cross-origin & `?` smuggling!)
    let u_tags = auth_ev.tag_values("u");
    let expected_full_url = format!(
        "{}{}",
        state
            .config
            .blossom_url
            .trim_end_matches('/')
            .to_ascii_lowercase(),
        expected_path
    );
    if u_tags.len() != 1 || u_tags[0].to_ascii_lowercase() != expected_full_url {
        return Err(auth_err(
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        ));
    }

    // Bind PUT upload body SHA-256 via `payload` (NIP-98) or `x` (BUD-11) tag (`SEC-P4S1-01`)
    if let Some(expected_sha) = expected_body_sha256 {
        let payload_tags = auth_ev.tag_values("payload");
        let x_tags = auth_ev.tag_values("x");
        let bound_sha = match (payload_tags.as_slice(), x_tags.as_slice()) {
            ([p], []) => *p,
            ([], [x]) => *x,
            ([p], [x]) if p == x => *p,
            _ => {
                return Err(auth_err(
                    StatusCode::UNAUTHORIZED,
                    ErrorCode::BlossomHashMismatch,
                ))
            }
        };
        if bound_sha != expected_sha {
            return Err(auth_err(
                StatusCode::UNAUTHORIZED,
                ErrorCode::BlossomHashMismatch,
            ));
        }
    }

    verify_nostr_event_signature(&auth_ev, "blossom-auth-sig")
        .map_err(|_| auth_err(StatusCode::UNAUTHORIZED, ErrorCode::RelayAuthChallengeFailed))?;

    // SEC-P4S1-FU2: Verify closed membership ACL BEFORE inserting into `blossom_auth_replay`
    // so non-members can NEVER pollute or churn the bounded replay cache!
    let Some((roles, _)) = state.subscriptions.get_member_acl(&auth_ev.pubkey) else {
        return Err(auth_err(
            StatusCode::FORBIDDEN,
            ErrorCode::RelayMembershipDenied,
        ));
    };

    // SEC-P4S2-08: Per-pubkey 60s Blossom HTTP rate limit preventing replay-table saturation DoS!
    if !state.try_consume_blossom_http_quota(&auth_ev.pubkey, now) {
        return Err(auth_err(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RelayRateLimited,
        ));
    }

    // Single-use `event.id` replay protection within 120s TTL (`SEC-P4S1-01`, `SEC-P4S2-08`)
    if !state.try_record_blossom_auth_id(&auth_ev.id, now) {
        return Err(auth_err(
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        ));
    }

    Ok((auth_ev.pubkey, roles))
}

async fn is_blob_denylisted_fail_closed(
    pool: &SqlitePool,
    sha256: &str,
) -> Result<bool, StatusCode> {
    sqlx::query("SELECT 1 FROM blossom_denylist WHERE lower(sha256) = ?1 LIMIT 1")
        .bind(sha256)
        .fetch_optional(pool)
        .await
        .map(|row| row.is_some())
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

async fn blossom_upload_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = verify_blossom_host_header(&headers, &state) {
        return err.into_response();
    }
    let sha256 = sha256_hex(&body);
    let (caller_pk, roles) = match authenticate_blossom_member(
        &headers,
        &state,
        "PUT",
        "/blossom/upload",
        Some(&sha256),
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => return err.into_response(),
    };

    let class_str = headers
        .get("x-blossom-class")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("B-1");
    let media_class = match class_str {
        "A" => MediaClass::ClassA,
        "B-1" => MediaClass::ClassB1,
        "B-2" => MediaClass::ClassB2,
        _ => {
            return auth_err(StatusCode::BAD_REQUEST, ErrorCode::BlossomMimeRejected).into_response()
        }
    };

    let is_educator_or_steward = roles.iter().any(|r| {
        matches!(
            r,
            CommunityRole::Educator | CommunityRole::Owner | CommunityRole::BoardAdmin
        )
    });

    // SEC-P4S1-07: Restrict unauthenticated-readable Class A uploads strictly to Educators/Board/Owners!
    if media_class == MediaClass::ClassA && !is_educator_or_steward {
        return auth_err(StatusCode::FORBIDDEN, ErrorCode::RelayChannelAclDenied).into_response();
    }

    let mime = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .split(';')
        .next()
        .unwrap_or("application/octet-stream")
        .trim()
        .to_ascii_lowercase();
    let is_classroom = headers
        .get("x-blossom-surface")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("classroom"));

    // Enforce canonical per-MIME size caps (`CR-P4S1-08` & `SEC-P4S1-09`)
    let size_u64 = body.len() as u64;
    let max_allowed_size = if media_class == MediaClass::ClassB2 {
        HOMEWORK_AUDIO_MAX_BYTES.max(HOMEWORK_PHOTO_MAX_BYTES)
    } else if mime.starts_with("image/") {
        MEDIA_IMAGE_MAX_BYTES
    } else if mime.starts_with("audio/") {
        MEDIA_AUDIO_MAX_BYTES
    } else if mime == "application/pdf" {
        MEDIA_PDF_MAX_BYTES
    } else {
        0
    };
    if size_u64 == 0 || size_u64 > max_allowed_size {
        return auth_err(StatusCode::PAYLOAD_TOO_LARGE, ErrorCode::BlossomQuotaExceeded)
            .into_response();
    }

    // Strict magic-byte + MIME + Class B-2 ciphertext check (ZERO in-process PDF object parsing!)
    if let Err(err) = validate_media_bytes_and_mime(
        &body,
        &mime,
        media_class,
        is_classroom,
        is_educator_or_steward,
        "blossom-put",
    ) {
        return auth_err(StatusCode::BAD_REQUEST, err.code).into_response();
    }

    // SEC-P4S1-FU3 & NEG-05: Structural EXIF/GPS/IPTC/XMP/comment verification on image uploads
    // (clients MUST strip via `adapter-blossom-security` before content-addressed hashing & upload!).
    if media_class != MediaClass::ClassB2 && mime.starts_with("image/") {
        if let Err(err) = assert_image_metadata_clean(&body, &mime, "blossom-put-exif") {
            return auth_err(StatusCode::BAD_REQUEST, err.code).into_response();
        }
    }

    let now = state.clock.now_unix();

    // Class B-2 strict anonymity (`uploader_pubkey = NULL`), required 64-hex `X-Delete-Token-Hash`,
    // and volatile per-learner `5/24h` + `25 MB` quota enforcement (`SEC-P4S1-09`)
    let (uploader_pubkey, delete_token_hash) = if media_class == MediaClass::ClassB2 {
        let Some(tok_hash) = headers
            .get("x-delete-token-hash")
            .and_then(|v| v.to_str().ok())
            .map(str::to_ascii_lowercase)
            .filter(|h| is_canonical_lower_hex(h, 64))
        else {
            return auth_err(StatusCode::BAD_REQUEST, ErrorCode::BlossomDeleteTokenInvalid)
                .into_response();
        };
        if !state.try_consume_homework_quota(&caller_pk, size_u64, now) {
            return auth_err(StatusCode::TOO_MANY_REQUESTS, ErrorCode::BlossomQuotaExceeded)
                .into_response();
        }
        (None, Some(tok_hash))
    } else {
        (Some(caller_pk), None)
    };

    // Fail-closed denylist & Tombstone Ledger check (`CR-P4S1-02`)
    let denied = match is_blob_denylisted_fail_closed(&state.pool, &sha256).await {
        Ok(d) => d,
        Err(status) => return auth_err(status, ErrorCode::RelayUnreachable).into_response(),
    };
    let tombstoned = match is_tombstoned(
        &state.pool,
        TombstoneArtifactType::Blob,
        &sha256,
        "blossom-tomb",
    )
    .await
    {
        Ok(t) => t,
        Err(_) => {
            return auth_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable)
                .into_response()
        }
    };
    if denied || tombstoned {
        return auth_err(StatusCode::FORBIDDEN, ErrorCode::BlossomHashDenylisted).into_response();
    }

    // SEC-P4S1-06: Fail closed on raw untrusted `application/pdf` — ALWAYS force `QUARANTINED`
    // until jailed `--network=none` `services/pdf-sanitizer-worker` flattening marks it verified!
    let scan_status = if mime == "application/pdf" || state.is_strict_quarantine() {
        "QUARANTINED"
    } else {
        "CLEAN"
    };

    let Ok(size_i64) = i64::try_from(body.len()) else {
        return auth_err(StatusCode::PAYLOAD_TOO_LARGE, ErrorCode::BlossomQuotaExceeded)
            .into_response();
    };
    let insert_res = sqlx::query(
        "INSERT OR IGNORE INTO blossom_blobs \
         (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .bind(&sha256)
    .bind(class_str)
    .bind(&mime)
    .bind(size_i64)
    .bind(&uploader_pubkey)
    .bind(&delete_token_hash)
    .bind(scan_status)
    .bind(now)
    .bind(body.as_ref())
    .execute(&state.pool)
    .await;

    let Ok(result) = insert_res else {
        return auth_err(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::RelayUnreachable)
            .into_response();
    };

    // SEC-P4S1-07 & CR-P4S1-08: Never silently downgrade storage_class or drop a new delete_token_hash on SHA collision!
    if result.rows_affected() == 0 {
        return auth_err(StatusCode::CONFLICT, ErrorCode::BlossomHashMismatch).into_response();
    }

    (
        StatusCode::CREATED,
        Json(BlossomUploadResponse {
            sha256,
            storage_class: media_class,
            mime,
            size_bytes: size_u64,
            uploader_pubkey,
            scan_status: scan_status.to_string(),
        }),
    )
        .into_response()
}

async fn blossom_get_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(raw_sha256): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_blossom_host_header(&headers, &state) {
        return err.into_response();
    }
    if !is_canonical_lower_hex(&raw_sha256, 64) {
        return auth_err(StatusCode::BAD_REQUEST, ErrorCode::BlossomHashMismatch).into_response();
    }
    let sha256 = raw_sha256;
    let has_auth_header = headers.contains_key("x-nostr-auth");
    let expected_path = format!("/blossom/{sha256}");

    // If caller supplied `x-nostr-auth`, authenticate up front; if unauthenticated, ONLY clean Class A
    // may ever be returned — ALL other outcomes return uniform `401 Unauthorized` (zero oracle — `SEC-P4S1-07`)!
    let is_authenticated = if has_auth_header {
        if let Err(err) =
            authenticate_blossom_member(&headers, &state, "GET", &expected_path, None).await
        {
            return err.into_response();
        }
        true
    } else {
        false
    };

    let denied = match is_blob_denylisted_fail_closed(&state.pool, &sha256).await {
        Ok(d) => d,
        Err(status) => return auth_err(status, ErrorCode::RelayUnreachable).into_response(),
    };
    if denied {
        return if is_authenticated {
            auth_err(StatusCode::GONE, ErrorCode::BlossomHashDenylisted).into_response()
        } else {
            auth_err(StatusCode::UNAUTHORIZED, ErrorCode::RelayAuthChallengeFailed).into_response()
        };
    }

    let row = match sqlx::query(
        "SELECT storage_class, mime, scan_status, payload FROM blossom_blobs WHERE sha256 = ?1 LIMIT 1",
    )
    .bind(&sha256)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return if is_authenticated {
                StatusCode::NOT_FOUND.into_response()
            } else {
                auth_err(StatusCode::UNAUTHORIZED, ErrorCode::RelayAuthChallengeFailed)
                    .into_response()
            }
        }
        Err(_) => {
            return auth_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable)
                .into_response()
        }
    };

    let storage_class: String = row.get("storage_class");
    if storage_class != "A" && !is_authenticated {
        return auth_err(StatusCode::UNAUTHORIZED, ErrorCode::RelayAuthChallengeFailed)
            .into_response();
    }

    let scan_status: String = row.get("scan_status");
    if scan_status != "CLEAN" {
        return if is_authenticated {
            auth_err(StatusCode::FORBIDDEN, ErrorCode::ModerationScanQuarantined).into_response()
        } else {
            auth_err(StatusCode::UNAUTHORIZED, ErrorCode::RelayAuthChallengeFailed).into_response()
        };
    }

    let payload: Vec<u8> = row.get("payload");
    if sha256_hex(&payload) != sha256 {
        return auth_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::BlossomHashMismatch,
        )
        .into_response();
    }

    let mime: String = row.get("mime");
    let mut resp_headers = HeaderMap::new();
    if let Ok(ct) = HeaderValue::from_str(&mime) {
        resp_headers.insert(header::CONTENT_TYPE, ct);
    }
    resp_headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp_headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    if storage_class != "A" {
        resp_headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
    }
    if mime.eq_ignore_ascii_case("application/pdf") {
        resp_headers.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment"),
        );
    }

    (StatusCode::OK, resp_headers, payload).into_response()
}

async fn blossom_delete_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(raw_sha256): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_blossom_host_header(&headers, &state) {
        return err.into_response();
    }
    if !is_canonical_lower_hex(&raw_sha256, 64) {
        return auth_err(StatusCode::BAD_REQUEST, ErrorCode::BlossomHashMismatch).into_response();
    }
    let sha256 = raw_sha256;
    let expected_path = format!("/blossom/{sha256}");

    // SEC-P4S1-07 & ADR-0004 §4.2 #4: Require authenticated `BUD-11` member auth BEFORE DB lookup
    // on ALL storage classes (eliminating unauth class/existence oracle while preserving `0` pubkey
    // correlation on Class B-2 capability-token deletion)!
    let (caller_pk, roles) =
        match authenticate_blossom_member(&headers, &state, "DELETE", &expected_path, None).await {
            Ok(ok) => ok,
            Err(err) => return err.into_response(),
        };

    let row = match sqlx::query(
        "SELECT storage_class, uploader_pubkey, delete_token_hash FROM blossom_blobs WHERE sha256 = ?1 LIMIT 1",
    )
    .bind(&sha256)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => {
            return auth_err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RelayUnreachable)
                .into_response()
        }
    };

    let storage_class: String = row.get("storage_class");
    let now = state.clock.now_unix();

    if storage_class == "B-2" {
        // SEC-P3-01: Zero-correlation capability-token deletion (`SHA256(token) == delete_token_hash`, 0 pubkey lookup!)
        let stored_hash: Option<String> = row.get("delete_token_hash");
        let raw_token_hex = headers
            .get("x-delete-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let Ok(token_bytes) = hex::decode(raw_token_hex) else {
            return auth_err(StatusCode::FORBIDDEN, ErrorCode::BlossomDeleteTokenInvalid)
                .into_response();
        };
        let Ok(token_arr): Result<[u8; 32], _> = token_bytes.try_into() else {
            return auth_err(StatusCode::FORBIDDEN, ErrorCode::BlossomDeleteTokenInvalid)
                .into_response();
        };
        let Some(ref expected_hash) = stored_hash else {
            return auth_err(StatusCode::FORBIDDEN, ErrorCode::BlossomDeleteTokenInvalid)
                .into_response();
        };
        if let Err(err) = verify_delete_capability_token(&token_arr, expected_hash, "blossom-del") {
            return auth_err(StatusCode::FORBIDDEN, err.code).into_response();
        }
    } else {
        // Class A / B-1: requires uploader or Steward auth
        let uploader: Option<String> = row.get("uploader_pubkey");
        let is_owner_or_steward =
            uploader.as_deref() == Some(caller_pk.as_str()) || roles.iter().any(|r| r.is_steward());
        if !is_owner_or_steward {
            return auth_err(StatusCode::FORBIDDEN, ErrorCode::RelayChannelAclDenied)
                .into_response();
        }
    }

    // CR-P4S1-01: Atomic SQLite transaction for blob delete + immutable Tombstone Ledger (`0` swallowed errors!)
    let Ok(mut tx) = state.pool.begin().await else {
        return auth_err(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::RelayUnreachable)
            .into_response();
    };
    if sqlx::query("DELETE FROM blossom_blobs WHERE sha256 = ?1")
        .bind(&sha256)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return auth_err(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::RelayUnreachable)
            .into_response();
    }
    if record_tombstone_in_tx(
        &mut tx,
        TombstoneArtifactType::Blob,
        &sha256,
        now,
        "BLOSSOM_CLIENT_DELETE",
        "blossom-del-tomb",
    )
    .await
    .is_err()
    {
        return auth_err(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::RelayUnreachable)
            .into_response();
    }
    if tx.commit().await.is_err() {
        return auth_err(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::RelayUnreachable)
            .into_response();
    }

    (StatusCode::OK, Json(serde_json::json!({ "deleted": sha256 }))).into_response()
}
