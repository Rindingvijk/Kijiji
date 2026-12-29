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

pub use crate::db::init_sqlite_pool;
use crate::{
    admin_api::{
        is_admin_dashboard_eligible, mount_admin_routes, townsquare_report_signal_post_handler,
        AdminApiState, EffectiveCommunityProfileConfig, TOWNSQUARE_REPORT_SIGNAL_MAX_BODY_BYTES,
    },
    admission::{
        append_audit_log_in_tx, hash_validated_invite_code, issue_invite_in_tx,
        issue_physical_qr_invite_in_tx, parse_grantable_role_str,
        redeem_invite_in_tx_for_community, revoke_invite_in_tx, steward_can_issue_role,
        AdmissionClaimRateLimiter, IssuedInviteOutput, PhysicalQrRateLimiter, RedeemInviteError,
        RevokeInviteError, ADMISSION_MAX_BODY_BYTES, DEFAULT_ADMISSION_INVITE_MAX_USES,
        DEFAULT_ADMISSION_INVITE_TTL_SECONDS, MAX_ADMISSION_AUTH_REPLAY_ENTRIES,
        MAX_ADMISSION_INVITE_TTL_SECONDS, MAX_ADMISSION_INVITE_USES,
        MIN_ADMISSION_INVITE_TTL_SECONDS, PHYSICAL_QR_MAX_BODY_BYTES,
    },
    auth_nip98::{verify_nip98_envelope_and_sig, Nip98ReplayCache},
    db::{BindParam, RelayDbPool, RelayRow},
    live_revocation::LiveSubscriptionRegistry,
    map_merchants::{OsmOverpassSyncPort, PinnedHttpsOsmOverpassSync},
    map_tiles::{EffectiveMapConfig, MapTileProxy, RelayMapConfig, UnavailableTileUpstream},
    sovereign_export::parse_nip40_expiration,
    startup_preflight::{
        extract_strict_origin_host, run_startup_preflight, validate_trusted_proxy_ip,
        RelayFeatureFlagsConfig, RelayServerConfig,
    },
    tombstone_ledger::{is_tombstoned, record_tombstone_in_tx, TombstoneArtifactType},
};
use adapter_blossom_security::assert_image_metadata_clean;
use axum::{
    body::Bytes,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, DefaultBodyLimit, Path, Query, State,
    },
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Extension, Json, Router,
};
use core_custody::{is_canonical_lower_hex, verify_nostr_event_signature};
use core_ports::{ClockPort, EntropyPort, TelemetryAndRedactionPort, TileUpstreamPort};
use core_protocol_engine::{
    channel_acl::{
        can_read_channel, can_read_classroom_event_at, check_community_event_write,
        check_event_channel_writes, check_governance_kind_write, check_news_and_calendar_write,
        extract_event_channel_scopes, is_valid_member_group_slug, ChannelAclPolicy,
        ClassroomCoursePublishAcl, KIND_NIP09_DELETION, KIND_NIP59_GIFT_WRAP,
    },
    classroom::{
        is_classroom_status_visible_to_learners_at_parts, parse_classroom_publish_status_strict,
        reject_raw_html_or_script, validate_classroom_event_tags_and_content,
        KIND_CLASSROOM_LESSON, KIND_CLASSROOM_SYLLABUS,
    },
    commerce::{validate_market_listing_30402, validate_nip99_marketplace_event},
    directory_and_gps::enforce_zero_gps_on_event,
    handles_and_profiles::{
        confusable_skeleton, handle_skeleton, has_forbidden_control_or_bidi, is_canonical_hex64,
        normalize_and_validate_handle, normalize_and_validate_handle_for_community,
        validate_profile_metadata,
    },
    moderation_and_blossom::{
        is_class_b2_hard_ttl_expired, sha256_hex, validate_media_bytes_and_mime,
        validate_static_pdf_no_active_objects, verify_delete_capability_token,
    },
    nip42::{validate_relay_boot_preflight, verify_nip42_auth_event},
    nip57::{
        is_zappable_addressable_kind, is_zappable_kind, parse_addressable_coord,
        validate_mainnet_bolt11_amount_sats, verify_local_zap_receipt_envelope, KIND_ZAP_RECEIPT,
    },
    scope_firewall::validate_outbound_scope,
};
use core_redaction::{contains_gps_pattern, scrub_text_value, RedactionClass, RedactionGate};
use core_types::{
    CircularEconomyNip11V1, CommunityLnurlMode, CommunityRole, DomainError, ErrorCode, MediaClass,
    NostrEventEnvelope, NostrProfileMetadata, RelayScope, DEFAULT_FALLBACK_LNURL_DOMAIN,
    DEFAULT_HANDLE_RESERVATION_TTL_SECONDS, HOMEWORK_AUDIO_MAX_BYTES,
    HOMEWORK_LEARNER_ACTIVE_CAP_BYTES, HOMEWORK_PHOTO_MAX_BYTES, HOMEWORK_UPLOAD_RATE_CAP_PER_24H,
    MAX_HANDLE_RENAMES_PER_30D, MEDIA_AUDIO_MAX_BYTES, MEDIA_IMAGE_MAX_BYTES, MEDIA_PDF_MAX_BYTES,
    MEMBER_GROUP_CREATE_MAX_PER_24H, MEMBER_GROUP_CREATE_WINDOW_SECS,
    PRIVILEGED_HANDLE_COOLDOWN_SECONDS, SECONDS_PER_DAY,
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, QueryBuilder, Sqlite};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path as FsPath, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex, RwLock,
};
use std::time::Duration;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

/// Hard WS frame size ceiling (`64 KiB`, `SEC-P4S1-09`).
const MAX_WS_FRAME_BYTES: usize = 64 * 1024;
/// Default Blossom storage quota (`2 GiB`, configurable via `PCA_BLOSSOM_MAX_BYTES`).
pub const DEFAULT_BLOSSOM_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default Blossom storage/disk circuit-breaker threshold (`95%`, configurable `50..=99`).
pub const DEFAULT_BLOSSOM_DISK_CIRCUIT_BREAKER_PCT: u8 = 95;
/// Allowed bounds for `PCA_BLOSSOM_DISK_CIRCUIT_BREAKER_PCT`.
pub const MIN_BLOSSOM_DISK_CIRCUIT_BREAKER_PCT: u8 = 50;
pub const MAX_BLOSSOM_DISK_CIRCUIT_BREAKER_PCT: u8 = 99;
/// Minimum configurable byte ceiling for `PCA_BLOSSOM_MAX_BYTES` / `PCA_DATA_DIR_MAX_BYTES`.
const MIN_CONFIGURED_STORAGE_MAX_BYTES: u64 = 1_024;
/// Grace period before deleting unreferenced Class `B-1` blobs (`7 days` = `604_800 s`).
const BLOSSOM_ORPHAN_B1_GRACE_SECONDS: i64 = 7 * 86_400;
/// Grace period before deleting unreferenced `QUARANTINED` blobs (`24 hours` = `86_400 s`).
const BLOSSOM_ORPHAN_QUARANTINED_GRACE_SECONDS: i64 = 86_400;
/// Bounded traversal cap for safe-Rust optional `PCA_DATA_DIR_MAX_BYTES` measurement.
const MAX_DATA_DIR_WALK_ENTRIES: usize = 100_000;

/// Pure-safe-Rust (`FROM scratch` & dual SQLite/PostgreSQL compatible) Blossom storage and optional
/// data-dir disk-usage circuit-breaker configuration (`FA1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlossomStorageCircuitBreakerConfig {
    /// Logical ceiling on `SUM(size_bytes)` across `blossom_blobs` (`PCA_BLOSSOM_MAX_BYTES`).
    pub max_blossom_bytes: u64,
    /// Fail-closed percentage threshold (`50..=99`, default `95` -> rejects uploads at `>= 95%`).
    pub circuit_breaker_pct: u8,
    /// Optional ceiling on safe-Rust measured SQLite DB + WAL/SHM + tile-cache bytes
    /// (`PCA_DATA_DIR_MAX_BYTES`).
    pub data_dir_max_bytes: Option<u64>,
    /// Optional local SQLite file path derived from `PCA_DATABASE_URL` (never echoed in errors).
    pub sqlite_file_path: Option<PathBuf>,
}

impl Default for BlossomStorageCircuitBreakerConfig {
    fn default() -> Self {
        Self {
            max_blossom_bytes: DEFAULT_BLOSSOM_MAX_BYTES,
            circuit_breaker_pct: DEFAULT_BLOSSOM_DISK_CIRCUIT_BREAKER_PCT,
            data_dir_max_bytes: None,
            sqlite_file_path: None,
        }
    }
}

/// Extracts a local filesystem path from a `sqlite:` URL (`None` for `:memory:` or PostgreSQL).
#[must_use]
fn extract_sqlite_file_path_from_url(db_url: &str) -> Option<PathBuf> {
    let trimmed = db_url.trim();
    let lower = trimmed.to_ascii_lowercase();
    let rest = if lower.starts_with("sqlite://") {
        &trimmed[9..]
    } else if lower.starts_with("sqlite:") {
        &trimmed[7..]
    } else {
        return None;
    };
    let path_only = rest.split_once('?').map_or(rest, |(p, _)| p).trim();
    if path_only.is_empty() || path_only.eq_ignore_ascii_case(":memory:") {
        return None;
    }
    Some(PathBuf::from(path_only))
}

/// Parses `PCA_BLOSSOM_DISK_CIRCUIT_BREAKER_PCT`, `PCA_BLOSSOM_MAX_BYTES`, and optional
/// `PCA_DATA_DIR_MAX_BYTES` fail-closed pre-DB/pre-bind (`0` raw env value echoes).
pub fn parse_blossom_storage_env_config<F>(
    mut env_lookup: F,
    db_url: Option<&str>,
    trace_id: &str,
) -> Result<BlossomStorageCircuitBreakerConfig, DomainError>
where
    F: FnMut(&str) -> Option<String>,
{
    let circuit_breaker_pct = match env_lookup("PCA_BLOSSOM_DISK_CIRCUIT_BREAKER_PCT") {
        None => DEFAULT_BLOSSOM_DISK_CIRCUIT_BREAKER_PCT,
        Some(raw) => {
            let trimmed = raw.trim();
            let parsed = trimmed.parse::<u8>().map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::blossom",
                    trace_id,
                )
                .with_detail("PCA_BLOSSOM_DISK_CIRCUIT_BREAKER_PCT must be an integer in 50..=99")
            })?;
            if !(MIN_BLOSSOM_DISK_CIRCUIT_BREAKER_PCT..=MAX_BLOSSOM_DISK_CIRCUIT_BREAKER_PCT)
                .contains(&parsed)
            {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::blossom",
                    trace_id,
                )
                .with_detail("PCA_BLOSSOM_DISK_CIRCUIT_BREAKER_PCT out of 50..=99 range"));
            }
            parsed
        }
    };

    let max_blossom_bytes = match env_lookup("PCA_BLOSSOM_MAX_BYTES") {
        None => DEFAULT_BLOSSOM_MAX_BYTES,
        Some(raw) => {
            let parsed = raw.trim().parse::<u64>().map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::blossom",
                    trace_id,
                )
                .with_detail("PCA_BLOSSOM_MAX_BYTES must be a positive integer >= 1024")
            })?;
            if parsed < MIN_CONFIGURED_STORAGE_MAX_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::blossom",
                    trace_id,
                )
                .with_detail("PCA_BLOSSOM_MAX_BYTES below minimum 1024 bytes"));
            }
            parsed
        }
    };

    let data_dir_max_bytes = match env_lookup("PCA_DATA_DIR_MAX_BYTES") {
        None => None,
        Some(raw) => {
            let parsed = raw.trim().parse::<u64>().map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::blossom",
                    trace_id,
                )
                .with_detail("PCA_DATA_DIR_MAX_BYTES must be a positive integer >= 1024")
            })?;
            if parsed < MIN_CONFIGURED_STORAGE_MAX_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::blossom",
                    trace_id,
                )
                .with_detail("PCA_DATA_DIR_MAX_BYTES below minimum 1024 bytes"));
            }
            Some(parsed)
        }
    };

    let sqlite_file_path = db_url.and_then(extract_sqlite_file_path_from_url);

    Ok(BlossomStorageCircuitBreakerConfig {
        max_blossom_bytes,
        circuit_breaker_pct,
        data_dir_max_bytes,
        sqlite_file_path,
    })
}

/// Returns `true` when `projected_bytes >= max_bytes * threshold_pct / 100` using overflow-free
/// `u128` arithmetic (or fail-closed when `max_bytes == 0`).
#[must_use]
fn storage_usage_trips_circuit_breaker(
    current_bytes: u64,
    incoming_bytes: u64,
    max_bytes: u64,
    threshold_pct: u8,
) -> bool {
    if max_bytes == 0 || threshold_pct == 0 {
        return true;
    }
    let projected = u128::from(current_bytes).saturating_add(u128::from(incoming_bytes));
    let lhs = projected.saturating_mul(100);
    let rhs = u128::from(max_bytes).saturating_mul(u128::from(threshold_pct));
    lhs >= rhs
}

/// Pure-safe-Rust measurement of SQLite DB (+ `-wal`/`-shm` sidecars) and tile-cache directory
/// regular files (`0` `unsafe`, `0` symlink traversal, `FROM scratch` & cross-platform safe).
fn measure_local_data_bytes_safe(
    sqlite_file: Option<&FsPath>,
    tile_cache_dir: Option<&FsPath>,
) -> u64 {
    let mut total: u64 = 0;

    if let Some(db_path) = sqlite_file {
        if let Ok(meta) = std::fs::symlink_metadata(db_path) {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = OsString::from(db_path.as_os_str());
            sidecar.push(suffix);
            if let Ok(meta) = std::fs::symlink_metadata(PathBuf::from(sidecar)) {
                if meta.is_file() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }

    if let Some(cache_dir) = tile_cache_dir.filter(|p| !p.as_os_str().is_empty()) {
        let mut stack = vec![cache_dir.to_path_buf()];
        let mut visited: usize = 0;
        while let Some(dir) = stack.pop() {
            if visited >= MAX_DATA_DIR_WALK_ENTRIES {
                break;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                visited = visited.saturating_add(1);
                if visited >= MAX_DATA_DIR_WALK_ENTRIES {
                    break;
                }
                let path = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_file() {
                    total = total.saturating_add(meta.len());
                } else if meta.is_dir() {
                    stack.push(path);
                }
            }
        }
    }

    total
}

/// Hydrated in-memory ACL index for `kind:30023` Classroom lessons derived strictly from the latest
/// deduplicated active `kind:30004` courses authored by currently active, non-banned
/// `Owner | BoardAdmin | Educator` members (`FA1`, `FB1`, `HIGH-1`, `CR-FA-02`, `SEC-FB-03`).
/// Stores per-course `ClassroomCoursePublishAcl` (never flattened roles, never static `is_published`)
/// so scheduled courses activate dynamically at `ClockPort >= publish_at_unix` and draft/archived
/// courses can never grant learner access to shared lessons.
#[derive(Debug, Default, Clone)]
struct ClassroomLessonAclIndex {
    /// Fail-closed latch set on refresh error so no stale ACLs can ever be served.
    poisoned_fail_closed: bool,
    /// Authoritative `"30023:<lowercase_pubkey>:<d_slug>"` -> per-course publish+role ACL entries.
    /// Steward (`Owner | BoardAdmin`) courses may reference any lesson pubkey; non-Steward
    /// `Educator` courses may ONLY reference their own lesson pubkey (`a_pk == course_author_pk`).
    by_lesson_coord: HashMap<String, Vec<ClassroomCoursePublishAcl>>,
    /// Zero-`a`-tag fallback strictly for Steward (`Owner | BoardAdmin`) courses with 0 `a`-tags.
    by_steward_course_slug: HashMap<String, Vec<ClassroomCoursePublishAcl>>,
    /// Zero-`a`-tag fallback strictly for non-Steward `Educator` courses with 0 `a`-tags,
    /// author-bound to `(course_author_pubkey, course_slug)`.
    by_educator_course_slug: HashMap<(String, String), Vec<ClassroomCoursePublishAcl>>,
}
/// Bounded per-socket outbound frame buffer preventing slow-consumer OOM on 1 GB BYOR nodes.
const WS_OUTBOUND_CHANNEL_CAPACITY: usize = 64;
/// Cap on simultaneous unauthenticated sockets pending `NIP-42` `AUTH`.
const MAX_UNAUTH_SOCKETS: usize = 100;
/// Maximum total frames allowed before completing `NIP-42` `AUTH` (`SEC-P4S2-05`).
const MAX_PRE_AUTH_FRAMES: usize = 4;
/// Hard entry cap on `blossom_auth_replay` (fail-closed when saturated with unexpired tokens — `SEC-P4S2-08`).
const MAX_BLOSSOM_AUTH_REPLAY_ENTRIES: usize = 10_000;
/// Per-pubkey Blossom HTTP rate cap per 60s window (`SEC-P4S2-08`).
const BLOSSOM_HTTP_MAX_REQ_PER_MIN: usize = 60;
/// Maximum items in any `REQ` filter array (`kinds`/`authors`/`ids`) preventing SQLite variable-limit DoS (`CR-P4S2-08`).
const MAX_REQ_FILTER_ITEMS: usize = 256;
/// Maximum events returned by a single `REQ` backfill query.
const MAX_REQ_LIMIT: usize = 500;
const DEFAULT_REQ_LIMIT: usize = 200;
/// Bounded volatile public discovery IP rate limiter caps (`SEC-P4S5-07`: <=10,000 entries, <=24h TTL, RAM only).
const MAX_PUBLIC_IP_LIMITER_ENTRIES: usize = 10_000;
const PUBLIC_IP_ENTRY_TTL_SECONDS: i64 = 86_400;
const PUBLIC_DISCOVERY_MAX_REQ_PER_MIN: usize = 60;
const HANDLE_PUT_MAX_BODY_BYTES: usize = 4 * 1024;

/// Pre-live authenticated 2nd-screen POS read-only session channel bounds (`ARCH-P4S6-001` §6.2, `SEC-P4S6-SPEC-05`).
const POS_DISPLAY_MAX_BODY_BYTES: usize = 4 * 1024;
const POS_DISPLAY_MAX_TTL_SECONDS: u64 = 300;
const POS_DISPLAY_PAID_GRACE_SECONDS: i64 = 15;
const POS_DISPLAY_MAX_ACTIVE_PER_CREATOR: usize = 5;
const POS_DISPLAY_MAX_GLOBAL_SESSIONS: usize = 1_000;
const POS_DISPLAY_IP_MAX_REQ_PER_MIN: usize = 120;
const POS_DISPLAY_IP_LIMITER_MAX_ENTRIES: usize = 4_096;
const POS_DISPLAY_IP_ENTRY_TTL_SECONDS: i64 = 86_400;
const POS_DISPLAY_MAX_AMOUNT_SATS: u64 = 100_000_000;
const POS_DISPLAY_MAX_FIAT_MAJOR: u64 = 100_000_000;
const POS_DISPLAY_MAX_SHOP_NAME_CHARS: usize = 64;
const POS_DISPLAY_MAX_INVOICE_BYTES: usize = 2_048;

/// NIP-78 application-specific data event kind carrying member-created NIP-29 group metadata.
const KIND_COMMUNITY_GROUP_META: u16 = 30078;
/// Prefix for member-created NIP-29 group metadata `d`-tags (`kijiji/group/<slug>/<creator_pk>`).
const COMMUNITY_GROUP_D_TAG_PREFIX: &str = "kijiji/group/";
/// Bounded in-memory cap on tracked member-created NIP-29 community groups.
const MAX_TRACKED_COMMUNITY_NIP29_GROUPS: usize = 4_096;
/// Bounded member-list cap inside a single `invite_only` group metadata payload.
const MAX_COMMUNITY_GROUP_MEMBER_PUBKEYS: usize = 512;

/// Durable `moderation_audit_log.action` marker for Steward NIP-29 group archival (`SEC-D-03`).
const AUDIT_ACTION_GROUP_ARCHIVED_BY_STEWARD: &str = "GROUP_ARCHIVED_BY_STEWARD";
/// Durable `moderation_audit_log.action` marker for Owner/BoardAdmin NIP-29 group restoration (`ADR-0006` §15.4).
const AUDIT_ACTION_GROUP_RESTORED_BY_STEWARD: &str = "GROUP_RESTORED_BY_STEWARD";
/// Durable `moderation_audit_log.reason_code` for Steward NIP-29 group archival (`SEC-D-03`).
const AUDIT_REASON_STEWARD_GROUP_ARCHIVED: &str = "STEWARD_GROUP_ARCHIVED";

/// Computes the 80-bit (20 lowercase hex char) cryptographic creator-binding suffix for
/// non-steward `NIP-29` community group slugs (`SEC-SB-02A`, `SEC-D-02`):
/// `hex(sha256("kijiji:group-owner:v1:" || creator_pubkey)[..10])`.
#[must_use]
fn community_group_creator_slug_tag(creator_pubkey: &str) -> String {
    let digest = Sha256::digest(format!("kijiji:group-owner:v1:{creator_pubkey}").as_bytes());
    hex::encode(&digest[..10])
}

#[must_use]
fn is_community_group_meta_30078_event(ev: &NostrEventEnvelope) -> bool {
    ev.kind == KIND_COMMUNITY_GROUP_META
        && ev.tags.iter().any(|t| {
            t.len() >= 2
                && t[0] == "d"
                && t[1].starts_with(COMMUNITY_GROUP_D_TAG_PREFIX)
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommunityGroupAccessMode {
    OpenCommunity,
    InviteOnly,
}

impl CommunityGroupAccessMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::OpenCommunity => "open_community",
            Self::InviteOnly => "invite_only",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CommunityNip29GroupState {
    slug: String,
    name: String,
    description: String,
    creator_pubkey: String,
    access_mode: CommunityGroupAccessMode,
    member_pubkeys: BTreeSet<String>,
    archived: bool,
    archived_reason: Option<String>,
    steward_archived_durable: bool,
    first_created_at_unix: i64,
    updated_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommunityNip29GroupSnapshot {
    pub slug: String,
    pub name: String,
    pub description: String,
    pub access_mode: &'static str,
    pub creator_pubkey: String,
    pub member_count: u64,
    pub is_archived: bool,
    pub archived_reason: Option<String>,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

#[derive(Deserialize)]
struct CommunityGroupMetaWire {
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    about: Option<String>,
    #[serde(default)]
    access_mode: Option<String>,
    #[serde(default)]
    visibility: Option<String>,
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    creator_pubkey: Option<String>,
    #[serde(default)]
    member_pubkeys: Vec<String>,
}

#[derive(Debug)]
pub(crate) struct ParsedCommunityGroupMeta {
    pub(crate) slug: String,
    pub(crate) name: Option<String>,
    pub(crate) description: Option<String>,
    bound_creator_pk: Option<String>,
    effective_creator_pk: String,
    access_mode: CommunityGroupAccessMode,
    member_pubkeys: BTreeSet<String>,
    pub(crate) archived: bool,
}

pub(crate) fn parse_community_group_meta_event_pub(
    ev_pubkey: &str,
    tags: &[Vec<String>],
    content: &str,
    author_is_steward: bool,
    strict_member_pubkeys: bool,
) -> Option<ParsedCommunityGroupMeta> {
    parse_community_group_meta_event(
        ev_pubkey,
        tags,
        content,
        author_is_steward,
        strict_member_pubkeys,
    )
}

fn parse_community_group_meta_event(
    ev_pubkey: &str,
    tags: &[Vec<String>],
    content: &str,
    author_is_steward: bool,
    strict_member_pubkeys: bool,
) -> Option<ParsedCommunityGroupMeta> {
    if !is_canonical_hex64(ev_pubkey) {
        return None;
    }
    let has_nip70 = tags.iter().any(|t| t.len() == 1 && t[0] == "-");
    if !has_nip70 {
        return None;
    }
    // Reject any `h`-tag smuggling on group metadata events (`SEC-P4S0-01`)
    if tags.iter().any(|t| t.first().map(String::as_str) == Some("h")) {
        return None;
    }
    // SEC-D-02: Reject any NIP-40 `expiration` tag on `kind:30078` group metadata fail-closed so
    // `invite_only` rosters and Steward archival events can NEVER expire and reopen access!
    if tags.iter().any(|t| {
        t.first()
            .is_some_and(|k| k.eq_ignore_ascii_case("expiration"))
    }) {
        return None;
    }
    let d_tags: Vec<&str> = tags
        .iter()
        .filter(|t| t.len() >= 2 && t[0] == "d")
        .map(|t| t[1].as_str())
        .collect();
    if d_tags.len() != 1 {
        return None;
    }
    let remainder = d_tags[0].strip_prefix(COMMUNITY_GROUP_D_TAG_PREFIX)?;

    let (slug, bound_creator_pk): (&str, Option<&str>) =
        if let Some((slug_part, creator_part)) = remainder.split_once('/') {
            // SEC-D-02: Explicitly reject leading `#` in d-tag slugs; only bare `group-...` permitted.
            if creator_part.contains('/')
                || slug_part.starts_with('#')
                || !is_valid_member_group_slug(slug_part)
                || !is_canonical_hex64(creator_part)
            {
                return None;
            }
            if ev_pubkey != creator_part && !author_is_steward {
                return None;
            }
            // SEC-SB-02A / SEC-D-02: Non-steward group slugs MUST carry the 80-bit cryptographic
            // creator-binding suffix (`-<20hex>`), while Stewards retain vanity `group-<slug>`.
            if !author_is_steward {
                let expected_suffix = format!("-{}", community_group_creator_slug_tag(creator_part));
                if !slug_part.ends_with(&expected_suffix) {
                    return None;
                }
            }
            (slug_part, Some(creator_part))
        } else {
            if remainder.starts_with('#')
                || !is_valid_member_group_slug(remainder)
                || !author_is_steward
            {
                return None;
            }
            (remainder, None)
        };

    let wire: CommunityGroupMetaWire = serde_json::from_str(content).ok()?;
    if let Some(ref wire_slug) = wire.slug {
        let trimmed = wire_slug.trim();
        if trimmed.starts_with('#') || trimmed != slug {
            return None;
        }
    }
    let mode_raw = wire
        .access_mode
        .as_deref()
        .or(wire.visibility.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("open_community");
    let access_mode = match mode_raw.to_ascii_lowercase().as_str() {
        "open_community" => CommunityGroupAccessMode::OpenCommunity,
        "invite_only" => CommunityGroupAccessMode::InviteOnly,
        _ => return None,
    };

    if wire.member_pubkeys.len() > MAX_COMMUNITY_GROUP_MEMBER_PUBKEYS {
        return None;
    }
    let effective_creator_pk = if let Some(bound) = bound_creator_pk {
        bound.to_string()
    } else {
        wire.creator_pubkey
            .as_deref()
            .map(str::trim)
            .filter(|pk| is_canonical_hex64(pk))
            .map(ToString::to_string)
            .unwrap_or_else(|| ev_pubkey.to_string())
    };

    let mut member_pubkeys = BTreeSet::new();
    member_pubkeys.insert(effective_creator_pk.clone());
    for raw_pk in &wire.member_pubkeys {
        let trimmed = raw_pk.trim();
        if is_canonical_hex64(trimmed) {
            member_pubkeys.insert(trimmed.to_string());
        } else if strict_member_pubkeys {
            return None;
        }
    }

    let parsed_name = wire
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let parsed_description = wire
        .description
        .as_deref()
        .or(wire.about.as_deref())
        .map(str::trim)
        .map(ToString::to_string);

    Some(ParsedCommunityGroupMeta {
        slug: slug.to_string(),
        name: parsed_name,
        description: parsed_description,
        bound_creator_pk: bound_creator_pk.map(ToString::to_string),
        effective_creator_pk,
        access_mode,
        member_pubkeys,
        archived: wire.archived,
    })
}

/// Canonical RBAC primary-role precedence (`Owner > BoardAdmin > Moderator > Educator >
/// VerifiedMerchant > ShopManager > CashierPos > ProgramMember > Neighbor > ProbationMember > Tourist`).
const fn community_role_precedence_rank(role: CommunityRole) -> u8 {
    match role {
        CommunityRole::Owner => 0,
        CommunityRole::BoardAdmin => 1,
        CommunityRole::Moderator => 2,
        CommunityRole::Educator => 3,
        CommunityRole::VerifiedMerchant => 4,
        CommunityRole::ShopManager => 5,
        CommunityRole::CashierPos => 6,
        CommunityRole::ProgramMember => 7,
        CommunityRole::Neighbor => 8,
        CommunityRole::ProbationMember => 9,
        CommunityRole::Tourist => 10,
    }
}

fn primary_community_role(roles: &[CommunityRole]) -> Option<CommunityRole> {
    roles
        .iter()
        .copied()
        .min_by_key(|&role| community_role_precedence_rank(role))
}

fn zeroize_string(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

#[derive(Default)]
struct PosDisplayIpRateLimiter {
    entries: HashMap<String, (i64, Vec<i64>)>,
}

impl PosDisplayIpRateLimiter {
    fn try_consume(&mut self, ip_key: &str, now_unix: i64) -> bool {
        if self.entries.len() >= POS_DISPLAY_IP_LIMITER_MAX_ENTRIES
            && !self.entries.contains_key(ip_key)
        {
            self.entries.retain(|_, (last_seen, _)| {
                now_unix.saturating_sub(*last_seen) < POS_DISPLAY_IP_ENTRY_TTL_SECONDS
            });
            if self.entries.len() >= POS_DISPLAY_IP_LIMITER_MAX_ENTRIES {
                return false;
            }
        }
        let (last_seen, window) = self
            .entries
            .entry(ip_key.to_string())
            .or_insert_with(|| (now_unix, Vec::new()));
        *last_seen = now_unix;
        window.retain(|&ts| now_unix.saturating_sub(ts) < 60);
        if window.len() >= POS_DISPLAY_IP_MAX_REQ_PER_MIN {
            return false;
        }
        window.push(now_unix);
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PosSessionStatus {
    Pending,
    Paid,
}

impl PosSessionStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Paid => "paid",
        }
    }
}

/// Strictly RAM-only volatile 2nd-screen POS session record (`SEC-P4S6-SPEC-05`, ZERO disk persistence!).
struct PosDisplaySession {
    creator_pubkey: String,
    shop_pubkey: String,
    status: PosSessionStatus,
    amount_sats: u64,
    invoice: Option<String>,
    created_at_unix: i64,
    expires_at_unix: i64,
    settled_at_unix: Option<i64>,
    shop_name: Option<String>,
    fiat_currency: Option<String>,
    fiat_major: Option<u64>,
}

impl Drop for PosDisplaySession {
    fn drop(&mut self) {
        zeroize_string(&mut self.creator_pubkey);
        zeroize_string(&mut self.shop_pubkey);
        if let Some(ref mut inv) = self.invoice {
            zeroize_string(inv);
        }
        if let Some(ref mut name) = self.shop_name {
            zeroize_string(name);
        }
        if let Some(ref mut cur) = self.fiat_currency {
            zeroize_string(cur);
        }
    }
}

#[derive(Default)]
struct PosDisplaySessionStore {
    sessions: BTreeMap<String, PosDisplaySession>,
}

impl PosDisplaySessionStore {
    fn prune_expired(&mut self, now_unix: i64) {
        self.sessions.retain(|_, s| {
            let within_expiry = now_unix < s.expires_at_unix;
            let within_paid_grace = s
                .settled_at_unix
                .is_none_or(|st| now_unix.saturating_sub(st) < POS_DISPLAY_PAID_GRACE_SECONDS);
            within_expiry && within_paid_grace
        });
    }
}

#[derive(Default)]
struct PublicIpRateLimiter {
    entries: HashMap<String, (i64, Vec<i64>)>,
}

impl PublicIpRateLimiter {
    fn try_consume(&mut self, ip_key: &str, now_unix: i64) -> bool {
        // Evict stale >24h entries when approaching cap
        if self.entries.len() >= MAX_PUBLIC_IP_LIMITER_ENTRIES
            && !self.entries.contains_key(ip_key)
        {
            self.entries
                .retain(|_, (last_seen, _)| now_unix.saturating_sub(*last_seen) < PUBLIC_IP_ENTRY_TTL_SECONDS);
            if self.entries.len() >= MAX_PUBLIC_IP_LIMITER_ENTRIES {
                return false;
            }
        }
        let (last_seen, window) = self
            .entries
            .entry(ip_key.to_string())
            .or_insert_with(|| (now_unix, Vec::new()));
        *last_seen = now_unix;
        window.retain(|&ts| now_unix.saturating_sub(ts) < 60);
        if window.len() >= PUBLIC_DISCOVERY_MAX_REQ_PER_MIN {
            return false;
        }
        window.push(now_unix);
        true
    }
}

/// Lock-free atomic runtime feature-flag & emergency kill-switch store (`PHASE_5_EXECUTION_PLAN.md` §2.3).
/// Exposes all 9 canonical `FF_*` flags so internal circuit breakers or tests can latch kill switches
/// instantaneously without restarting the relay.
pub struct RuntimeFeatureFlags {
    blossom_uploads_enabled: AtomicBool,
    int06_strict_quarantine: AtomicBool,
    pos_display_enabled: AtomicBool,
    merchant_discount_publish: AtomicBool,
    push_bridge_enabled: AtomicBool,
    classroom_federated_sync: AtomicBool,
    managed_tenant_provisioning: AtomicBool,
    public_nostr_scope_enabled: AtomicBool,
    fiat_rate_secondary_only: AtomicBool,
}

impl RuntimeFeatureFlags {
    #[must_use]
    pub fn from_config(cfg: &RelayFeatureFlagsConfig) -> Self {
        Self {
            blossom_uploads_enabled: AtomicBool::new(cfg.blossom_uploads_enabled),
            int06_strict_quarantine: AtomicBool::new(cfg.int06_strict_quarantine),
            pos_display_enabled: AtomicBool::new(cfg.pos_display_enabled),
            merchant_discount_publish: AtomicBool::new(cfg.merchant_discount_publish),
            push_bridge_enabled: AtomicBool::new(cfg.push_bridge_enabled),
            classroom_federated_sync: AtomicBool::new(cfg.classroom_federated_sync),
            managed_tenant_provisioning: AtomicBool::new(cfg.managed_tenant_provisioning),
            public_nostr_scope_enabled: AtomicBool::new(cfg.public_nostr_scope_enabled),
            fiat_rate_secondary_only: AtomicBool::new(cfg.fiat_rate_secondary_only),
        }
    }

    #[must_use]
    pub fn blossom_uploads_enabled(&self) -> bool {
        self.blossom_uploads_enabled.load(Ordering::SeqCst)
    }

    pub fn set_blossom_uploads_enabled(&self, enabled: bool) {
        self.blossom_uploads_enabled.store(enabled, Ordering::SeqCst);
    }

    #[must_use]
    pub fn int06_strict_quarantine(&self) -> bool {
        self.int06_strict_quarantine.load(Ordering::SeqCst)
    }

    pub fn set_int06_strict_quarantine(&self, enabled: bool) {
        self.int06_strict_quarantine.store(enabled, Ordering::SeqCst);
    }

    #[must_use]
    pub fn pos_display_enabled(&self) -> bool {
        self.pos_display_enabled.load(Ordering::SeqCst)
    }

    pub fn set_pos_display_enabled(&self, enabled: bool) {
        self.pos_display_enabled.store(enabled, Ordering::SeqCst);
    }

    #[must_use]
    pub fn merchant_discount_publish(&self) -> bool {
        self.merchant_discount_publish.load(Ordering::SeqCst)
    }

    pub fn set_merchant_discount_publish(&self, enabled: bool) {
        self.merchant_discount_publish
            .store(enabled, Ordering::SeqCst);
    }

    #[must_use]
    pub fn push_bridge_enabled(&self) -> bool {
        self.push_bridge_enabled.load(Ordering::SeqCst)
    }

    pub fn set_push_bridge_enabled(&self, enabled: bool) {
        self.push_bridge_enabled.store(enabled, Ordering::SeqCst);
    }

    #[must_use]
    pub fn classroom_federated_sync(&self) -> bool {
        self.classroom_federated_sync.load(Ordering::SeqCst)
    }

    pub fn set_classroom_federated_sync(&self, enabled: bool) {
        self.classroom_federated_sync
            .store(enabled, Ordering::SeqCst);
    }

    #[must_use]
    pub fn managed_tenant_provisioning(&self) -> bool {
        self.managed_tenant_provisioning.load(Ordering::SeqCst)
    }

    pub fn set_managed_tenant_provisioning(&self, enabled: bool) {
        self.managed_tenant_provisioning
            .store(enabled, Ordering::SeqCst);
    }

    #[must_use]
    pub fn public_nostr_scope_enabled(&self) -> bool {
        self.public_nostr_scope_enabled.load(Ordering::SeqCst)
    }

    pub fn set_public_nostr_scope_enabled(&self, enabled: bool) {
        self.public_nostr_scope_enabled
            .store(enabled, Ordering::SeqCst);
    }

    #[must_use]
    pub fn fiat_rate_secondary_only(&self) -> bool {
        self.fiat_rate_secondary_only.load(Ordering::SeqCst)
    }

    pub fn set_fiat_rate_secondary_only(&self, enabled: bool) {
        self.fiat_rate_secondary_only
            .store(enabled, Ordering::SeqCst);
    }

    /// Returns all 9 canonical `(env_name, enabled)` flag tuples in deterministic order.
    #[must_use]
    pub fn entries(&self) -> [(&'static str, bool); 9] {
        [
            ("FF_BLOSSOM_UPLOADS_ENABLED", self.blossom_uploads_enabled()),
            ("FF_INT06_STRICT_QUARANTINE", self.int06_strict_quarantine()),
            ("FF_POS_DISPLAY_ENABLED", self.pos_display_enabled()),
            (
                "FF_MERCHANT_DISCOUNT_PUBLISH",
                self.merchant_discount_publish(),
            ),
            ("FF_PUSH_BRIDGE_ENABLED", self.push_bridge_enabled()),
            (
                "FF_CLASSROOM_FEDERATED_SYNC",
                self.classroom_federated_sync(),
            ),
            (
                "FF_MANAGED_TENANT_PROVISIONING",
                self.managed_tenant_provisioning(),
            ),
            (
                "FF_PUBLIC_NOSTR_SCOPE_ENABLED",
                self.public_nostr_scope_enabled(),
            ),
            (
                "FF_FIAT_RATE_SECONDARY_ONLY",
                self.fiat_rate_secondary_only(),
            ),
        ]
    }

    /// Returns the number of canonical flags currently set to `true`.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.entries().into_iter().filter(|&(_, on)| on).count()
    }

    #[must_use]
    pub fn snapshot(&self) -> RelayFeatureFlagsConfig {
        RelayFeatureFlagsConfig {
            blossom_uploads_enabled: self.blossom_uploads_enabled(),
            int06_strict_quarantine: self.int06_strict_quarantine(),
            pos_display_enabled: self.pos_display_enabled(),
            merchant_discount_publish: self.merchant_discount_publish(),
            push_bridge_enabled: self.push_bridge_enabled(),
            classroom_federated_sync: self.classroom_federated_sync(),
            managed_tenant_provisioning: self.managed_tenant_provisioning(),
            public_nostr_scope_enabled: self.public_nostr_scope_enabled(),
            fiat_rate_secondary_only: self.fiat_rate_secondary_only(),
        }
    }
}

/// Strictly zero-PII, fixed-label in-process Prometheus metrics store (`PHASE_5_EXECUTION_PLAN.md` §2.3).
/// Uses compile-time `&'static str` module boundaries and `ErrorCode::as_str()` keys ONLY —
/// making dynamic user/pubkey/IP/URL label injection structurally impossible.
#[derive(Default)]
pub struct RelayMetrics {
    ws_active_connections: AtomicI64,
    pos_display_active_sessions: AtomicI64,
    errors_total: Mutex<BTreeMap<(&'static str, &'static str), u64>>,
}

impl RelayMetrics {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_error(&self, module_boundary: &'static str, code: ErrorCode) {
        let mut guard = self
            .errors_total
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.entry((module_boundary, code.as_str())).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    #[must_use]
    pub fn error_count(&self, module_boundary: &'static str, code: ErrorCode) -> u64 {
        self.errors_total
            .lock()
            .ok()
            .and_then(|g| g.get(&(module_boundary, code.as_str())).copied())
            .unwrap_or(0)
    }

    pub fn inc_ws_active_connections(&self) {
        self.ws_active_connections.fetch_add(1, Ordering::SeqCst);
    }

    pub fn dec_ws_active_connections(&self) {
        self.ws_active_connections.fetch_sub(1, Ordering::SeqCst);
    }

    #[must_use]
    pub fn ws_active_connections(&self) -> i64 {
        self.ws_active_connections.load(Ordering::SeqCst).max(0)
    }

    pub fn set_pos_display_active_sessions(&self, count: i64) {
        self.pos_display_active_sessions
            .store(count.max(0), Ordering::SeqCst);
    }

    #[must_use]
    pub fn pos_display_active_sessions(&self) -> i64 {
        self.pos_display_active_sessions
            .load(Ordering::SeqCst)
            .max(0)
    }

    fn errors_snapshot(&self) -> Vec<((&'static str, &'static str), u64)> {
        self.errors_total
            .lock()
            .map(|g| g.iter().map(|(&k, &v)| (k, v)).collect())
            .unwrap_or_default()
    }
}

/// Shared server state for the Community Relay + Embedded Blossom router.
pub struct RelayAppState {
    pub pool: RelayDbPool,
    pub config: RelayServerConfig,
    pub blossom_host: String,
    pub relay_host: String,
    pub relay_https_origin: String,
    pub nip11: CircularEconomyNip11V1,
    pub clock: Arc<dyn ClockPort>,
    pub entropy: Arc<dyn EntropyPort>,
    pub subscriptions: LiveSubscriptionRegistry,
    /// Live Pillar R3.3 RedactionGate circuit breaker driving `/readyz` & `pca_telemetry_redaction_halt`.
    pub redaction_gate: Arc<RedactionGate>,
    /// Atomic runtime `FF_*` feature flags & emergency kill switches.
    pub feature_flags: RuntimeFeatureFlags,
    /// Optional single pinned private/loopback reverse-proxy IP trusted for rightmost `X-Forwarded-For` (`SEC-P5S1-02`).
    pub trusted_proxy_ip: Option<IpAddr>,
    /// Strictly zero-PII Prometheus metrics store (exposed ONLY on loopback/private `build_metrics_router`).
    pub metrics: RelayMetrics,
    /// ADR-0007 map bounding-box & feature-flag configuration (defaults to `FF_MAP_TILE_PROXY_ENABLED = false`).
    pub map_config: RelayMapConfig,
    /// Live dynamic map config hydrated from DB `community_map_config` on boot (falling back to `map_config`)
    /// and updated atomically on `PUT /api/v1/admin/map/config` (`ADR-0007` §9.2).
    pub effective_map_config: RwLock<EffectiveMapConfig>,
    /// Live dynamic community profile config hydrated from DB `community_profile_config` on boot
    /// (falling back to `config.directory_card`) and updated atomically on profile/policy/pin writes
    /// (`ADR-0006` §15.2).
    pub effective_community_profile: RwLock<EffectiveCommunityProfileConfig>,
    /// ADR-0007 privacy-first bounding-box OSM raster tile proxy (`ClockPort` LRU + single-flight <= 64).
    pub map_tile_proxy: Arc<MapTileProxy>,
    /// ADR-0007 §9.1 mockable pure OpenStreetMap Overpass API sync client (`0` `reqwest`).
    pub osm_overpass_sync: Arc<dyn OsmOverpassSyncPort>,
    /// Tier-1 Admin Dashboard volatile RAM sessions, QR login challenges & replay cache (`ADR-0006` §12).
    pub admin_api: AdminApiState,
    /// Emergency kill switch `FF_ADMIN_API_WRITES_ENABLED` (default `true`, `ADR-0006` §4.3 #4).
    admin_api_writes_enabled: AtomicBool,
    /// Active `Tourist` read-only pubkeys permitted on `GET /api/v1/map/merchants` (`ADR-0007` §4.4 #3).
    active_tourists: Mutex<HashSet<String>>,
    /// Hydrated member-created NIP-29 `group-*` metadata (`kind:30078`, `d = kijiji/group/group-...`).
    community_nip29_groups: Mutex<BTreeMap<String, CommunityNip29GroupState>>,
    /// Atomic write mutex serializing `kind:30078` community group metadata validation, persistence,
    /// durable Steward archival audit logging, and live ACL refresh (`SEC-D-02`, `SEC-D-03`).
    /// Lock ordering invariant: ALWAYS acquired BEFORE `audit_log_write_lock`.
    pub(crate) group_meta_write_lock: tokio::sync::Mutex<()>,
    /// In-process write serialization lock held across DB commit + `subscriptions.apply_member_acl_update`
    /// on admission redeem, invite issue/revoke, `upsert_member_full`, and `revoke_member_access_live` (`SEC-M22B-SPEC-03`).
    pub(crate) audit_log_write_lock: tokio::sync::Mutex<()>,
    next_conn_id: AtomicU64,
    unauth_socket_count: AtomicUsize,
    active_sockets_per_pubkey: Mutex<BTreeMap<String, usize>>,
    event_window_per_pubkey: Mutex<BTreeMap<String, Vec<i64>>>,
    /// Per-pubkey Blossom/API HTTP 60s rate limiter (`SEC-P4S2-08`).
    blossom_rate_window_per_pubkey: Mutex<HashMap<String, Vec<i64>>>,
    /// Single-use `kind:27235` `event.id` replay guard for member endpoints (`SEC-P4S1-01`, `SEC-P4S2-08`).
    blossom_auth_replay: Mutex<Nip98ReplayCache>,
    /// Isolated single-use `kind:27235` replay cache strictly for non-member `POST /api/v1/admission/redeem`
    /// (`MAX_ADMISSION_AUTH_REPLAY_ENTRIES = 4_096`, `120 s` TTL, fail-closed on saturation — `ARCH-M2S2B-001` §2.1).
    admission_auth_replay: Mutex<Nip98ReplayCache>,
    /// Dual bounded (`4_096` actors × `4_096` IPs, `5` failures / `900 s`) admission claim rate limiter (`SEC-M22B-SPEC-03`).
    admission_claim_limiter: Mutex<AdmissionClaimRateLimiter>,
    /// Bounded volatile per-member sliding-window (`5 / 3_600 s`, `<= 4_096` pubkeys) rate limiter
    /// strictly for `POST /api/v1/admission/physical-qr-invite` (`ADR-0006` §19.1 #1, `SEC-SJ-04`).
    physical_qr_rate_limiter: Mutex<PhysicalQrRateLimiter>,
    /// Bounded RAM-only IP rate limiter for `/.well-known/nostr.json` & Mode A `/.well-known/lnurlp/{handle}` (`SEC-P4S5-07`).
    public_discovery_ip_limiter: Mutex<PublicIpRateLimiter>,
    /// Bounded RAM-only volatile 2nd-screen POS read-only display session store (`SEC-P4S6-SPEC-05`).
    pos_display_sessions: Mutex<PosDisplaySessionStore>,
    /// Dedicated RAM-only IP rate limiter (`120 req/min`, `<= 4_096` IPs) for `GET /api/v1/pos-display/sessions/{token}`.
    pos_display_ip_limiter: Mutex<PosDisplayIpRateLimiter>,
    /// Volatile per-learner Class B-2 rolling 24h upload timestamps & cumulative bytes (zero DB pubkey link!).
    homework_quota_tracker: Mutex<HashMap<String, (Vec<i64>, u64)>>,
    /// ClockPort-driven rolling 24h counter of accepted `verified_merchant_discount` `#discounts`
    /// promo broadcasts per pubkey (`SEC-FT2-02`), defeating same-`d`-tag replacement spam bypasses.
    merchant_promo_broadcasts_24h: Mutex<HashMap<String, Vec<i64>>>,
    /// ClockPort-driven rolling 24h counter of accepted non-steward NIP-29 community group
    /// creations per pubkey (`SEC-D-02`, max `3` / `86_400 s`).
    member_group_creates_24h: Mutex<HashMap<String, Vec<i64>>>,
    /// Hydrated `kind:30023` Classroom lesson ACL index derived from latest `kind:30004` courses (`FA1`).
    classroom_lesson_acl_index: RwLock<ClassroomLessonAclIndex>,
    /// Pure-safe-Rust Blossom storage quota & optional data-dir `>= 95%` circuit breaker (`FA1`).
    blossom_storage_limits: RwLock<BlossomStorageCircuitBreakerConfig>,
}

impl RelayAppState {
    /// Runs the 7-point fail-closed boot preflight, bootstraps `owner_pubkey_hex64` if DB is fresh
    /// (`CR-P4S1-09`), and populates the unified live ACL registry using default runtime `FF_*` flags.
    pub async fn try_new(
        pool: impl Into<RelayDbPool>,
        config: RelayServerConfig,
        clock: Arc<dyn ClockPort>,
        entropy: Arc<dyn EntropyPort>,
        trace_id: &str,
    ) -> Result<Arc<Self>, DomainError> {
        Self::try_new_with_flags_and_redaction(
            pool,
            config,
            RelayFeatureFlagsConfig::default(),
            Arc::new(RedactionGate::new()),
            clock,
            entropy,
            trace_id,
        )
        .await
    }

    /// Runs fail-closed boot preflight with explicit parsed [`RelayFeatureFlagsConfig`] and a fresh [`RedactionGate`].
    pub async fn try_new_with_flags(
        pool: impl Into<RelayDbPool>,
        config: RelayServerConfig,
        feature_flags: RelayFeatureFlagsConfig,
        clock: Arc<dyn ClockPort>,
        entropy: Arc<dyn EntropyPort>,
        trace_id: &str,
    ) -> Result<Arc<Self>, DomainError> {
        Self::try_new_with_flags_and_redaction(
            pool,
            config,
            feature_flags,
            Arc::new(RedactionGate::new()),
            clock,
            entropy,
            trace_id,
        )
        .await
    }

    /// Full constructor allowing injected [`RelayFeatureFlagsConfig`] and shared [`RedactionGate`]
    /// (defaults to loopback-only `X-Forwarded-For` trust: `trusted_proxy_ip = None`).
    #[allow(clippy::too_many_arguments)]
    pub async fn try_new_with_flags_and_redaction(
        pool: impl Into<RelayDbPool>,
        config: RelayServerConfig,
        feature_flags: RelayFeatureFlagsConfig,
        redaction_gate: Arc<RedactionGate>,
        clock: Arc<dyn ClockPort>,
        entropy: Arc<dyn EntropyPort>,
        trace_id: &str,
    ) -> Result<Arc<Self>, DomainError> {
        Self::try_new_with_ops(
            pool,
            config,
            feature_flags,
            None,
            redaction_gate,
            clock,
            entropy,
            trace_id,
        )
        .await
    }

    /// Operational constructor allowing injected [`RelayFeatureFlagsConfig`], optional pinned
    /// `trusted_proxy_ip` (`SEC-P5S1-02`, validated fail-closed), and shared [`RedactionGate`].
    #[allow(clippy::too_many_arguments)]
    pub async fn try_new_with_ops(
        pool: impl Into<RelayDbPool>,
        config: RelayServerConfig,
        feature_flags: RelayFeatureFlagsConfig,
        trusted_proxy_ip: Option<IpAddr>,
        redaction_gate: Arc<RedactionGate>,
        clock: Arc<dyn ClockPort>,
        entropy: Arc<dyn EntropyPort>,
        trace_id: &str,
    ) -> Result<Arc<Self>, DomainError> {
        Self::try_new_with_ops_and_map(
            pool,
            config,
            feature_flags,
            trusted_proxy_ip,
            redaction_gate,
            clock,
            entropy,
            RelayMapConfig::default(),
            Arc::new(UnavailableTileUpstream),
            trace_id,
        )
        .await
    }

    /// Full operational constructor adding [`RelayMapConfig`] and injectable [`TileUpstreamPort`]
    /// (`ADR-0007` §§4.2, 4.5, `QA-ADR07-02`). Validates map boot policy fail-closed.
    #[allow(clippy::too_many_arguments)]
    pub async fn try_new_with_ops_and_map(
        pool: impl Into<RelayDbPool>,
        config: RelayServerConfig,
        feature_flags: RelayFeatureFlagsConfig,
        trusted_proxy_ip: Option<IpAddr>,
        redaction_gate: Arc<RedactionGate>,
        clock: Arc<dyn ClockPort>,
        entropy: Arc<dyn EntropyPort>,
        map_config: RelayMapConfig,
        tile_upstream: Arc<dyn TileUpstreamPort>,
        trace_id: &str,
    ) -> Result<Arc<Self>, DomainError> {
        let osm_sync: Arc<dyn OsmOverpassSyncPort> =
            Arc::new(PinnedHttpsOsmOverpassSync::new(&map_config.osm_overpass_url, trace_id)?);
        Self::try_new_with_ops_map_and_admin(
            pool,
            config,
            feature_flags,
            trusted_proxy_ip,
            redaction_gate,
            clock,
            entropy,
            map_config,
            tile_upstream,
            osm_sync,
            true,
            Vec::new(),
            trace_id,
        )
        .await
    }

    /// Complete Sprint E operational constructor injecting [`OsmOverpassSyncPort`],
    /// `FF_ADMIN_API_WRITES_ENABLED`, and optional `PCA_ADMIN_EXTRA_ORIGINS` (`ADR-0006` §12, `ADR-0007` §9).
    #[allow(clippy::too_many_arguments)]
    pub async fn try_new_with_ops_map_and_admin(
        pool: impl Into<RelayDbPool>,
        config: RelayServerConfig,
        feature_flags: RelayFeatureFlagsConfig,
        trusted_proxy_ip: Option<IpAddr>,
        redaction_gate: Arc<RedactionGate>,
        clock: Arc<dyn ClockPort>,
        entropy: Arc<dyn EntropyPort>,
        map_config: RelayMapConfig,
        tile_upstream: Arc<dyn TileUpstreamPort>,
        osm_overpass_sync: Arc<dyn OsmOverpassSyncPort>,
        admin_api_writes_enabled: bool,
        admin_extra_origins: Vec<String>,
        trace_id: &str,
    ) -> Result<Arc<Self>, DomainError> {
        let pool = pool.into();
        if let Some(ip) = trusted_proxy_ip {
            validate_trusted_proxy_ip(ip, trace_id)?;
        }
        map_config.validate_boot_policy(trace_id)?;
        let nip11 = run_startup_preflight(&config, trace_id)?;
        let blossom_host = extract_strict_origin_host(&config.blossom_url, "https://", trace_id)?;
        let wss_host =
            extract_strict_origin_host(&config.boot.canonical_wss_url, "wss://", trace_id)?;
        let relay_https_origin = format!("https://{wss_host}");
        let map_tile_proxy = Arc::new(MapTileProxy::new(&map_config, clock.clone(), tile_upstream));
        let initial_effective_map = EffectiveMapConfig::from_env_fallback(&map_config);
        let initial_effective_profile =
            EffectiveCommunityProfileConfig::from_config_fallback(&config);
        let state = Arc::new(Self {
            pool,
            config,
            blossom_host,
            relay_host: wss_host,
            relay_https_origin,
            nip11,
            clock,
            entropy,
            subscriptions: LiveSubscriptionRegistry::new(),
            redaction_gate,
            feature_flags: RuntimeFeatureFlags::from_config(&feature_flags),
            trusted_proxy_ip,
            metrics: RelayMetrics::new(),
            map_config,
            effective_map_config: RwLock::new(initial_effective_map),
            effective_community_profile: RwLock::new(initial_effective_profile.clone()),
            map_tile_proxy,
            osm_overpass_sync,
            admin_api: AdminApiState::new(admin_extra_origins),
            admin_api_writes_enabled: AtomicBool::new(admin_api_writes_enabled),
            active_tourists: Mutex::new(HashSet::new()),
            community_nip29_groups: Mutex::new(BTreeMap::new()),
            group_meta_write_lock: tokio::sync::Mutex::new(()),
            audit_log_write_lock: tokio::sync::Mutex::new(()),
            next_conn_id: AtomicU64::new(1),
            unauth_socket_count: AtomicUsize::new(0),
            active_sockets_per_pubkey: Mutex::new(BTreeMap::new()),
            event_window_per_pubkey: Mutex::new(BTreeMap::new()),
            blossom_rate_window_per_pubkey: Mutex::new(HashMap::new()),
            blossom_auth_replay: Mutex::new(Nip98ReplayCache::new(MAX_BLOSSOM_AUTH_REPLAY_ENTRIES)),
            admission_auth_replay: Mutex::new(Nip98ReplayCache::new(
                MAX_ADMISSION_AUTH_REPLAY_ENTRIES,
            )),
            admission_claim_limiter: Mutex::new(AdmissionClaimRateLimiter::new()),
            physical_qr_rate_limiter: Mutex::new(PhysicalQrRateLimiter::new()),
            public_discovery_ip_limiter: Mutex::new(PublicIpRateLimiter::default()),
            pos_display_sessions: Mutex::new(PosDisplaySessionStore::default()),
            pos_display_ip_limiter: Mutex::new(PosDisplayIpRateLimiter::default()),
            homework_quota_tracker: Mutex::new(HashMap::new()),
            merchant_promo_broadcasts_24h: Mutex::new(HashMap::new()),
            member_group_creates_24h: Mutex::new(HashMap::new()),
            classroom_lesson_acl_index: RwLock::new(ClassroomLessonAclIndex::default()),
            blossom_storage_limits: RwLock::new(BlossomStorageCircuitBreakerConfig::default()),
        });

        // Hydrate live dynamic `community_map_config` singleton from DB if present (`ADR-0007` §9.2)
        if let Ok(Some(row)) = state
            .pool
            .fetch_optional(
                "SELECT center_lat_e5, center_lon_e5, radius_meters, tile_proxy_enabled, \
                        osm_sync_enabled, last_osm_sync_unix, updated_at_unix, updated_by_pubkey \
                 FROM community_map_config WHERE id = 1 LIMIT 1",
                &[],
            )
            .await
        {
            if let (
                Ok(center_lat_e5),
                Ok(center_lon_e5),
                Ok(radius_i32),
                Ok(tile_en),
                Ok(osm_en),
                Ok(updated_at_unix),
                Ok(updated_by_pubkey),
            ) = (
                row.try_get_i32("center_lat_e5"),
                row.try_get_i32("center_lon_e5"),
                row.try_get_i32("radius_meters"),
                row.try_get_i32("tile_proxy_enabled"),
                row.try_get_i32("osm_sync_enabled"),
                row.try_get_i64("updated_at_unix"),
                row.try_get_string("updated_by_pubkey"),
            ) {
                let last_osm_sync_unix = row.try_get_opt_i64("last_osm_sync_unix").ok().flatten();
                if let Ok(radius_u32) = u32::try_from(radius_i32) {
                    if let Ok(hydrated) = EffectiveMapConfig::from_db_row(
                        center_lat_e5,
                        center_lon_e5,
                        radius_u32,
                        tile_en != 0,
                        osm_en != 0,
                        last_osm_sync_unix,
                        updated_at_unix,
                        updated_by_pubkey,
                        trace_id,
                    ) {
                        state.set_effective_map_config(hydrated);
                    }
                }
            }
        }

        // Hydrate live dynamic `community_profile_config` singleton from DB if present (`ADR-0006` §15.2)
        // BEFORE loading members into the ACL registry so `tourist_can_post_general` takes effect on boot!
        if let Ok(Some(row)) = state
            .pool
            .fetch_optional(
                "SELECT display_name, description, welcome_message, contact, default_language, \
                        default_currency, tourist_can_post_general, market_categories_json, \
                        avatar_image_url, banner_image_url, pinned_announcement_ids_json, \
                        updated_by_pubkey, updated_at_unix \
                 FROM community_profile_config WHERE id = 1 LIMIT 1",
                &[],
            )
            .await
        {
            if let Some(hydrated_profile) = EffectiveCommunityProfileConfig::from_db_row(
                &row,
                &initial_effective_profile,
                &state.blossom_host,
            ) {
                state.set_effective_community_profile(hydrated_profile);
            }
        }

        // Bootstrap configured OWNER_PUBKEY when starting on an empty community_members table (`CR-P4S1-09`)
        let member_count = state
            .pool
            .fetch_scalar_i64("SELECT COUNT(*) FROM community_members", &[])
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
        state
            .refresh_community_groups_and_member_acls(trace_id)
            .await?;
        {
            let _write_guard = state.audit_log_write_lock.lock().await;
            state
                .refresh_classroom_lesson_acl_index_locked(trace_id)
                .await?;
        }
        Ok(state)
    }

    #[must_use]
    pub fn effective_map_config_snapshot(&self) -> EffectiveMapConfig {
        self.effective_map_config
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    pub fn set_effective_map_config(&self, next: EffectiveMapConfig) {
        if let Ok(mut guard) = self.effective_map_config.write() {
            *guard = next;
        }
    }

    pub fn set_effective_last_osm_sync_unix(&self, now_unix: i64) {
        if let Ok(mut guard) = self.effective_map_config.write() {
            guard.last_osm_sync_unix = Some(now_unix);
        }
    }

    #[must_use]
    pub fn effective_community_profile_snapshot(&self) -> EffectiveCommunityProfileConfig {
        self.effective_community_profile
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    pub fn set_effective_community_profile(&self, next: EffectiveCommunityProfileConfig) {
        if let Ok(mut guard) = self.effective_community_profile.write() {
            *guard = next;
        }
    }

    pub(crate) fn community_nip29_group_exists(&self, slug: &str) -> bool {
        self.community_nip29_groups
            .lock()
            .is_ok_and(|groups| groups.contains_key(slug))
    }

    pub(crate) fn community_nip29_groups_snapshot(&self) -> Vec<CommunityNip29GroupSnapshot> {
        self.community_nip29_groups
            .lock()
            .map(|groups| {
                groups
                    .values()
                    .map(|g| CommunityNip29GroupSnapshot {
                        slug: g.slug.clone(),
                        name: g.name.clone(),
                        description: g.description.clone(),
                        access_mode: g.access_mode.as_str(),
                        creator_pubkey: g.creator_pubkey.clone(),
                        member_count: g.member_pubkeys.len() as u64,
                        is_archived: g.archived,
                        archived_reason: if g.archived {
                            g.archived_reason.clone()
                        } else {
                            None
                        },
                        created_at_unix: g.first_created_at_unix,
                        updated_at_unix: g.updated_at_unix,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    #[must_use]
    pub fn admin_api_writes_enabled(&self) -> bool {
        self.admin_api_writes_enabled.load(Ordering::SeqCst)
    }

    pub fn set_admin_api_writes_enabled(&self, enabled: bool) {
        self.admin_api_writes_enabled
            .store(enabled, Ordering::SeqCst);
    }

    pub(crate) fn is_configured_lnurl_service_pubkey_pub(&self, pubkey_hex64: &str) -> bool {
        self.is_configured_lnurl_service_pubkey(pubkey_hex64)
    }

    pub(crate) fn build_member_channel_acl_policy_pub(
        &self,
        pubkey_hex64: &str,
        roles: &[CommunityRole],
        enrolled_cohorts: Vec<String>,
    ) -> ChannelAclPolicy {
        self.build_member_channel_acl_policy(pubkey_hex64, roles, enrolled_cohorts)
    }

    pub fn set_strict_quarantine(&self, enabled: bool) {
        self.feature_flags.set_int06_strict_quarantine(enabled);
    }

    /// Registers an active read-only `Tourist` pubkey for `GET /api/v1/map/merchants` (`ADR-0007` §4.4 #3).
    pub fn register_active_tourist(&self, pubkey_hex64: &str) {
        if is_canonical_hex64(pubkey_hex64) {
            if let Ok(mut g) = self.active_tourists.lock() {
                g.insert(pubkey_hex64.to_string());
            }
        }
    }

    /// Revokes a `Tourist` pubkey from read-only map access.
    pub fn revoke_tourist(&self, pubkey_hex64: &str) {
        if let Ok(mut g) = self.active_tourists.lock() {
            g.remove(pubkey_hex64);
        }
    }

    #[cfg(test)]
    pub(crate) fn has_volatile_tourist_entry(&self, pubkey_hex64: &str) -> bool {
        self.active_tourists
            .lock()
            .is_ok_and(|g| g.contains(pubkey_hex64))
    }

    /// Returns `true` iff `pubkey_hex64` holds an active non-banned `Tourist` standing (`SEC-ADR07-S1-01`).
    /// Always checks `community_members.is_banned` fail-closed before trusting the in-memory set:
    /// - DB error -> `false` (fail closed)
    /// - DB row with `is_banned != 0` -> evicts from `active_tourists` and returns `false`
    /// - DB row with `is_banned == 0` -> returns `true` iff `roles_json` contains `"tourist"`
    /// - No DB row -> returns `true` iff present in `active_tourists`.
    pub async fn is_active_tourist(&self, pubkey_hex64: &str) -> bool {
        let Ok(opt_row) = self
            .pool
            .fetch_optional(
                "SELECT roles_json, is_banned FROM community_members WHERE pubkey_hex64 = ?1 LIMIT 1",
                &[BindParam::Text(pubkey_hex64)],
            )
            .await
        else {
            return false;
        };
        if let Some(row) = opt_row {
            if row.try_get_i32("is_banned").unwrap_or(1) != 0 {
                self.revoke_tourist(pubkey_hex64);
                return false;
            }
            let has_tourist_role = row
                .try_get_string("roles_json")
                .ok()
                .and_then(|json| serde_json::from_str::<Vec<String>>(&json).ok())
                .is_some_and(|roles| roles.iter().any(|r| r.eq_ignore_ascii_case("tourist")));
            if !has_tourist_role {
                self.revoke_tourist(pubkey_hex64);
            }
            return has_tourist_role;
        }
        self.active_tourists
            .lock()
            .is_ok_and(|g| g.contains(pubkey_hex64))
    }

    #[must_use]
    pub fn is_redaction_halt_tripped(&self) -> bool {
        self.redaction_gate.is_redaction_halt_tripped()
    }

    /// Renders zero-PII Prometheus exposition format (`0.0.4`) with strictly static labels.
    #[must_use]
    pub fn render_prometheus_metrics(&self) -> String {
        let halt_val = i32::from(self.redaction_gate.is_redaction_halt_tripped());
        let ws_active = self.metrics.ws_active_connections();
        let ws_unauth = self.unauth_socket_count.load(Ordering::SeqCst);
        let ws_subs = self.subscriptions.active_subscription_count();
        let now = self.clock.now_unix();
        let pos_sessions = if let Ok(mut store) = self.pos_display_sessions.lock() {
            store.prune_expired(now);
            let cnt = store.sessions.len() as i64;
            self.metrics.set_pos_display_active_sessions(cnt);
            cnt
        } else {
            self.metrics.pos_display_active_sessions()
        };

        let mut out = String::with_capacity(1024);
        let _ = writeln!(
            out,
            "# HELP pca_telemetry_redaction_halt Pillar R3.3 TELEMETRY_REDACTION_HALT circuit breaker (1=halted, 0=healthy)."
        );
        let _ = writeln!(out, "# TYPE pca_telemetry_redaction_halt gauge");
        let _ = writeln!(out, "pca_telemetry_redaction_halt {halt_val}");

        let _ = writeln!(
            out,
            "# HELP pca_errors_total Total rejected or failed requests grouped strictly by static module_boundary and ErrorCode."
        );
        let _ = writeln!(out, "# TYPE pca_errors_total counter");
        for ((boundary, code), count) in self.metrics.errors_snapshot() {
            let _ = writeln!(
                out,
                "pca_errors_total{{module_boundary=\"{boundary}\",error_code=\"{code}\"}} {count}"
            );
        }

        let _ = writeln!(
            out,
            "# HELP pca_ws_active_connections Currently open WebSocket connections."
        );
        let _ = writeln!(out, "# TYPE pca_ws_active_connections gauge");
        let _ = writeln!(out, "pca_ws_active_connections {ws_active}");

        let _ = writeln!(
            out,
            "# HELP pca_ws_unauth_connections Currently open WebSocket connections awaiting NIP-42 AUTH."
        );
        let _ = writeln!(out, "# TYPE pca_ws_unauth_connections gauge");
        let _ = writeln!(out, "pca_ws_unauth_connections {ws_unauth}");

        let _ = writeln!(
            out,
            "# HELP pca_ws_active_subscriptions Currently active authenticated WebSocket subscriptions."
        );
        let _ = writeln!(out, "# TYPE pca_ws_active_subscriptions gauge");
        let _ = writeln!(out, "pca_ws_active_subscriptions {ws_subs}");

        let _ = writeln!(
            out,
            "# HELP pca_pos_display_active_sessions Currently active volatile RAM 2nd-screen POS display sessions."
        );
        let _ = writeln!(out, "# TYPE pca_pos_display_active_sessions gauge");
        let _ = writeln!(out, "pca_pos_display_active_sessions {pos_sessions}");

        let _ = writeln!(
            out,
            "# HELP pca_feature_flag_enabled Runtime kill-switch and feature flag state (1=enabled, 0=disabled)."
        );
        let _ = writeln!(out, "# TYPE pca_feature_flag_enabled gauge");
        for (flag_name, enabled) in self.feature_flags.entries() {
            let val = i32::from(enabled);
            let _ = writeln!(
                out,
                "pca_feature_flag_enabled{{flag=\"{flag_name}\"}} {val}"
            );
        }

        let _ = writeln!(
            out,
            "# HELP pca_build_info Static relay build and storage backend metadata (zero PII or secrets)."
        );
        let _ = writeln!(out, "# TYPE pca_build_info gauge");
        let db_backend = self.pool.backend_name();
        let _ = writeln!(out, "pca_build_info{{db_backend=\"{db_backend}\"}} 1");

        let _ = writeln!(
            out,
            "# HELP pca_map_tile_cache_bytes Total bytes indexed in the privacy-first map tile proxy cache."
        );
        let _ = writeln!(out, "# TYPE pca_map_tile_cache_bytes gauge");
        let _ = writeln!(
            out,
            "pca_map_tile_cache_bytes {}",
            self.map_tile_proxy.cache_total_bytes()
        );
        let _ = writeln!(
            out,
            "# HELP pca_map_tile_cache_files Total tile files indexed in the privacy-first map tile proxy cache."
        );
        let _ = writeln!(out, "# TYPE pca_map_tile_cache_files gauge");
        let _ = writeln!(
            out,
            "pca_map_tile_cache_files {}",
            self.map_tile_proxy.cache_entry_count()
        );
        let _ = writeln!(
            out,
            "# HELP pca_map_tile_hits_total Fresh map tile cache hits."
        );
        let _ = writeln!(out, "# TYPE pca_map_tile_hits_total counter");
        let _ = writeln!(
            out,
            "pca_map_tile_hits_total {}",
            self.map_tile_proxy.hits_total()
        );
        let _ = writeln!(
            out,
            "# HELP pca_map_tile_misses_total Map tile cache misses."
        );
        let _ = writeln!(out, "# TYPE pca_map_tile_misses_total counter");
        let _ = writeln!(
            out,
            "pca_map_tile_misses_total {}",
            self.map_tile_proxy.misses_total()
        );
        let _ = writeln!(
            out,
            "# HELP pca_map_tile_inflight_rejected_total Map tile requests rejected due to >64 concurrent in-flight cap."
        );
        let _ = writeln!(out, "# TYPE pca_map_tile_inflight_rejected_total counter");
        let _ = writeln!(
            out,
            "pca_map_tile_inflight_rejected_total {}",
            self.map_tile_proxy.inflight_rejected_total()
        );
        let _ = writeln!(
            out,
            "# HELP pca_map_tile_upstream_429_total Map tile upstream 429/503 cooldown events."
        );
        let _ = writeln!(out, "# TYPE pca_map_tile_upstream_429_total counter");
        let _ = writeln!(
            out,
            "pca_map_tile_upstream_429_total {}",
            self.map_tile_proxy.upstream_429_total()
        );
        out
    }

    /// Returns the number of tracked IP keys inside the bounded RAM public discovery rate limiter.
    #[must_use]
    pub fn public_discovery_ip_limiter_len(&self) -> usize {
        self.public_discovery_ip_limiter
            .lock()
            .map(|g| g.entries.len())
            .unwrap_or(0)
    }

    /// Returns the number of currently stored volatile RAM POS display sessions.
    #[must_use]
    pub fn pos_display_session_count(&self) -> usize {
        self.pos_display_sessions
            .lock()
            .map(|g| g.sessions.len())
            .unwrap_or(0)
    }

    /// Returns the number of tracked IP keys inside the bounded RAM POS display IP rate limiter.
    #[must_use]
    pub fn pos_display_ip_limiter_len(&self) -> usize {
        self.pos_display_ip_limiter
            .lock()
            .map(|g| g.entries.len())
            .unwrap_or(0)
    }

    /// Returns `true` if `pubkey_hex64` matches the configured non-human LNURL signer,
    /// Mode A zap publisher, or platform LNURL signer (`SEC-P4S6-SPEC-06`, `SEC-M23-03`).
    #[must_use]
    fn is_configured_lnurl_service_pubkey(&self, pubkey_hex64: &str) -> bool {
        self.config.platform_lnurl_nostr_pubkey.as_deref() == Some(pubkey_hex64)
            || self.config.lnurl_profile.as_ref().is_some_and(|lp| {
                lp.authoritative_lnurl_nostr_pubkey == pubkey_hex64
                    || lp.zap_receipt_publisher_pubkey.as_deref() == Some(pubkey_hex64)
            })
    }

    /// Returns live atomic `FF_INT06_STRICT_QUARANTINE` flag state (`CR-P4S1-02`, `PHASE_5_EXECUTION_PLAN.md` §2.3).
    fn is_strict_quarantine(&self) -> bool {
        self.feature_flags.int06_strict_quarantine()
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

    /// Returns pruned 24h count of accepted `verified_merchant_discount` `#discounts` promo
    /// broadcasts for `pubkey` strictly via `ClockPort` (`SEC-FT2-02`, `CR-FT2-07`). Removes
    /// empty keys on prune so map memory stays strictly bounded to active 24h broadcasters.
    /// Fails closed to `usize::MAX` if the mutex is ever poisoned.
    fn merchant_promo_broadcasts_24h_count(&self, pubkey: &str, now_unix: i64) -> usize {
        let Ok(mut guard) = self.merchant_promo_broadcasts_24h.lock() else {
            return usize::MAX;
        };
        let cutoff = now_unix.saturating_sub(86_400);
        let count = if let Some(timestamps) = guard.get_mut(pubkey) {
            timestamps.retain(|&ts| ts >= cutoff);
            timestamps.len()
        } else {
            return 0;
        };
        if count == 0 {
            guard.remove(pubkey);
        }
        count
    }

    /// Records an accepted `verified_merchant_discount` `#discounts` promo broadcast timestamp
    /// after atomic DB commit (`SEC-FT2-02`, `CR-FT2-07`), evicting expired keys so map memory
    /// stays strictly bounded to active 24h broadcasters.
    fn record_merchant_promo_broadcast(&self, pubkey: &str, now_unix: i64) {
        let mut guard = self
            .merchant_promo_broadcasts_24h
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cutoff = now_unix.saturating_sub(86_400);
        guard.retain(|_, timestamps| {
            timestamps.retain(|&ts| ts >= cutoff);
            !timestamps.is_empty()
        });
        guard.entry(pubkey.to_string()).or_default().push(now_unix);
    }

    /// Returns pruned 24h count of accepted non-steward NIP-29 community group creations for
    /// `pubkey` strictly via `ClockPort` (`SEC-D-02`). Fails closed to `usize::MAX` if poisoned.
    fn member_group_creates_24h_count(&self, pubkey: &str, now_unix: i64) -> usize {
        let Ok(mut guard) = self.member_group_creates_24h.lock() else {
            return usize::MAX;
        };
        let cutoff = now_unix.saturating_sub(MEMBER_GROUP_CREATE_WINDOW_SECS);
        let count = if let Some(timestamps) = guard.get_mut(pubkey) {
            timestamps.retain(|&ts| ts >= cutoff);
            timestamps.len()
        } else {
            return 0;
        };
        if count == 0 {
            guard.remove(pubkey);
        }
        count
    }

    /// Records an accepted non-steward NIP-29 community group creation timestamp after atomic DB
    /// commit (`SEC-D-02`), evicting expired keys so map memory remains bounded.
    fn record_member_group_create(&self, pubkey: &str, now_unix: i64) {
        let mut guard = self
            .member_group_creates_24h
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cutoff = now_unix.saturating_sub(MEMBER_GROUP_CREATE_WINDOW_SECS);
        guard.retain(|_, timestamps| {
            timestamps.retain(|&ts| ts >= cutoff);
            !timestamps.is_empty()
        });
        guard.entry(pubkey.to_string()).or_default().push(now_unix);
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

    /// O(1)-amortized single-use `kind:27235` replay cache (`SEC-P4S1-01`, `SEC-P4S2-08`, shared Tier-1 `auth_nip98`).
    /// Prunes ONLY expired entries from the front and fails CLOSED if saturated with unexpired tokens.
    fn try_record_blossom_auth_id(&self, event_id: &str, now_unix: i64) -> bool {
        self.blossom_auth_replay
            .lock()
            .is_ok_and(|mut cache| cache.try_record(event_id, now_unix))
    }

    /// Exposes current replay-cache size for deterministic security-gate testing (`SEC-P4S1-FU2`).
    #[must_use]
    pub fn blossom_auth_replay_len(&self) -> usize {
        self.blossom_auth_replay
            .lock()
            .map(|g| g.len())
            .unwrap_or(0)
    }

    /// Isolated non-member `kind:27235` replay cache strictly for `POST /api/v1/admission/redeem` (`ARCH-M2S2B-001` §2.1).
    /// Prunes ONLY expired (`> 120 s`) entries from the front and fails CLOSED at `4_096` entries.
    fn try_record_admission_auth_id(&self, event_id: &str, now_unix: i64) -> bool {
        self.admission_auth_replay
            .lock()
            .is_ok_and(|mut cache| cache.try_record(event_id, now_unix))
    }

    /// Exposes current isolated non-member `admission_auth_replay` size for deterministic `NEG-M22B-03` tests.
    #[must_use]
    pub fn admission_auth_replay_len(&self) -> usize {
        self.admission_auth_replay
            .lock()
            .map(|g| g.len())
            .unwrap_or(0)
    }

    /// Exposes `(actor_entries, ip_entries)` inside `admission_claim_limiter` for deterministic `NEG-M22B-03` tests.
    #[must_use]
    pub fn admission_claim_limiter_counts(&self) -> (usize, usize) {
        self.admission_claim_limiter
            .lock()
            .map(|g| (g.actor_entry_count(), g.ip_entry_count()))
            .unwrap_or((0, 0))
    }

    /// Programmatic Steward invite issuance helper enforcing live Steward RBAC, `audit_log_write_lock`,
    /// serialized `begin_write_tx()`, `MAX_ACTIVE_ADMISSION_INVITES = 1_000`, and `moderation_audit_log` chain append.
    pub async fn issue_admission_invite_for_steward(
        &self,
        issuer_pubkey: &str,
        target_role: CommunityRole,
        max_uses: u32,
        ttl_seconds: u64,
        trace_id: &str,
    ) -> Result<IssuedInviteOutput, DomainError> {
        let Some((roles, _)) = self.subscriptions.get_member_acl(issuer_pubkey) else {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "relay-server::admission",
                trace_id,
            ));
        };
        if !steward_can_issue_role(&roles, target_role) {
            return Err(DomainError::new(
                ErrorCode::RelayChannelAclDenied,
                "relay-server::admission",
                trace_id,
            ));
        }

        let now = self.clock.now_unix();
        let _write_guard = self.audit_log_write_lock.lock().await;
        let mut tx = self.pool.begin_write_tx().await.map_err(|_| {
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "relay-server::admission",
                trace_id,
            )
        })?;
        let issued = match issue_invite_in_tx(
            &mut tx,
            issuer_pubkey,
            &self.relay_host,
            target_role,
            max_uses,
            ttl_seconds,
            "STEWARD_INVITE_ISSUED",
            now,
            self.entropy.as_ref(),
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
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "relay-server::admission",
                trace_id,
            )
        })?;
        Ok(issued)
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
        // SEC-P4S5-01, SEC-P4S5-02 & SEC-P4S6-SPEC-06: Non-human LNURL signer & Mode A publisher
        // keys MUST NEVER collide with human community_members!
        if self.is_configured_lnurl_service_pubkey(pubkey_hex64) {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "relay-server::ws_transport",
                trace_id,
            )
            .with_detail(
                "non-human LNURL signer / Mode A zap publisher pubkey cannot be added as human member",
            ));
        }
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
        let _write_guard = self.audit_log_write_lock.lock().await;
        self.pool
            .execute(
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
                &[
                    BindParam::Text(pubkey_hex64),
                    BindParam::Text(&roles_json),
                    BindParam::Text(&cohorts_json),
                    BindParam::OptText(pinned_payout_target),
                    BindParam::OptText(delegated_shop_pubkey),
                    BindParam::I64(now),
                    BindParam::I32(i32::from(is_banned)),
                ],
            )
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
                self.build_member_channel_acl_policy(
                    pubkey_hex64,
                    roles,
                    enrolled_cohorts.to_vec(),
                ),
            ))
        };
        let _ = self.subscriptions.apply_member_acl_update(
            &self.config.community_slug,
            pubkey_hex64,
            next_acl,
            None,
        );
        // SEC-ADR07-S1-01 / CR-ADR07-02: Evict stale in-memory tourist standing on ban or member role update
        self.revoke_tourist(pubkey_hex64);
        if is_banned || !is_admin_dashboard_eligible(roles) {
            self.admin_api.evict_sessions_for_pubkey(pubkey_hex64);
        }
        self.refresh_classroom_lesson_acl_index_locked(trace_id)
            .await?;
        drop(_write_guard);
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
        // SEC-P4S6-SPEC-06: Never allow LNURL service pubkeys to be inserted/escalated via live member mutation!
        if self.is_configured_lnurl_service_pubkey(pubkey_hex64) {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "relay-server::ws_transport",
                trace_id,
            )
            .with_detail(
                "non-human LNURL signer / Mode A zap publisher pubkey cannot be stored in community_members",
            ));
        }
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
        let _write_guard = self.audit_log_write_lock.lock().await;
        self.pool
            .execute(
                "INSERT INTO community_members \
                 (pubkey_hex64, roles_json, enrolled_cohorts_json, admitted_at_unix, updated_at_unix, is_banned) \
                 VALUES (?1, ?2, ?3, ?4, ?4, ?5) \
                 ON CONFLICT(pubkey_hex64) DO UPDATE SET \
                 roles_json = excluded.roles_json, \
                 enrolled_cohorts_json = excluded.enrolled_cohorts_json, \
                 updated_at_unix = excluded.updated_at_unix, \
                 is_banned = excluded.is_banned",
                &[
                    BindParam::Text(pubkey_hex64),
                    BindParam::Text(&roles_json),
                    BindParam::Text(&cohorts_json),
                    BindParam::I64(now),
                    BindParam::I32(i32::from(is_banned)),
                ],
            )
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
                self.build_member_channel_acl_policy(
                    pubkey_hex64,
                    new_roles,
                    new_cohorts.to_vec(),
                ),
            ))
        };
        let closed = self.subscriptions.apply_member_acl_update(
            &self.config.community_slug,
            pubkey_hex64,
            next_acl,
            revoked_scope,
        );
        // SEC-ADR07-S1-01 / CR-ADR07-02: Evict stale in-memory tourist standing on live revocation/ban
        self.revoke_tourist(pubkey_hex64);
        if is_banned || !is_admin_dashboard_eligible(new_roles) {
            self.admin_api.evict_sessions_for_pubkey(pubkey_hex64);
        }
        self.refresh_classroom_lesson_acl_index_locked(trace_id)
            .await?;
        drop(_write_guard);
        Ok(closed)
    }

    async fn load_all_members_into_registry(&self, trace_id: &str) -> Result<(), DomainError> {
        let rows = self
            .pool
            .fetch_all(
                "SELECT pubkey_hex64, roles_json, enrolled_cohorts_json, is_banned FROM community_members",
                &[],
            )
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::ws_transport",
                    trace_id,
                )
            })?;

        for row in rows {
            let decode_err = |_| {
                DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::ws_transport",
                    trace_id,
                )
            };
            let is_banned = row.try_get_i32("is_banned").map_err(decode_err)?;
            let pk = row.try_get_string("pubkey_hex64").map_err(decode_err)?;
            // SEC-P4S6-SPEC-06: Fail closed at boot if an existing human community_members row
            // collides with the configured non-human LNURL signer or Mode A publisher pubkey!
            if self.is_configured_lnurl_service_pubkey(&pk) {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::ws_transport",
                    trace_id,
                )
                .with_detail(
                    "existing community_members row collides with configured non-human LNURL pubkey",
                ));
            }
            if is_banned != 0 {
                let _ = self.subscriptions.apply_member_acl_update(
                    &self.config.community_slug,
                    &pk,
                    None,
                    None,
                );
                self.revoke_tourist(&pk);
                continue;
            }
            let roles_json = row.try_get_string("roles_json").map_err(decode_err)?;
            let cohorts_json = row
                .try_get_string("enrolled_cohorts_json")
                .map_err(decode_err)?;
            let roles: Vec<CommunityRole> = match serde_json::from_str(&roles_json) {
                Ok(parsed) => {
                    self.revoke_tourist(&pk);
                    parsed
                }
                Err(_) => {
                    // Gracefully allow read-only `["tourist"]` rows without opening private WS channels
                    let raw_roles: Vec<String> = serde_json::from_str(&roles_json).map_err(|_| {
                        DomainError::new(
                            ErrorCode::RelayFailClosedMisconfigured,
                            "relay-server::ws_transport",
                            trace_id,
                        )
                    })?;
                    if raw_roles.iter().any(|r| r.eq_ignore_ascii_case("tourist"))
                        && raw_roles.iter().all(|r| r.eq_ignore_ascii_case("tourist"))
                    {
                        self.register_active_tourist(&pk);
                        Vec::new()
                    } else {
                        return Err(DomainError::new(
                            ErrorCode::RelayFailClosedMisconfigured,
                            "relay-server::ws_transport",
                            trace_id,
                        ));
                    }
                }
            };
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
                let policy = self.build_member_channel_acl_policy(&pk, &roles, cohorts);
                Some((roles, policy))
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

    /// Builds a member's hydrated [`ChannelAclPolicy`] incorporating active non-archived NIP-29
    /// `open_community` and `invite_only` community groups while keeping `Tourist` isolation intact.
    fn build_member_channel_acl_policy(
        &self,
        pubkey_hex64: &str,
        roles: &[CommunityRole],
        enrolled_cohorts: Vec<String>,
    ) -> ChannelAclPolicy {
        let mut open_community_groups = Vec::new();
        let mut joined_invite_groups = Vec::new();
        let has_non_tourist = roles.iter().any(|r| *r != CommunityRole::Tourist);
        let is_steward = roles.iter().any(|r| r.is_steward());
        if has_non_tourist {
            if let Ok(groups) = self.community_nip29_groups.lock() {
                for group in groups.values() {
                    if group.archived {
                        continue;
                    }
                    match group.access_mode {
                        CommunityGroupAccessMode::OpenCommunity => {
                            open_community_groups.push(group.slug.clone());
                        }
                        CommunityGroupAccessMode::InviteOnly => {
                            if is_steward
                                || group.creator_pubkey == pubkey_hex64
                                || group.member_pubkeys.contains(pubkey_hex64)
                            {
                                joined_invite_groups.push(group.slug.clone());
                            }
                        }
                    }
                }
            }
        }
        let tourist_can_post_general =
            self.effective_community_profile_snapshot().tourist_can_post_general;
        ChannelAclPolicy {
            allow_shop_manager_in_merchants: self.config.allow_shop_manager_in_merchants,
            enrolled_cohort_channels: enrolled_cohorts,
            tourist_can_post_general,
            open_community_groups,
            joined_invite_groups,
        }
    }

    /// Returns `true` iff the tracked NIP-29 community group `slug` is currently archived.
    fn is_community_group_archived(&self, slug: &str) -> bool {
        self.community_nip29_groups
            .lock()
            .is_ok_and(|groups| groups.get(slug).is_some_and(|g| g.archived))
    }

    /// `SEC-D-04`: Strictly gates read visibility of `kind:30078` `d = kijiji/group/...` metadata
    /// events during `REQ` backfill (complementing live WS fanout `channel_scope` gating):
    /// - `Tourist` role is unconditionally DENIED reading any `kijiji/group/...` metadata.
    /// - Stewards may read all community group metadata for moderation/auditing.
    /// - For `invite_only` groups (either current hydrated state OR the event's own `access_mode`),
    ///   ONLY Stewards, `creator_pubkey`, or listed `member_pubkeys` may read the event.
    /// - Malformed or unhydrated `kijiji/group/...` events fail closed (`false`) for non-stewards.
    fn can_read_community_group_meta_30078(
        &self,
        ev: &NostrEventEnvelope,
        caller_pubkey: &str,
        roles: &[CommunityRole],
    ) -> bool {
        if !is_community_group_meta_30078_event(ev) {
            return true;
        }
        if !roles.iter().any(|r| *r != CommunityRole::Tourist) {
            return false;
        }
        if roles.iter().any(|r| r.is_steward()) {
            return true;
        }
        let d_tags: Vec<&str> = ev
            .tags
            .iter()
            .filter(|t| t.len() >= 2 && t[0] == "d")
            .map(|t| t[1].as_str())
            .collect();
        if d_tags.len() != 1 {
            return false;
        }
        let Some(remainder) = d_tags[0].strip_prefix(COMMUNITY_GROUP_D_TAG_PREFIX) else {
            return false;
        };
        let (slug, bound_creator) = if let Some((slug_part, creator_part)) = remainder.split_once('/') {
            if creator_part.contains('/') || !is_canonical_hex64(creator_part) {
                return false;
            }
            (slug_part, Some(creator_part))
        } else {
            (remainder, None)
        };
        if slug.starts_with('#') || !is_valid_member_group_slug(slug) {
            return false;
        }
        let Ok(wire) = serde_json::from_str::<CommunityGroupMetaWire>(&ev.content) else {
            return false;
        };
        let mode_raw = wire
            .access_mode
            .as_deref()
            .or(wire.visibility.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("open_community");
        let ev_access_mode = match mode_raw.to_ascii_lowercase().as_str() {
            "open_community" => CommunityGroupAccessMode::OpenCommunity,
            "invite_only" => CommunityGroupAccessMode::InviteOnly,
            _ => return false,
        };
        let Ok(groups) = self.community_nip29_groups.lock() else {
            return false;
        };
        let Some(hydrated) = groups.get(slug) else {
            return false;
        };
        let is_invite_only = hydrated.access_mode == CommunityGroupAccessMode::InviteOnly
            || ev_access_mode == CommunityGroupAccessMode::InviteOnly;
        if !is_invite_only {
            return true;
        }
        if hydrated.access_mode == CommunityGroupAccessMode::InviteOnly {
            return hydrated.creator_pubkey == caller_pubkey
                || hydrated.member_pubkeys.contains(caller_pubkey);
        }
        // Historical `invite_only` roster event on a group later toggled to `open_community`:
        // still restrict that historical roster event to its creator or listed members.
        let ev_creator = bound_creator
            .or_else(|| {
                wire.creator_pubkey
                    .as_deref()
                    .map(str::trim)
                    .filter(|pk| is_canonical_hex64(pk))
            })
            .unwrap_or(ev.pubkey.as_str());
        ev_creator == caller_pubkey
            || wire
                .member_pubkeys
                .iter()
                .any(|pk| pk.trim() == caller_pubkey)
    }

    /// Validates an incoming WebSocket `kind:30078` event carrying `d = kijiji/group/...` BEFORE
    /// persisting it to `nostr_events`, enforcing `SEC-D-02` (`#`-prefix rejection, NIP-40
    /// expiration rejection, 80-bit `SEC-SB-02A` creator-slug-tag binding, 3/24h per-member
    /// creation rate limit) and `SEC-D-03` (permanent monotonic Steward archival).
    /// Returns `(parsed_meta, is_new_group)` on success.
    fn validate_incoming_community_group_event_30078(
        &self,
        ev: &NostrEventEnvelope,
        roles: &[CommunityRole],
        now_unix: i64,
    ) -> Result<(ParsedCommunityGroupMeta, bool), ErrorCode> {
        if !roles.iter().any(|r| *r != CommunityRole::Tourist) {
            return Err(ErrorCode::RelayChannelAclDenied);
        }
        let is_steward = roles.iter().any(|r| r.is_steward());
        let Some(parsed) =
            parse_community_group_meta_event(&ev.pubkey, &ev.tags, &ev.content, is_steward, true)
        else {
            return Err(ErrorCode::RelayChannelAclDenied);
        };
        let Ok(groups) = self.community_nip29_groups.lock() else {
            return Err(ErrorCode::RelayChannelAclDenied);
        };
        let is_new_group = if let Some(existing) = groups.get(&parsed.slug) {
            // SEC-D-03: Durable Steward archival is permanently monotonic.
            if existing.steward_archived_durable && !parsed.archived {
                return Err(ErrorCode::RelayChannelAclDenied);
            }
            if existing.archived && !is_steward {
                return Err(ErrorCode::RelayChannelAclDenied);
            }
            let owner_matches = parsed
                .bound_creator_pk
                .as_deref()
                .is_none_or(|c| c == existing.creator_pubkey.as_str());
            if !is_steward && (ev.pubkey != existing.creator_pubkey || !owner_matches) {
                return Err(ErrorCode::RelayChannelAclDenied);
            }
            false
        } else {
            if groups.len() >= MAX_TRACKED_COMMUNITY_NIP29_GROUPS {
                return Err(ErrorCode::RelayRateLimited);
            }
            // SEC-D-02: Relay-side per-member creation rate limit (`3` / `86_400 s` via `ClockPort`,
            // non-stewards only, combining volatile + persisted 24h counters to defeat backdating
            // and restart resets).
            if !is_steward {
                let cutoff = now_unix.saturating_sub(MEMBER_GROUP_CREATE_WINDOW_SECS);
                let persisted_24h = groups
                    .values()
                    .filter(|g| {
                        g.creator_pubkey == ev.pubkey && g.first_created_at_unix >= cutoff
                    })
                    .count();
                let volatile_24h = self.member_group_creates_24h_count(&ev.pubkey, now_unix);
                if persisted_24h.max(volatile_24h) >= MEMBER_GROUP_CREATE_MAX_PER_24H {
                    return Err(ErrorCode::RelayRateLimited);
                }
            }
            true
        };
        Ok((parsed, is_new_group))
    }

    pub(crate) fn validate_incoming_community_group_event_30078_pub(
        &self,
        ev: &NostrEventEnvelope,
        roles: &[CommunityRole],
        now_unix: i64,
    ) -> Result<(ParsedCommunityGroupMeta, bool), ErrorCode> {
        self.validate_incoming_community_group_event_30078(ev, roles, now_unix)
    }

    /// Hydrates active/archived member-created NIP-29 `group-*` definitions from `nostr_events`
    /// (`kind = 30078`, `d`-tag prefix `kijiji/group/group-`) + durable Steward archival/restoration
    /// records from `moderation_audit_log` (`SEC-D-03`, `ADR-0006` §15.4 #3), and atomically
    /// refreshes every admitted member's [`ChannelAclPolicy`] in `self.subscriptions` under
    /// `audit_log_write_lock` (synchronously closing live WS subscriptions for any archived or revoked group!).
    pub async fn refresh_community_groups_and_member_acls(
        &self,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let _write_guard = self.audit_log_write_lock.lock().await;
        self.refresh_community_groups_and_member_acls_locked(trace_id)
            .await
    }

    /// Caller MUST hold `self.audit_log_write_lock`.
    pub(crate) async fn refresh_community_groups_and_member_acls_locked(
        &self,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let now = self.clock.now_unix();

        let member_rows = self
            .pool
            .fetch_all(
                "SELECT pubkey_hex64, roles_json, enrolled_cohorts_json, is_banned FROM community_members",
                &[],
            )
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "relay-server::ws_transport",
                    trace_id,
                )
            })?;

        let mut steward_pubkeys: HashSet<String> = HashSet::new();
        let mut active_members: Vec<(String, Vec<CommunityRole>, Vec<String>)> = Vec::new();
        for row in member_rows {
            let Ok(is_banned) = row.try_get_i32("is_banned") else {
                continue;
            };
            if is_banned != 0 {
                continue;
            }
            let (Ok(pk), Ok(roles_json), Ok(cohorts_json)) = (
                row.try_get_string("pubkey_hex64"),
                row.try_get_string("roles_json"),
                row.try_get_string("enrolled_cohorts_json"),
            ) else {
                continue;
            };
            let Ok(roles) = serde_json::from_str::<Vec<CommunityRole>>(&roles_json) else {
                continue;
            };
            if roles.is_empty() {
                continue;
            }
            if roles.iter().any(|r| r.is_steward()) {
                steward_pubkeys.insert(pk.clone());
            }
            let cohorts: Vec<String> =
                serde_json::from_str(&cohorts_json).unwrap_or_default();
            active_members.push((pk, roles, cohorts));
        }

        // SEC-D-03 & ADR-0006 §15.4 #3: Replay durable Steward archival AND Owner/BoardAdmin
        // restoration rows from hash-chained `moderation_audit_log` strictly ordered by `seq ASC`,
        // so `/restore` persists cleanly across restarts while non-steward `kind:30078` writes
        // stay permanently blocked from unarchiving a Steward-archived group!
        let archived_audit_rows = self
            .pool
            .fetch_all(
                "SELECT action, target_ref, reason_code, timestamp_unix \
                 FROM moderation_audit_log \
                 WHERE action IN ('GROUP_ARCHIVED_BY_STEWARD', 'GROUP_RESTORED_BY_STEWARD') \
                 ORDER BY seq ASC",
                &[],
            )
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "relay-server::ws_transport",
                    trace_id,
                )
            })?;
        // slug -> (is_archived, archived_reason, audit_ts)
        let mut steward_audit_state: HashMap<String, (bool, Option<String>, i64)> = HashMap::new();
        for row in archived_audit_rows {
            let (Ok(action), Ok(target_ref)) = (
                row.try_get_string("action"),
                row.try_get_string("target_ref"),
            ) else {
                continue;
            };
            let reason_code = row.try_get_string("reason_code").ok();
            let audit_ts = row.try_get_i64("timestamp_unix").unwrap_or(0);
            if let Some(slug) = target_ref.strip_prefix("group:") {
                if !slug.starts_with('#') && is_valid_member_group_slug(slug) {
                    if action == AUDIT_ACTION_GROUP_ARCHIVED_BY_STEWARD {
                        steward_audit_state.insert(slug.to_string(), (true, reason_code, audit_ts));
                    } else if action == AUDIT_ACTION_GROUP_RESTORED_BY_STEWARD {
                        steward_audit_state.insert(slug.to_string(), (false, None, audit_ts));
                    }
                }
            }
        }

        let event_rows = self
            .pool
            .fetch_all(
                "SELECT id, pubkey, created_at, tags_json, content \
                 FROM nostr_events \
                 WHERE kind = 30078 AND (expiration_unix IS NULL OR expiration_unix > ?1) \
                 ORDER BY created_at ASC, id DESC",
                &[BindParam::I64(now)],
            )
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "relay-server::ws_transport",
                    trace_id,
                )
            })?;

        let mut hydrated_groups: BTreeMap<String, CommunityNip29GroupState> = BTreeMap::new();
        for row in event_rows {
            let (Ok(ev_pk), Ok(created_at), Ok(tags_json), Ok(content)) = (
                row.try_get_string("pubkey"),
                row.try_get_i64("created_at"),
                row.try_get_string("tags_json"),
                row.try_get_string("content"),
            ) else {
                continue;
            };
            let Ok(tags) = serde_json::from_str::<Vec<Vec<String>>>(&tags_json) else {
                continue;
            };
            let is_group_d = tags.iter().any(|t| {
                t.len() >= 2 && t[0] == "d" && t[1].starts_with("kijiji/group/group-")
            });
            if !is_group_d {
                continue;
            }
            let author_is_steward = steward_pubkeys.contains(&ev_pk);
            let Some(parsed) =
                parse_community_group_meta_event(&ev_pk, &tags, &content, author_is_steward, false)
            else {
                continue;
            };

            if let Some(existing) = hydrated_groups.get_mut(&parsed.slug) {
                // Monotonic archival: once archived, non-steward creator can NEVER unarchive!
                if existing.archived && !author_is_steward {
                    continue;
                }
                let owner_matches = parsed
                    .bound_creator_pk
                    .as_deref()
                    .is_none_or(|c| c == existing.creator_pubkey.as_str());
                if !author_is_steward && (ev_pk != existing.creator_pubkey || !owner_matches) {
                    continue;
                }
                if author_is_steward {
                    if let Some(bound_pk) = parsed.bound_creator_pk {
                        existing.creator_pubkey = bound_pk;
                    }
                }
                if let Some(n) = parsed.name {
                    existing.name = n;
                }
                if let Some(d) = parsed.description {
                    existing.description = d;
                }
                existing.access_mode = parsed.access_mode;
                existing.member_pubkeys = parsed.member_pubkeys;
                existing.member_pubkeys.insert(existing.creator_pubkey.clone());
                existing.archived = parsed.archived;
                existing.updated_at_unix = existing.updated_at_unix.max(created_at);
            } else if hydrated_groups.len() < MAX_TRACKED_COMMUNITY_NIP29_GROUPS {
                let default_name = parsed.name.unwrap_or_else(|| parsed.slug.clone());
                let default_desc = parsed.description.unwrap_or_default();
                hydrated_groups.insert(
                    parsed.slug.clone(),
                    CommunityNip29GroupState {
                        slug: parsed.slug,
                        name: default_name,
                        description: default_desc,
                        creator_pubkey: parsed.effective_creator_pk,
                        access_mode: parsed.access_mode,
                        member_pubkeys: parsed.member_pubkeys,
                        archived: parsed.archived,
                        archived_reason: None,
                        steward_archived_durable: false,
                        first_created_at_unix: created_at,
                        updated_at_unix: created_at,
                    },
                );
            }
        }

        // SEC-D-03 & ADR-0006 §15.4 #3: Apply replayed Steward archive/restore audit state!
        // - Latest action == GROUP_ARCHIVED_BY_STEWARD: unconditionally archived (survives Steward ban/demotion)
        // - Latest action == GROUP_RESTORED_BY_STEWARD: restores group across restarts ONLY if no
        //   later kind:30078 event superseded the restore (`CR-SH-M3` / `SEC-H-02`)!
        for (audit_slug, (is_archived, archived_reason, audit_ts)) in steward_audit_state {
            if is_archived {
                if let Some(existing) = hydrated_groups.get_mut(&audit_slug) {
                    existing.archived = true;
                    existing.steward_archived_durable = true;
                    existing.archived_reason = archived_reason;
                    existing.updated_at_unix = existing.updated_at_unix.max(audit_ts);
                } else if hydrated_groups.len() < MAX_TRACKED_COMMUNITY_NIP29_GROUPS {
                    hydrated_groups.insert(
                        audit_slug.clone(),
                        CommunityNip29GroupState {
                            slug: audit_slug.clone(),
                            name: audit_slug,
                            description: String::new(),
                            creator_pubkey: String::new(),
                            access_mode: CommunityGroupAccessMode::InviteOnly,
                            member_pubkeys: BTreeSet::new(),
                            archived: true,
                            archived_reason,
                            steward_archived_durable: true,
                            first_created_at_unix: 0,
                            updated_at_unix: audit_ts,
                        },
                    );
                }
            } else if let Some(existing) = hydrated_groups.get_mut(&audit_slug) {
                if audit_ts >= existing.updated_at_unix {
                    existing.archived = false;
                    existing.steward_archived_durable = false;
                    existing.archived_reason = None;
                    existing.updated_at_unix = existing.updated_at_unix.max(audit_ts);
                }
            }
        }

        if let Ok(mut guard) = self.community_nip29_groups.lock() {
            *guard = hydrated_groups;
        } else {
            return Err(DomainError::new(
                ErrorCode::RelayUnreachable,
                "relay-server::ws_transport",
                trace_id,
            ));
        }

        for (pk, roles, cohorts) in active_members {
            // Skip rows intentionally excluded from `subscriptions` (e.g. Tourist-only DB rows)
            let Some((_, prev_policy)) = self.subscriptions.get_member_acl(&pk) else {
                continue;
            };
            let next_policy = self.build_member_channel_acl_policy(&pk, &roles, cohorts);
            let mut lost_scopes: Vec<String> = Vec::new();
            for old_slug in prev_policy
                .open_community_groups
                .iter()
                .chain(prev_policy.joined_invite_groups.iter())
            {
                let still_allowed = next_policy
                    .open_community_groups
                    .iter()
                    .chain(next_policy.joined_invite_groups.iter())
                    .any(|s| s == old_slug);
                if !still_allowed && !lost_scopes.contains(old_slug) {
                    lost_scopes.push(old_slug.clone());
                }
            }
            if lost_scopes.is_empty() {
                let _ = self.subscriptions.apply_member_acl_update(
                    &self.config.community_slug,
                    &pk,
                    Some((roles, next_policy)),
                    None,
                );
            } else {
                for lost in &lost_scopes {
                    let _ = self.subscriptions.apply_member_acl_update(
                        &self.config.community_slug,
                        &pk,
                        Some((roles.clone(), next_policy.clone())),
                        Some(lost.as_str()),
                    );
                }
            }
        }
        Ok(())
    }

    /// Resolves `(owner_pinned_payout_target, expected_shop_pubkey, delegation_active)` for `NIP-99` (`SEC-P4S1-02`, `SEC-P4S1-FU1`).
    async fn resolve_merchant_pin_for_signer(
        &self,
        signer_pk: &str,
        signer_roles: &[CommunityRole],
    ) -> Result<(Option<String>, Option<String>, bool), DomainError> {
        let row = self
            .pool
            .fetch_optional(
                "SELECT pinned_payout_target, delegated_shop_pubkey FROM community_members \
                 WHERE pubkey_hex64 = ?1 AND is_banned = 0 LIMIT 1",
                &[BindParam::Text(signer_pk)],
            )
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
            let pin = row.try_get_opt_string("pinned_payout_target").map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayMembershipDenied,
                    "relay-server::ws_transport",
                    "nip99-pin",
                )
            })?;
            return Ok((pin, Some(signer_pk.to_string()), true));
        }

        if signer_roles.contains(&CommunityRole::ShopManager) {
            let shop_pk = row
                .try_get_opt_string("delegated_shop_pubkey")
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::MerchantDelegationRevoked,
                        "relay-server::ws_transport",
                        "nip99-owner-pin",
                    )
                })?;
            let Some(owner_pk) = shop_pk else {
                return Ok((None, None, false));
            };
            let owner_row = self
                .pool
                .fetch_optional(
                    "SELECT roles_json, pinned_payout_target, is_banned FROM community_members \
                     WHERE pubkey_hex64 = ?1 LIMIT 1",
                    &[BindParam::Text(&owner_pk)],
                )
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
            let banned = owner_row.try_get_i32("is_banned").map_err(|_| {
                DomainError::new(
                    ErrorCode::MerchantDelegationRevoked,
                    "relay-server::ws_transport",
                    "nip99-owner-pin",
                )
            })?;
            let owner_roles_json = owner_row.try_get_string("roles_json").map_err(|_| {
                DomainError::new(
                    ErrorCode::MerchantDelegationRevoked,
                    "relay-server::ws_transport",
                    "nip99-owner-pin",
                )
            })?;
            let owner_roles: Vec<CommunityRole> =
                serde_json::from_str(&owner_roles_json).unwrap_or_default();
            if banned != 0 || !owner_roles.contains(&CommunityRole::VerifiedMerchant) {
                return Ok((None, None, false));
            }
            let pin = owner_row
                .try_get_opt_string("pinned_payout_target")
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::MerchantDelegationRevoked,
                        "relay-server::ws_transport",
                        "nip99-owner-pin",
                    )
                })?;
            let has_pin = pin.is_some();
            return Ok((pin, Some(owner_pk), has_pin));
        }

        Ok((None, None, false))
    }

    /// Resolves authoritative `shop_pubkey` for `POST /api/v1/pos-display/sessions` (`SEC-P4S6-SPEC-05`):
    /// - Requires active non-banned member with `role.can_manage_pos_display()`
    ///   (`VerifiedMerchant | ShopManager | CashierPos` ONLY — non-merchant `Owner`/`BoardAdmin`/`Neighbor`
    ///   receive `ErrorCode::RelayMembershipDenied`).
    /// - For `ShopManager` / `CashierPos`, verifies non-null `delegated_shop_pubkey` pointing to an
    ///   active, non-banned `VerifiedMerchant` owner (`ErrorCode::MerchantDelegationRevoked` on failure).
    async fn resolve_active_pos_shop_pubkey(&self, caller_pk: &str) -> Result<String, ErrorCode> {
        let row = self
            .pool
            .fetch_optional(
                "SELECT roles_json, delegated_shop_pubkey, is_banned FROM community_members \
                 WHERE pubkey_hex64 = ?1 LIMIT 1",
                &[BindParam::Text(caller_pk)],
            )
            .await
            .map_err(|_| ErrorCode::RelayUnreachable)?;

        let Some(row) = row else {
            return Err(ErrorCode::RelayMembershipDenied);
        };
        let is_banned = row
            .try_get_i32("is_banned")
            .map_err(|_| ErrorCode::RelayUnreachable)?;
        if is_banned != 0 {
            return Err(ErrorCode::RelayMembershipDenied);
        }
        let roles_json = row
            .try_get_string("roles_json")
            .map_err(|_| ErrorCode::RelayUnreachable)?;
        let roles: Vec<CommunityRole> =
            serde_json::from_str(&roles_json).map_err(|_| ErrorCode::RelayMembershipDenied)?;

        if !roles.iter().any(|r| r.can_manage_pos_display()) {
            return Err(ErrorCode::RelayMembershipDenied);
        }

        if roles.contains(&CommunityRole::VerifiedMerchant) {
            return Ok(caller_pk.to_string());
        }

        // Delegated `ShopManager` or `CashierPos`: must reference an active non-banned `VerifiedMerchant`!
        let delegated_shop = row
            .try_get_opt_string("delegated_shop_pubkey")
            .map_err(|_| ErrorCode::RelayUnreachable)?;
        let Some(shop_pk) = delegated_shop.filter(|pk| is_canonical_hex64(pk)) else {
            return Err(ErrorCode::MerchantDelegationRevoked);
        };
        if !self.is_active_verified_merchant(&shop_pk).await {
            return Err(ErrorCode::MerchantDelegationRevoked);
        }
        Ok(shop_pk)
    }

    async fn is_active_verified_merchant(&self, pubkey_hex64: &str) -> bool {
        let Ok(Some(row)) = self
            .pool
            .fetch_optional(
                "SELECT roles_json, is_banned FROM community_members WHERE pubkey_hex64 = ?1 LIMIT 1",
                &[BindParam::Text(pubkey_hex64)],
            )
            .await
        else {
            return false;
        };
        let Ok(is_banned) = row.try_get_i32("is_banned") else {
            return false;
        };
        if is_banned != 0 {
            return false;
        }
        let Ok(roles_json) = row.try_get_string("roles_json") else {
            return false;
        };
        let Ok(roles) = serde_json::from_str::<Vec<CommunityRole>>(&roles_json) else {
            return false;
        };
        roles.contains(&CommunityRole::VerifiedMerchant)
    }

    /// Re-verifies on EVERY `GET` (and creator-side mutation) that BOTH `shop_pubkey` AND
    /// `creator_pubkey` (plus staff `delegated_shop_pubkey`) remain active & unrevoked (`SEC-P4S6-SPEC-05`).
    async fn is_pos_session_still_authorized(&self, creator_pk: &str, shop_pk: &str) -> bool {
        if !self.is_active_verified_merchant(shop_pk).await {
            return false;
        }
        if creator_pk == shop_pk {
            return true;
        }
        let Ok(Some(row)) = self
            .pool
            .fetch_optional(
                "SELECT roles_json, delegated_shop_pubkey, is_banned FROM community_members \
                 WHERE pubkey_hex64 = ?1 LIMIT 1",
                &[BindParam::Text(creator_pk)],
            )
            .await
        else {
            return false;
        };
        let Ok(is_banned) = row.try_get_i32("is_banned") else {
            return false;
        };
        if is_banned != 0 {
            return false;
        }
        let Ok(roles_json) = row.try_get_string("roles_json") else {
            return false;
        };
        let Ok(roles) = serde_json::from_str::<Vec<CommunityRole>>(&roles_json) else {
            return false;
        };
        if !roles.iter().any(|r| r.is_merchant_staff()) {
            return false;
        }
        let Ok(delegated_shop) = row.try_get_opt_string("delegated_shop_pubkey") else {
            return false;
        };
        delegated_shop.as_deref() == Some(shop_pk)
    }

    /// Authorizes `POST .../settle` & `DELETE .../{token}` strictly for the active session creator
    /// OR the active `VerifiedMerchant` owning `shop_pubkey` (`SEC-P4S6-SPEC-05`).
    async fn can_caller_mutate_pos_session(
        &self,
        caller_pk: &str,
        creator_pk: &str,
        shop_pk: &str,
    ) -> bool {
        if caller_pk == shop_pk {
            return self.is_active_verified_merchant(shop_pk).await;
        }
        if caller_pk == creator_pk {
            return self
                .is_pos_session_still_authorized(creator_pk, shop_pk)
                .await;
        }
        false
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

    fn poison_classroom_lesson_acl_index_fail_closed(&self) {
        let mut guard = self
            .classroom_lesson_acl_index
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = ClassroomLessonAclIndex {
            poisoned_fail_closed: true,
            ..ClassroomLessonAclIndex::default()
        };
    }

    /// Hydrates or refreshes the in-memory `kind:30023` Classroom lesson ACL index from the latest
    /// non-expired `kind:30004` courses authored strictly by currently active, non-banned
    /// `Owner | BoardAdmin | Educator` members (`FA1`, `HIGH-1`, `CR-FA-02`, `CR-FA-03`).
    ///
    /// **Locking invariant:** Callers MUST hold `self.audit_log_write_lock` across the preceding DB
    /// commit and this call. `self.classroom_lesson_acl_index` (`std::sync::RwLock`) is NEVER held
    /// across any `.await` point. On any error, the index is poisoned fail-closed so stale ACLs can
    /// never survive.
    pub(crate) async fn refresh_classroom_lesson_acl_index_locked(
        &self,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let now = self.clock.now_unix();
        let make_err = || {
            self.poison_classroom_lesson_acl_index_fail_closed();
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "relay-server::ws_transport",
                trace_id,
            )
        };

        // 1. Load active, non-banned `Owner | BoardAdmin | Educator` authors from `community_members`
        let member_rows = self
            .pool
            .fetch_all(
                "SELECT pubkey_hex64, roles_json FROM community_members WHERE is_banned = 0",
                &[],
            )
            .await
            .map_err(|_| make_err())?;

        // Map `lowercase_pubkey -> is_steward` (`Owner | BoardAdmin`) for active classroom authors only
        let mut active_classroom_authors: HashMap<String, bool> = HashMap::new();
        for row in member_rows {
            let (Ok(pk), Ok(roles_json)) = (
                row.try_get_string("pubkey_hex64"),
                row.try_get_string("roles_json"),
            ) else {
                continue;
            };
            let Ok(roles) = serde_json::from_str::<Vec<CommunityRole>>(&roles_json) else {
                continue;
            };
            let is_steward = roles
                .iter()
                .any(|r| matches!(r, CommunityRole::Owner | CommunityRole::BoardAdmin));
            let is_educator = roles.contains(&CommunityRole::Educator);
            if is_steward || is_educator {
                active_classroom_authors.insert(pk.to_ascii_lowercase(), is_steward);
            }
        }

        // 2. Load non-expired `kind:30004` courses ordered deterministically
        let rows = self
            .pool
            .fetch_all(
                "SELECT id, pubkey, created_at, tags_json \
                 FROM nostr_events \
                 WHERE kind = 30004 AND (expiration_unix IS NULL OR expiration_unix > ?1) \
                 ORDER BY created_at DESC, id ASC",
                &[BindParam::I64(now)],
            )
            .await
            .map_err(|_| make_err())?;

        struct WinningCourse {
            id: String,
            created_at: i64,
            is_steward: bool,
            tags: Vec<Vec<String>>,
        }
        let mut latest_by_key: HashMap<(String, String), WinningCourse> = HashMap::new();
        for row in rows {
            let (Ok(id), Ok(pubkey), Ok(created_at), Ok(tags_json)) = (
                row.try_get_string("id"),
                row.try_get_string("pubkey"),
                row.try_get_i64("created_at"),
                row.try_get_string("tags_json"),
            ) else {
                continue;
            };
            let pk_lower = pubkey.to_ascii_lowercase();
            let Some(&is_steward) = active_classroom_authors.get(&pk_lower) else {
                continue;
            };
            let Ok(tags) = serde_json::from_str::<Vec<Vec<String>>>(&tags_json) else {
                continue;
            };
            // Reject ambiguous multi-`d`-tag `kind:30004` rows fail-closed
            let d_tags: Vec<&str> = tags
                .iter()
                .filter(|t| t.first().map(String::as_str) == Some("d"))
                .filter_map(|t| t.get(1).map(|v| v.trim()))
                .filter(|s| !s.is_empty())
                .collect();
            if d_tags.len() != 1 {
                continue;
            }
            let d_slug = d_tags[0].to_string();
            let key = (pk_lower, d_slug);
            let should_replace = match latest_by_key.get(&key) {
                None => true,
                Some(prev) => {
                    created_at > prev.created_at || (created_at == prev.created_at && id < prev.id)
                }
            };
            if should_replace {
                latest_by_key.insert(
                    key,
                    WinningCourse {
                        id,
                        created_at,
                        is_steward,
                        tags,
                    },
                );
            }
        }

        let mut next_index = ClassroomLessonAclIndex::default();
        for ((author_pk_lower, course_slug), course) in latest_by_key {
            let mut course_roles: Vec<CommunityRole> = Vec::new();
            for tag in &course.tags {
                if tag.len() >= 2 && tag[0] == "role" {
                    if let Some(role) = CommunityRole::from_tag_str(tag[1].trim()) {
                        if !course_roles.contains(&role) {
                            course_roles.push(role);
                        }
                    }
                }
            }
            let (course_status, course_publish_at_unix) =
                parse_classroom_publish_status_strict(&course.tags);
            let course_acl = ClassroomCoursePublishAcl {
                allowed_roles: course_roles,
                status: course_status,
                publish_at_unix: course_publish_at_unix,
            };

            // Detect whether this course lists >= 1 `a`-tag (`CR-FA-02`: authoritative `a`-tags!).
            let has_any_a_tag = course
                .tags
                .iter()
                .any(|t| t.len() >= 2 && t[0] == "a" && !t[1].trim().is_empty());

            if has_any_a_tag {
                for tag in &course.tags {
                    if tag.len() >= 2 && tag[0] == "a" {
                        let mut parts = tag[1].splitn(3, ':');
                        if let (Some("30023"), Some(pk), Some(lesson_d)) =
                            (parts.next(), parts.next(), parts.next())
                        {
                            let clean_pk = pk.trim().to_ascii_lowercase();
                            let clean_d = lesson_d.trim();
                            if !is_canonical_hex64(&clean_pk) || clean_d.is_empty() {
                                continue;
                            }
                            // HIGH-1: Non-Steward Educator may ONLY authorize lessons authored by
                            // themselves (`a_tag_pubkey == course_author_pubkey`)!
                            if !course.is_steward && clean_pk != author_pk_lower {
                                continue;
                            }
                            let coord = format!("30023:{clean_pk}:{clean_d}");
                            let coord_entry =
                                next_index.by_lesson_coord.entry(coord).or_default();
                            if !coord_entry.contains(&course_acl) {
                                coord_entry.push(course_acl.clone());
                            }
                        }
                    }
                }
            } else if course.is_steward {
                // Zero-`a`-tag Steward course fallback
                let slug_entry = next_index
                    .by_steward_course_slug
                    .entry(course_slug)
                    .or_default();
                if !slug_entry.contains(&course_acl) {
                    slug_entry.push(course_acl);
                }
            } else {
                // Zero-`a`-tag non-Steward Educator course fallback strictly bound to `(author, slug)`
                let slug_entry = next_index
                    .by_educator_course_slug
                    .entry((author_pk_lower, course_slug))
                    .or_default();
                if !slug_entry.contains(&course_acl) {
                    slug_entry.push(course_acl);
                }
            }
        }

        let mut guard = self
            .classroom_lesson_acl_index
            .write()
            .map_err(|_| make_err())?;
        *guard = next_index;
        Ok(())
    }

    /// Resolves per-course `ClassroomCoursePublishAcl` entries from all latest active `kind:30004`
    /// courses referencing a `kind:30023` lesson across ALL 3 maps (`by_lesson_coord`,
    /// `by_steward_course_slug`, `by_educator_course_slug`, `ADR-0006` §17.2, `SEC-FB-03`).
    /// Returns `Some(vec![])` fail-closed if the index is poisoned or errored.
    #[must_use]
    pub(crate) fn resolve_classroom_lesson_course_acls(
        &self,
        event: &NostrEventEnvelope,
    ) -> Option<Vec<ClassroomCoursePublishAcl>> {
        if event.kind != KIND_CLASSROOM_LESSON {
            return None;
        }
        let Ok(index) = self.classroom_lesson_acl_index.read() else {
            return Some(Vec::new());
        };
        if index.poisoned_fail_closed {
            return Some(Vec::new());
        }
        let ev_pk_lower = event.pubkey.to_ascii_lowercase();
        let mut matched_any = false;
        let mut merged: Vec<ClassroomCoursePublishAcl> = Vec::new();

        if let Some(d_slug) = event
            .first_tag_value("d")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let coord = format!("30023:{ev_pk_lower}:{d_slug}");
            if let Some(acls) = index.by_lesson_coord.get(&coord) {
                matched_any = true;
                for acl in acls {
                    if !merged.contains(acl) {
                        merged.push(acl.clone());
                    }
                }
            }
        }

        for slug in event
            .tag_values("course")
            .into_iter()
            .chain(event.tag_values("course_slug"))
        {
            let clean = slug.trim();
            if !clean.is_empty() {
                if let Some(acls) = index.by_steward_course_slug.get(clean) {
                    matched_any = true;
                    for acl in acls {
                        if !merged.contains(acl) {
                            merged.push(acl.clone());
                        }
                    }
                }
                if let Some(acls) = index
                    .by_educator_course_slug
                    .get(&(ev_pk_lower.clone(), clean.to_string()))
                {
                    matched_any = true;
                    for acl in acls {
                        if !merged.contains(acl) {
                            merged.push(acl.clone());
                        }
                    }
                }
            }
        }

        matched_any.then_some(merged)
    }

    /// Resolves currently visible `allowed_roles` for a `kind:30023` lesson at `self.clock.now_unix()`
    /// across all matching `ClassroomCoursePublishAcl` entries (filtered by live publish status).
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn resolve_classroom_lesson_allowed_roles(
        &self,
        event: &NostrEventEnvelope,
    ) -> Option<Vec<CommunityRole>> {
        let now = self.clock.now_unix();
        let acls = self.resolve_classroom_lesson_course_acls(event)?;
        let mut merged: Vec<CommunityRole> = Vec::new();
        for acl in acls {
            if is_classroom_status_visible_to_learners_at_parts(acl.status, acl.publish_at_unix, now)
            {
                for r in acl.allowed_roles {
                    if !merged.contains(&r) {
                        merged.push(r);
                    }
                }
            }
        }
        Some(merged)
    }

    /// Broadcasts a newly accepted event atomically inside `LiveSubscriptionRegistry::inner`
    /// while enforcing `can_read_classroom_event_at` with live `ClockPort` (`FA1`, `FB1`, `SEC-FB-03`).
    pub(crate) fn broadcast_authorized_event_with_classroom_acl(
        &self,
        event: &NostrEventEnvelope,
        effective_channel_scope: Option<&str>,
    ) -> usize {
        let lesson_acls = self.resolve_classroom_lesson_course_acls(event);
        let now = self.clock.now_unix();
        self.subscriptions
            .broadcast_authorized_event_with_classroom_acl(
                &self.config.community_slug,
                event,
                effective_channel_scope,
                lesson_acls.as_deref(),
                now,
            )
    }

    /// Configures Blossom storage quota & optional local data-dir `>= 95%` circuit-breaker bounds (`FA1`).
    pub fn set_blossom_storage_circuit_breaker(&self, cfg: BlossomStorageCircuitBreakerConfig) {
        if let Ok(mut guard) = self.blossom_storage_limits.write() {
            *guard = cfg;
        }
    }

    /// Fail-closed Blossom storage / disk-usage circuit-breaker (`>= 95%` default, `FA1`).
    /// Checks:
    /// 1. `SUM(size_bytes)` across `blossom_blobs` + `incoming_bytes` against `max_blossom_bytes`
    ///    (`PCA_BLOSSOM_MAX_BYTES`, default `2 GiB`, works identically on SQLite + PostgreSQL + `FROM scratch`).
    /// 2. Optional safe-Rust local disk ceiling (`PCA_DATA_DIR_MAX_BYTES`) over SQLite DB (+WAL/SHM)
    ///    and tile-cache directory regular files (`0` `unsafe`, `0` external binaries).
    pub async fn check_blossom_disk_headroom(
        &self,
        incoming_bytes: u64,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        let limits = self
            .blossom_storage_limits
            .read()
            .map(|g| g.clone())
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::BlossomQuotaExceeded,
                    "relay-server::blossom",
                    trace_id,
                )
            })?;

        let total_stored_i64 = self
            .pool
            .fetch_scalar_i64(
                "SELECT CAST(COALESCE(SUM(size_bytes), 0) AS BIGINT) FROM blossom_blobs",
                &[],
            )
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "relay-server::blossom",
                    trace_id,
                )
            })?;
        let total_stored = u64::try_from(total_stored_i64).map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomQuotaExceeded,
                "relay-server::blossom",
                trace_id,
            )
        })?;

        if storage_usage_trips_circuit_breaker(
            total_stored,
            incoming_bytes,
            limits.max_blossom_bytes,
            limits.circuit_breaker_pct,
        ) {
            return Err(DomainError::new(
                ErrorCode::BlossomQuotaExceeded,
                "relay-server::blossom",
                trace_id,
            )
            .with_detail("Blossom storage circuit-breaker threshold reached"));
        }

        if let Some(data_dir_max) = limits.data_dir_max_bytes {
            let measured = measure_local_data_bytes_safe(
                limits.sqlite_file_path.as_deref(),
                self.map_config.tile_cache_dir.as_deref(),
            );
            if storage_usage_trips_circuit_breaker(
                measured,
                incoming_bytes,
                data_dir_max,
                limits.circuit_breaker_pct,
            ) {
                return Err(DomainError::new(
                    ErrorCode::BlossomQuotaExceeded,
                    "relay-server::blossom",
                    trace_id,
                )
                .with_detail("Relay local data-dir disk circuit-breaker threshold reached"));
            }
        }

        Ok(())
    }

    /// Runs deterministic Blossom orphan garbage collection (`CR-FA-05`: two-phase read-first
    /// scan + short serialized `begin_write_tx()` with atomic re-check to prevent SQLite
    /// `SQLITE_BUSY` read->write upgrade failures and avoid long write-lock stalls):
    /// - Deletes unreferenced Class `B-1` blobs older than `7 days` (`604_800 s`)
    /// - Deletes unreferenced `QUARANTINED` Class `B-1` blobs older than `24 hours` (`86_400 s`)
    /// - NEVER touches Class `A` (permanent Classroom/Profile assets)
    /// - NEVER touches Class `B-2` (opaque E2EE homework governed strictly by `90d` `run_class_b2_hard_ttl_gc`)
    /// - Preserves any blob whose `sha256` appears in any active non-expired `nostr_events.content` /
    ///   `tags_json` or in `community_profile_config` (`avatar_image_url` / `banner_image_url`).
    pub async fn run_orphan_blob_gc(&self, trace_id: &str) -> Result<u64, DomainError> {
        let now = self.clock.now_unix();
        let quarantined_cutoff = now.saturating_sub(BLOSSOM_ORPHAN_QUARANTINED_GRACE_SECONDS);
        let b1_cutoff = now.saturating_sub(BLOSSOM_ORPHAN_B1_GRACE_SECONDS);
        let gc_err = || {
            DomainError::new(
                ErrorCode::BlossomQuotaExceeded,
                "relay-server::blossom_gc",
                trace_id,
            )
        };

        // Phase 1: Read-only candidate scan outside any write lock / write transaction
        let candidates = self
            .pool
            .fetch_all(
                "SELECT sha256 FROM blossom_blobs \
                 WHERE storage_class = 'B-1' \
                   AND ( \
                     (scan_status = 'QUARANTINED' AND created_at_unix <= ?1) \
                     OR (scan_status != 'QUARANTINED' AND created_at_unix <= ?2) \
                   )",
                &[BindParam::I64(quarantined_cutoff), BindParam::I64(b1_cutoff)],
            )
            .await
            .map_err(|_| gc_err())?;

        let mut confirmed_unreferenced: Vec<String> = Vec::new();
        for row in candidates {
            let sha = row.try_get_string("sha256").map_err(|_| gc_err())?;
            let norm_sha = sha.to_ascii_lowercase();
            if !is_canonical_lower_hex(&norm_sha, 64) {
                continue;
            }
            let like_pat = format!("%{norm_sha}%");

            let referenced_in_events = self
                .pool
                .fetch_optional(
                    "SELECT 1 FROM nostr_events \
                     WHERE (expiration_unix IS NULL OR expiration_unix > ?1) \
                       AND (LOWER(content) LIKE ?2 OR LOWER(tags_json) LIKE ?2) \
                     LIMIT 1",
                    &[BindParam::I64(now), BindParam::Text(&like_pat)],
                )
                .await
                .map_err(|_| gc_err())?
                .is_some();
            if referenced_in_events {
                continue;
            }

            let referenced_in_profile = self
                .pool
                .fetch_optional(
                    "SELECT 1 FROM community_profile_config \
                     WHERE LOWER(COALESCE(avatar_image_url, '')) LIKE ?1 \
                        OR LOWER(COALESCE(banner_image_url, '')) LIKE ?1 \
                     LIMIT 1",
                    &[BindParam::Text(&like_pat)],
                )
                .await
                .map_err(|_| gc_err())?
                .is_some();
            if referenced_in_profile {
                continue;
            }

            confirmed_unreferenced.push(sha);
        }

        if confirmed_unreferenced.is_empty() {
            return Ok(0);
        }

        // Phase 2: Short serialized `begin_write_tx()` with atomic re-check before DELETE
        let _write_guard = self.audit_log_write_lock.lock().await;
        let mut tx = self.pool.begin_write_tx().await.map_err(|_| gc_err())?;
        let mut deleted_count: u64 = 0;

        for sha in &confirmed_unreferenced {
            let norm_sha = sha.to_ascii_lowercase();
            let like_pat = format!("%{norm_sha}%");
            let referenced_in_events = tx
                .fetch_optional(
                    "SELECT 1 FROM nostr_events \
                     WHERE (expiration_unix IS NULL OR expiration_unix > ?1) \
                       AND (LOWER(content) LIKE ?2 OR LOWER(tags_json) LIKE ?2) \
                     LIMIT 1",
                    &[BindParam::I64(now), BindParam::Text(&like_pat)],
                )
                .await
                .map_err(|_| gc_err())?
                .is_some();
            if referenced_in_events {
                continue;
            }

            let referenced_in_profile = tx
                .fetch_optional(
                    "SELECT 1 FROM community_profile_config \
                     WHERE LOWER(COALESCE(avatar_image_url, '')) LIKE ?1 \
                        OR LOWER(COALESCE(banner_image_url, '')) LIKE ?1 \
                     LIMIT 1",
                    &[BindParam::Text(&like_pat)],
                )
                .await
                .map_err(|_| gc_err())?
                .is_some();
            if referenced_in_profile {
                continue;
            }

            let affected = tx
                .execute(
                    "DELETE FROM blossom_blobs \
                     WHERE sha256 = ?1 \
                       AND storage_class = 'B-1' \
                       AND ( \
                         (scan_status = 'QUARANTINED' AND created_at_unix <= ?2) \
                         OR (scan_status != 'QUARANTINED' AND created_at_unix <= ?3) \
                       )",
                    &[
                        BindParam::Text(sha),
                        BindParam::I64(quarantined_cutoff),
                        BindParam::I64(b1_cutoff),
                    ],
                )
                .await
                .map_err(|_| gc_err())?;
            deleted_count = deleted_count.saturating_add(affected);
        }

        tx.commit().await.map_err(|_| gc_err())?;
        drop(_write_guard);
        Ok(deleted_count)
    }

    /// Runs deterministic server-side `90d` Class B-2 Hard-TTL GC inside a single atomic
    /// transaction (`CR-P4S1-01`, `SEC-P3-01`, `0` swallowed SQL errors!).
    pub async fn run_class_b2_hard_ttl_gc(&self, trace_id: &str) -> Result<u64, DomainError> {
        let now = self.clock.now_unix();
        let rows = self
            .pool
            .fetch_all(
                "SELECT sha256, created_at_unix FROM blossom_blobs WHERE storage_class = 'B-2'",
                &[],
            )
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::BlossomQuotaExceeded,
                    "relay-server::blossom_gc",
                    trace_id,
                )
            })?;

        let mut expired_shas = Vec::new();
        for row in rows {
            let sha = row.try_get_string("sha256").map_err(|_| {
                DomainError::new(
                    ErrorCode::BlossomQuotaExceeded,
                    "relay-server::blossom_gc",
                    trace_id,
                )
            })?;
            let created_at = row.try_get_i64("created_at_unix").map_err(|_| {
                DomainError::new(
                    ErrorCode::BlossomQuotaExceeded,
                    "relay-server::blossom_gc",
                    trace_id,
                )
            })?;
            if is_class_b2_hard_ttl_expired(created_at, now) {
                expired_shas.push(sha);
            }
        }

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
            tx.execute(
                "DELETE FROM blossom_blobs WHERE sha256 = ?1",
                &[BindParam::Text(sha)],
            )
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
    /// a tombstone inside ONE transaction (`CR-P4S1-01`, `BUD-09`, `0` swallowed errors!).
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

        tx.execute(
            "INSERT INTO blossom_denylist (sha256, reason_code, added_at_unix) \
             VALUES (?1, ?2, ?3) \
             ON CONFLICT (sha256) DO NOTHING",
            &[
                BindParam::Text(&norm_sha),
                BindParam::Text(reason_code),
                BindParam::I64(now),
            ],
        )
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::BlossomHashDenylisted,
                "relay-server::blossom",
                trace_id,
            )
        })?;
        tx.execute(
            "DELETE FROM blossom_blobs WHERE lower(sha256) = ?1",
            &[BindParam::Text(&norm_sha)],
        )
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

        let existing = tx
            .fetch_optional(
                "SELECT storage_class, mime, uploader_pubkey, scan_status, created_at_unix \
                 FROM blossom_blobs WHERE sha256 = ?1 LIMIT 1",
                &[BindParam::Text(&orig_sha)],
            )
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
        let decode_err = |_| {
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "relay-server::blossom_pdf_promote",
                trace_id,
            )
        };
        let storage_class = row.try_get_string("storage_class").map_err(decode_err)?;
        let mime = row.try_get_string("mime").map_err(decode_err)?;
        let scan_status = row.try_get_string("scan_status").map_err(decode_err)?;
        if mime != "application/pdf" || scan_status != "QUARANTINED" || storage_class == "B-2" {
            return Err(DomainError::new(
                ErrorCode::BlossomMimeRejected,
                "relay-server::blossom_pdf_promote",
                trace_id,
            ));
        }

        // Reject promotion if either the original or sanitized hash is in `blossom_denylist`
        // OR `backup_tombstone_ledger` (`NEG-11`, `SEC-P4S2-02`, `CR-P4S2-01`)!
        let denied = tx
            .fetch_optional_scalar_i32(
                "SELECT 1 FROM blossom_denylist WHERE lower(sha256) IN (?1, ?2) LIMIT 1",
                &[BindParam::Text(&orig_sha), BindParam::Text(&new_sha)],
            )
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "relay-server::blossom_pdf_promote",
                    trace_id,
                )
            })?;
        let tombstoned = tx
            .fetch_optional_scalar_i32(
                "SELECT 1 FROM backup_tombstone_ledger \
                 WHERE artifact_type = 'blob' AND lower(artifact_id) IN (?1, ?2) LIMIT 1",
                &[BindParam::Text(&orig_sha), BindParam::Text(&new_sha)],
            )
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

        let uploader_pubkey = row
            .try_get_opt_string("uploader_pubkey")
            .map_err(decode_err)?;
        let created_at_unix = row.try_get_i64("created_at_unix").map_err(decode_err)?;

        tx.execute(
            "DELETE FROM blossom_blobs WHERE sha256 = ?1",
            &[BindParam::Text(&orig_sha)],
        )
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayUnreachable,
                "relay-server::blossom_pdf_promote",
                trace_id,
            )
        })?;

        tx.execute(
            "INSERT INTO blossom_blobs \
             (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
             VALUES (?1, ?2, 'application/pdf', ?3, ?4, NULL, 'CLEAN', ?5, ?6)",
            &[
                BindParam::Text(&new_sha),
                BindParam::Text(&storage_class),
                BindParam::I64(new_size),
                BindParam::OptText(uploader_pubkey.as_deref()),
                BindParam::I64(created_at_unix),
                BindParam::Bytes(sanitized_pdf_bytes),
            ],
        )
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

/// Constructs the Axum router serving `NIP-11`, health checks, live `NIP-42` WebSocket,
/// Handle & Discovery endpoints (`PUT /api/v1/handles/{slot}`, `GET /.well-known/nostr.json`,
/// Mode A `GET /.well-known/lnurlp/{handle}`), and Embedded Blossom (`MEDIA_PDF_MAX_BYTES` body limit).
pub fn build_router(state: Arc<RelayAppState>) -> Router {
    let upload_route = put(blossom_upload_handler)
        .layer(DefaultBodyLimit::max(MEDIA_PDF_MAX_BYTES as usize));
    let handle_put_route =
        put(handle_put_handler).layer(DefaultBodyLimit::max(HANDLE_PUT_MAX_BODY_BYTES));
    let pos_display_create_route =
        post(pos_display_create_handler).layer(DefaultBodyLimit::max(POS_DISPLAY_MAX_BODY_BYTES));
    let pos_display_item_route = get(pos_display_get_handler)
        .delete(pos_display_delete_handler)
        .layer(DefaultBodyLimit::max(POS_DISPLAY_MAX_BODY_BYTES));
    let pos_display_settle_route =
        post(pos_display_settle_handler).layer(DefaultBodyLimit::max(POS_DISPLAY_MAX_BODY_BYTES));
    let admission_redeem_route =
        post(admission_redeem_handler).layer(DefaultBodyLimit::max(ADMISSION_MAX_BODY_BYTES));
    let admission_invites_route = post(admission_create_invite_handler)
        .layer(DefaultBodyLimit::max(ADMISSION_MAX_BODY_BYTES));
    let admission_physical_qr_route = post(admission_physical_qr_invite_handler)
        .layer(DefaultBodyLimit::max(PHYSICAL_QR_MAX_BODY_BYTES));
    let admission_revoke_route = delete(admission_revoke_invite_handler);
    let storefront_me_route = put(crate::map_merchants::put_my_storefront_handler)
        .delete(crate::map_merchants::delete_my_storefront_handler)
        .layer(DefaultBodyLimit::max(
            crate::map_merchants::MAP_STOREFRONT_MAX_BODY_BYTES,
        ));
    let merchant_claims_route = post(crate::map_merchants::post_merchant_claim_handler)
        .layer(DefaultBodyLimit::max(
            crate::map_merchants::MERCHANT_CLAIM_MAX_BODY_BYTES,
        ));
    let merchant_claims_me_route = get(crate::map_merchants::get_my_merchant_claim_handler)
        .delete(crate::map_merchants::delete_my_merchant_claim_handler);
    let townsquare_report_signal_route = post(townsquare_report_signal_post_handler)
        .layer(DefaultBodyLimit::max(TOWNSQUARE_REPORT_SIGNAL_MAX_BODY_BYTES));
    let router = Router::new()
        .route("/", get(root_nip11_or_ws))
        .route("/ws", get(ws_upgrade_handler))
        .route("/health/live", get(health_live))
        .route("/health/ready", get(health_ready))
        .route("/healthz", get(health_live))
        .route("/readyz", get(health_ready))
        .route(
            "/tiles/{z}/{x}/{y_png}",
            get(crate::map_tiles::tile_get_handler).head(crate::map_tiles::tile_head_handler),
        )
        .route("/.well-known/nostr.json", get(well_known_nostr_json_handler))
        .route(
            "/.well-known/lnurlp/{handle}",
            get(well_known_lnurlp_handler),
        )
        .route("/api/v1/admission/redeem", admission_redeem_route)
        .route("/api/v1/admission/invites", admission_invites_route)
        .route(
            "/api/v1/admission/physical-qr-invite",
            admission_physical_qr_route,
        )
        .route(
            "/api/v1/admission/invites/{code_sha256}",
            admission_revoke_route,
        )
        .route("/api/v1/handles/{slot}", handle_put_route)
        .route("/api/v1/member/me", get(member_me_handler))
        .route(
            "/api/v1/map/merchants",
            get(crate::map_merchants::get_map_merchants_handler),
        )
        .route("/api/v1/merchants/me/storefront", storefront_me_route)
        .route("/api/v1/merchants/claims", merchant_claims_route)
        .route("/api/v1/merchants/claims/me", merchant_claims_me_route)
        .route(
            "/api/v1/townsquare/report-signal",
            townsquare_report_signal_route,
        )
        .route("/api/v1/pos-display/sessions", pos_display_create_route)
        .route(
            "/api/v1/pos-display/sessions/{token}",
            pos_display_item_route,
        )
        .route(
            "/api/v1/pos-display/sessions/{token}/settle",
            pos_display_settle_route,
        )
        .route("/blossom/upload", upload_route)
        .route(
            "/blossom/{sha256}",
            get(blossom_get_handler).delete(blossom_delete_handler),
        );
    mount_admin_routes(router).with_state(state)
}

/// Dedicated loopback/private-interface-only Axum router serving strictly `GET /metrics`
/// in zero-PII Prometheus exposition format (`PHASE_5_EXECUTION_PLAN.md` §2.3).
/// NEVER mounted on the primary public router (`build_router`).
pub fn build_metrics_router(state: Arc<RelayAppState>) -> Router {
    Router::new()
        .route("/metrics", get(metrics_handler))
        .with_state(state)
}

async fn root_nip11_or_ws(
    State(state): State<Arc<RelayAppState>>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    if let Ok(upgrade) = ws {
        return accept_ws_upgrade(upgrade, state);
    }
    let mut nip11 = state.nip11.clone();
    let profile = state.effective_community_profile_snapshot();

    // Update strictly 7-field `directory_card` in place without breaking `deny_unknown_fields` (`ADR-0006` §15.2)
    nip11.circular_economy_profile.directory_card.name = profile.display_name.clone();
    let fallback_welcome = state
        .nip11
        .circular_economy_profile
        .directory_card
        .welcome_summary
        .as_str();
    nip11
        .circular_economy_profile
        .directory_card
        .welcome_summary = profile.directory_card_welcome_summary(fallback_welcome);
    let mut langs = vec![profile.default_language.clone()];
    for existing in &state
        .nip11
        .circular_economy_profile
        .directory_card
        .supported_languages
    {
        if !langs
            .iter()
            .any(|l| l.eq_ignore_ascii_case(existing.as_str()))
            && langs.len() < 12
        {
            langs.push(existing.clone());
        }
    }
    nip11
        .circular_economy_profile
        .directory_card
        .supported_languages = langs;
    if (3..=4).contains(&profile.default_currency.len())
        && profile
            .default_currency
            .bytes()
            .all(|b| b.is_ascii_uppercase())
    {
        nip11.circular_economy_profile.directory_card.local_currency =
            profile.default_currency.clone();
    }

    if let Ok((approx_member_count, verified_merchant_count)) =
        state.pool.fetch_live_directory_counts().await
    {
        nip11
            .circular_economy_profile
            .directory_card
            .approx_member_count = approx_member_count;
        nip11
            .circular_economy_profile
            .directory_card
            .verified_merchant_count = verified_merchant_count;
    }

    // Emit additive live top-level NIP-11 fields (`ADR-0006` §15.2) while preserving strict
    // `CircularEconomyProfileV1` and `DirectoryCard7Fields` `deny_unknown_fields` compatibility!
    let mut doc_val = serde_json::to_value(&nip11).unwrap_or_else(|_| serde_json::json!({}));
    if let Some(obj) = doc_val.as_object_mut() {
        obj.insert(
            "name".to_string(),
            Value::String(profile.display_name.clone()),
        );
        obj.insert(
            "description".to_string(),
            Value::String(profile.description.clone()),
        );
        obj.insert("contact".to_string(), Value::String(profile.contact.clone()));
        obj.insert(
            "welcome_message".to_string(),
            Value::String(profile.welcome_message.clone()),
        );
        obj.insert(
            "default_language".to_string(),
            Value::String(profile.default_language.clone()),
        );
        obj.insert(
            "default_currency".to_string(),
            Value::String(profile.default_currency.clone()),
        );
        obj.insert(
            "market_categories".to_string(),
            serde_json::to_value(&profile.market_categories).unwrap_or_else(|_| Value::Array(vec![])),
        );
        obj.insert(
            "avatar_image_url".to_string(),
            profile
                .avatar_image_url
                .clone()
                .map_or(Value::Null, Value::String),
        );
        obj.insert(
            "banner_image_url".to_string(),
            profile
                .banner_image_url
                .clone()
                .map_or(Value::Null, Value::String),
        );
        obj.insert(
            "tourist_can_post_general".to_string(),
            Value::Bool(profile.tourist_can_post_general),
        );
    }

    let body = serde_json::to_string(&doc_val).unwrap_or_else(|_| "{}".to_string());
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/nostr+json"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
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
        state
            .metrics
            .record_error("relay-server::ws_transport", ErrorCode::RelayRateLimited);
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
    let db_ok = state.pool.fetch_scalar_i32("SELECT 1", &[]).await.is_ok();
    let boot_ok = validate_relay_boot_preflight(&state.config.boot, "readyz").is_ok();
    let redaction_halt = state.redaction_gate.is_redaction_halt_tripped();
    let blossom_ok = if db_ok {
        state
            .pool
            .fetch_optional_scalar_i32("SELECT 1 FROM blossom_blobs LIMIT 1", &[])
            .await
            .is_ok()
    } else {
        false
    };
    let flags_active_count = state.feature_flags.active_count();
    let db_backend = state.pool.backend_name();

    if db_ok && boot_ok && !redaction_halt && blossom_ok {
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ready",
                "redaction_halt": false,
                "flags_active_count": flags_active_count,
                "db_backend": db_backend,
            })),
        )
    } else {
        let code = if redaction_halt {
            ErrorCode::TelemetryRedactionBreach
        } else if !boot_ok {
            ErrorCode::RelayFailClosedMisconfigured
        } else {
            ErrorCode::RelayUnreachable
        };
        state.metrics.record_error("relay-server::health", code);
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "not_ready",
                "redaction_halt": redaction_halt,
                "flags_active_count": flags_active_count,
                "db_backend": db_backend,
            })),
        )
    }
}

async fn metrics_handler(State(state): State<Arc<RelayAppState>>) -> Response {
    let body = state.render_prometheus_metrics();
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        body,
    )
        .into_response()
}

/// Authenticated WebSocket peer classification (`SEC-P4S5-01`: strict config-only Mode A publisher isolation).
#[derive(Clone, Copy, PartialEq, Eq)]
enum WsPeerKind {
    AdmittedMember,
    ModeAZapPublisher,
}

/// RAII cleanup guard ensuring socket counters and active subscriptions NEVER leak on panic/abort (`SEC-P4S1-13`, `SEC-P4S1-FU2`).
struct WsConnectionGuard {
    state: Arc<RelayAppState>,
    conn_id: u64,
    unauth_guard: UnauthSlotGuard,
    authed_pubkey: Option<String>,
    peer_kind: Option<WsPeerKind>,
}

impl WsConnectionGuard {
    fn new(state: Arc<RelayAppState>, conn_id: u64, unauth_guard: UnauthSlotGuard) -> Self {
        state.metrics.inc_ws_active_connections();
        Self {
            state,
            conn_id,
            unauth_guard,
            authed_pubkey: None,
            peer_kind: None,
        }
    }

    fn promote_to_authed(&mut self, pubkey: String, peer_kind: WsPeerKind) {
        self.unauth_guard.release_now();
        self.authed_pubkey = Some(pubkey);
        self.peer_kind = Some(peer_kind);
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
        self.state.metrics.dec_ws_active_connections();
    }
}

struct ParsedReqFilter {
    requested_scopes: Vec<String>,
    requested_d_tags: Vec<String>,
    kinds: Option<Vec<u16>>,
    authors: Option<Vec<String>>,
    ids: Option<Vec<String>>,
    since: Option<i64>,
    until: Option<i64>,
    limit: usize,
}

impl ParsedReqFilter {
    fn matches_event(
        &self,
        ev: &NostrEventEnvelope,
        effective_channel_scope: Option<&str>,
    ) -> bool {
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
            let mut ev_scopes = extract_event_channel_scopes(ev);
            if let Some(eff) = effective_channel_scope {
                let norm = eff.trim_start_matches('#');
                if !norm.is_empty() && !ev_scopes.contains(&norm) {
                    ev_scopes.push(norm);
                }
            }
            if !self
                .requested_scopes
                .iter()
                .any(|sc| ev_scopes.contains(&sc.trim_start_matches('#')))
            {
                return false;
            }
        }
        if !self.requested_d_tags.is_empty() {
            let ev_d_tags = ev.tag_values("d");
            if !self
                .requested_d_tags
                .iter()
                .any(|d| ev_d_tags.contains(&d.as_str()))
            {
                return false;
            }
        }
        true
    }
}

/// Strictly parses `REQ` filter objects (`CR-P4S1-04`, `SEC-P4S1-13` #3, `SEC-FT2-02`):
/// - Rejects empty filter arrays, non-object filters, non-array/empty/non-`u16` `"kinds"`, and
///   malformed `#h`/`#d`/`#cohort` arrays fail-closed (`RelayChannelAclDenied`).
/// - Uniformly enforces `MAX_REQ_FILTER_ITEMS` (`256`) across `kinds`, `authors`, `ids`, `#h`,
///   `#d`, and `#cohort` (`RelayRateLimited`).
/// - Routes `#d` into `requested_d_tags` ONLY when EVERY filter object supplies explicit non-empty
///   `"kinds"` completely disjoint from NIP-29 governance kinds `39000..=39003`; otherwise routes
///   every `#d` value into `requested_scopes` so NIP-29 channel ACLs remain 100% fail-closed!
fn parse_req_filters(filters: &[Value]) -> Result<ParsedReqFilter, ErrorCode> {
    if filters.is_empty() {
        return Err(ErrorCode::RelayChannelAclDenied);
    }

    let mut requested_scopes = Vec::new();
    let mut requested_d_tags = Vec::new();
    let mut raw_d_tags = Vec::new();
    let mut kinds_acc: Option<Vec<u16>> = None;
    let mut authors_acc: Option<Vec<String>> = None;
    let mut ids_acc: Option<Vec<String>> = None;
    let mut since_acc: Option<i64> = None;
    let mut until_acc: Option<i64> = None;
    let mut limit = DEFAULT_REQ_LIMIT;

    let mut all_filters_explicit_kinds = true;
    let mut kinds_items_seen: usize = 0;

    // Pass 1: validate every filter object & parse `"kinds"` fail-closed across ALL filters first.
    for filt in filters {
        let Some(obj) = filt.as_object() else {
            return Err(ErrorCode::RelayChannelAclDenied);
        };
        match obj.get("kinds") {
            Some(val) => {
                let Some(arr) = val.as_array() else {
                    return Err(ErrorCode::RelayChannelAclDenied);
                };
                if arr.is_empty() {
                    return Err(ErrorCode::RelayChannelAclDenied);
                }
                let vec = kinds_acc.get_or_insert_with(Vec::new);
                for k in arr {
                    let Some(n) = k.as_u64().and_then(|u| u16::try_from(u).ok()) else {
                        return Err(ErrorCode::RelayChannelAclDenied);
                    };
                    kinds_items_seen += 1;
                    if kinds_items_seen > MAX_REQ_FILTER_ITEMS {
                        return Err(ErrorCode::RelayRateLimited);
                    }
                    if !vec.contains(&n) {
                        vec.push(n);
                    }
                }
            }
            None => {
                all_filters_explicit_kinds = false;
            }
        }
    }

    let mut h_items_seen: usize = 0;
    let mut d_items_seen: usize = 0;
    let mut cohort_items_seen: usize = 0;

    // Pass 2: parse `#h`, `#cohort`, `#d`, `authors`, `ids`, `since`, `until`, `limit`.
    for filt in filters {
        let Some(obj) = filt.as_object() else {
            return Err(ErrorCode::RelayChannelAclDenied);
        };
        for key in ["#h", "#cohort"] {
            if let Some(val) = obj.get(key) {
                let Some(arr) = val.as_array() else {
                    return Err(ErrorCode::RelayChannelAclDenied);
                };
                if arr.is_empty() {
                    return Err(ErrorCode::RelayChannelAclDenied);
                }
                let counter = if key == "#h" {
                    &mut h_items_seen
                } else {
                    &mut cohort_items_seen
                };
                for item in arr {
                    let Some(raw) = item.as_str() else {
                        return Err(ErrorCode::RelayChannelAclDenied);
                    };
                    let norm = raw.trim_start_matches('#').to_string();
                    if norm.is_empty() {
                        return Err(ErrorCode::RelayChannelAclDenied);
                    }
                    *counter += 1;
                    if *counter > MAX_REQ_FILTER_ITEMS {
                        return Err(ErrorCode::RelayRateLimited);
                    }
                    if !requested_scopes.contains(&norm) {
                        requested_scopes.push(norm);
                    }
                }
            }
        }
        if let Some(val) = obj.get("#d") {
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
                if raw.trim_start_matches('#').is_empty() {
                    return Err(ErrorCode::RelayChannelAclDenied);
                }
                d_items_seen += 1;
                if d_items_seen > MAX_REQ_FILTER_ITEMS {
                    return Err(ErrorCode::RelayRateLimited);
                }
                if !raw_d_tags.iter().any(|existing| existing == raw) {
                    raw_d_tags.push(raw.to_string());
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

    let route_d_to_addressable_slug = all_filters_explicit_kinds
        && kinds_acc
            .as_ref()
            .is_some_and(|ks| !ks.is_empty() && !ks.iter().any(|k| (39000..=39003).contains(k)));
    if route_d_to_addressable_slug {
        requested_d_tags = raw_d_tags;
    } else {
        for raw in raw_d_tags {
            let norm = raw.trim_start_matches('#').to_string();
            if !requested_scopes.contains(&norm) {
                requested_scopes.push(norm);
            }
        }
    }

    Ok(ParsedReqFilter {
        requested_scopes,
        requested_d_tags,
        kinds: kinds_acc,
        authors: authors_acc,
        ids: ids_acc,
        since: since_acc,
        until: until_acc,
        limit,
    })
}

/// Dual-engine dynamic NIP-01 `REQ` backfill query (`ARCH-P5S2-001` §2.3 E):
/// `sqlx::QueryBuilder<'_, Sqlite>` emits `?` natively and `QueryBuilder<'_, Postgres>` emits
/// `$1, $2, ...` natively; `kinds` are bound strictly as `i32` (`INT4` on PostgreSQL).
async fn fetch_req_candidate_events(
    pool: &RelayDbPool,
    now: i64,
    filter: &ParsedReqFilter,
) -> Result<Vec<RelayRow>, sqlx::Error> {
    match pool {
        RelayDbPool::Sqlite(sqlite_pool) => {
            let mut qb: QueryBuilder<'_, Sqlite> = QueryBuilder::new(
                "SELECT id, pubkey, created_at, kind, tags_json, content, sig, channel_scope \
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
                        sep.push_bind(i32::from(k));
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
            let rows = qb.build().fetch_all(sqlite_pool).await?;
            Ok(rows.into_iter().map(RelayRow::Sqlite).collect())
        }
        RelayDbPool::Postgres(pg_pool) => {
            let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
                "SELECT id, pubkey, created_at, kind, tags_json, content, sig, channel_scope \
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
                        sep.push_bind(i32::from(k));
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
            let rows = qb.build().fetch_all(pg_pool).await?;
            Ok(rows.into_iter().map(RelayRow::Postgres).collect())
        }
    }
}

async fn handle_ws_connection(
    socket: WebSocket,
    state: Arc<RelayAppState>,
    unauth_guard: UnauthSlotGuard,
) {
    let conn_id = state.next_conn_id.fetch_add(1, Ordering::SeqCst);
    let mut conn_guard = WsConnectionGuard::new(state.clone(), conn_id, unauth_guard);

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
                state.metrics.record_error(
                    "relay-server::ws_transport",
                    ErrorCode::RelayAuthChallengeFailed,
                );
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
                    state.metrics.record_error(
                        "relay-server::ws_transport",
                        ErrorCode::RelayAuthChallengeFailed,
                    );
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
                state
                    .metrics
                    .record_error("relay-server::ws_transport", ErrorCode::RelayRateLimited);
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
                    state
                        .metrics
                        .record_error("relay-server::ws_transport", err.code);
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

                // Dedicated config-only Mode A Zap Publisher auth branch (`SEC-P4S5-01`: NEVER in community_members!)
                let is_mode_a_publisher = state.config.lnurl_profile.as_ref().is_some_and(|lp| {
                    lp.mode == CommunityLnurlMode::SelfHostedCommunityLnurl
                        && lp.zap_receipt_publisher_pubkey.as_deref()
                            == Some(auth_ev.pubkey.as_str())
                });

                let peer_kind = if is_mode_a_publisher {
                    WsPeerKind::ModeAZapPublisher
                } else if state.subscriptions.get_member_acl(&auth_ev.pubkey).is_some() {
                    WsPeerKind::AdmittedMember
                } else {
                    state.metrics.record_error(
                        "relay-server::ws_transport",
                        ErrorCode::RelayMembershipDenied,
                    );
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
                };

                // CGNAT-safe per-pubkey socket cap (`<= 5` per pubkey)
                if conn_guard.authed_pubkey.is_none()
                    && !state.try_acquire_pubkey_socket(&auth_ev.pubkey)
                {
                    state
                        .metrics
                        .record_error("relay-server::ws_transport", ErrorCode::RelayRateLimited);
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
                conn_guard.promote_to_authed(auth_ev.pubkey.clone(), peer_kind);
                let _ = tx.try_send(serde_json::json!(["OK", auth_ev.id, true, ""]).to_string());
            }
            "REQ" => {
                let Some(sub_id) = parsed.get(1).and_then(Value::as_str) else {
                    continue;
                };
                let Some(ref pubkey) = conn_guard.authed_pubkey else {
                    state.metrics.record_error(
                        "relay-server::ws_transport",
                        ErrorCode::RelayAuthChallengeFailed,
                    );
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

                // SEC-P4S5-01: Mode A Zap Publisher is write-only for kind:9735; hard-reject 100% of REQ frames!
                if conn_guard.peer_kind == Some(WsPeerKind::ModeAZapPublisher) {
                    state.metrics.record_error(
                        "relay-server::ws_transport",
                        ErrorCode::RelayChannelAclDenied,
                    );
                    let _ = tx.try_send(
                        serde_json::json!([
                            "CLOSED",
                            sub_id,
                            format!("restricted: {}", ErrorCode::RelayChannelAclDenied.as_str())
                        ])
                        .to_string(),
                    );
                    continue;
                }

                let filter = match parse_req_filters(&parsed[2..]) {
                    Ok(f) => f,
                    Err(code) => {
                        state
                            .metrics
                            .record_error("relay-server::ws_transport", code);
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
                        state
                            .metrics
                            .record_error("relay-server::ws_transport", err.code);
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

                // Query newest non-expired events with dual-engine SQL WHERE pushdown (`ARCH-P5S2-001` §2.3 E)
                // and fail-closed DB error handling (`CR-P4S1-04`).
                let now = state.clock.now_unix();
                let db_rows = fetch_req_candidate_events(&state.pool, now, &filter).await;

                let Ok(rows) = db_rows else {
                    state
                        .metrics
                        .record_error("relay-server::ws_transport", ErrorCode::RelayUnreachable);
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

                let mut matched: Vec<(NostrEventEnvelope, Option<String>)> = Vec::new();
                for row in rows {
                    if matched.len() >= filter.limit {
                        break;
                    }
                    let Ok(tags_json) = row.try_get_string("tags_json") else {
                        continue;
                    };
                    let Ok(tags) = serde_json::from_str::<Vec<Vec<String>>>(&tags_json) else {
                        continue;
                    };
                    let Ok(kind_i32) = row.try_get_i32("kind") else {
                        continue;
                    };
                    let Ok(kind) = u16::try_from(kind_i32) else {
                        continue;
                    };
                    let Ok(channel_scope) = row.try_get_opt_string("channel_scope") else {
                        continue;
                    };
                    let (Ok(id), Ok(ev_pubkey), Ok(created_at), Ok(content), Ok(sig)) = (
                        row.try_get_string("id"),
                        row.try_get_string("pubkey"),
                        row.try_get_i64("created_at"),
                        row.try_get_string("content"),
                        row.try_get_string("sig"),
                    ) else {
                        continue;
                    };
                    let ev = NostrEventEnvelope {
                        id,
                        pubkey: ev_pubkey,
                        created_at,
                        kind,
                        tags,
                        content,
                        sig,
                    };
                    let is_group_meta_30078 = is_community_group_meta_30078_event(&ev);
                    if is_group_meta_30078
                        && !state.can_read_community_group_meta_30078(&ev, pubkey, &roles)
                    {
                        continue;
                    }
                    let lesson_acls = state.resolve_classroom_lesson_course_acls(&ev);
                    if !can_read_classroom_event_at(
                        &ev,
                        pubkey,
                        &roles,
                        &policy,
                        lesson_acls.as_deref(),
                        now,
                    ) {
                        continue;
                    }
                    if !is_group_meta_30078 {
                        if let Some(ref sc) = channel_scope {
                            if !can_read_channel(sc, &roles, &policy) {
                                continue;
                            }
                        }
                    }
                    if !filter.matches_event(&ev, channel_scope.as_deref()) {
                        continue;
                    }
                    let send_scope = if is_group_meta_30078 {
                        // Active groups also re-verify live `can_read_channel` under the registry lock;
                        // archived groups remain strictly gated by `can_read_community_group_meta_30078`.
                        channel_scope
                            .as_ref()
                            .filter(|sc| !state.is_community_group_archived(sc))
                            .cloned()
                    } else {
                        channel_scope
                    };
                    matched.push((ev, send_scope));
                }

                // Emit chronologically while verifying `sub_gen` is STILL alive under unified lock (`SEC-P4S1-05`, `SEC-P4S5-01`)!
                matched.reverse();
                let mut still_alive = true;
                for (ev, eff_scope) in &matched {
                    // SEC-D-04: Re-check live roles for `kijiji/group/...` metadata before emission.
                    if is_community_group_meta_30078_event(ev) {
                        let still_allowed = state
                            .subscriptions
                            .get_member_acl(pubkey)
                            .is_some_and(|(live_roles, _)| {
                                state.can_read_community_group_meta_30078(ev, pubkey, &live_roles)
                            });
                        if !still_allowed {
                            continue;
                        }
                    }
                    // FA1 / FB1 / SEC-FB-03: Resolve live Classroom course ACLs & dynamic `ClockPort`
                    // status visibility and enforce atomically inside `send_backfill_frame_if_alive_with_classroom_acl`.
                    let emit_now = state.clock.now_unix();
                    let live_lesson_acls = state.resolve_classroom_lesson_course_acls(ev);
                    if matches!(ev.kind, KIND_CLASSROOM_SYLLABUS | KIND_CLASSROOM_LESSON) {
                        let still_allowed = state.subscriptions.get_member_acl(pubkey).is_some_and(
                            |(live_roles, live_policy)| {
                                can_read_classroom_event_at(
                                    ev,
                                    pubkey,
                                    &live_roles,
                                    &live_policy,
                                    live_lesson_acls.as_deref(),
                                    emit_now,
                                )
                            },
                        );
                        if !still_allowed {
                            continue;
                        }
                    }
                    let frame = serde_json::json!(["EVENT", sub_id, ev]).to_string();
                    if !state
                        .subscriptions
                        .send_backfill_frame_if_alive_with_classroom_acl(
                            &state.config.community_slug,
                            pubkey,
                            conn_id,
                            sub_id,
                            sub_gen,
                            Some(ev),
                            eff_scope.as_deref(),
                            live_lesson_acls.as_deref(),
                            emit_now,
                            frame,
                        )
                    {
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
                    state.metrics.record_error(
                        "relay-server::ws_transport",
                        ErrorCode::RelayAuthChallengeFailed,
                    );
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

                let now = state.clock.now_unix();
                if !state.try_consume_event_quota(authed_pk, now) {
                    state
                        .metrics
                        .record_error("relay-server::ws_transport", ErrorCode::RelayRateLimited);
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

                // SEC-P4S5-01: Dedicated Mode A Zap Publisher may submit ONLY kind:9735
                let peer_kind = conn_guard.peer_kind.unwrap_or(WsPeerKind::AdmittedMember);
                if peer_kind == WsPeerKind::ModeAZapPublisher && ev.kind != KIND_ZAP_RECEIPT {
                    state.metrics.record_error(
                        "relay-server::ws_transport",
                        ErrorCode::RelayKindUnsupported,
                    );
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

                // 7-Point Cryptographic kind:9735 NIP-57 Zap Receipt Verifier (`SEC-P4S5-01`, `SEC-P4S5-02`)
                if ev.kind == KIND_ZAP_RECEIPT {
                    handle_zap_receipt_9735(&state, &ev, authed_pk, peer_kind, now, &tx).await;
                    continue;
                }

                let Some((roles, policy)) = state.subscriptions.get_member_acl(authed_pk) else {
                    state.metrics.record_error(
                        "relay-server::ws_transport",
                        ErrorCode::RelayMembershipDenied,
                    );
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

                // Reject ephemeral auth kinds from event persistence
                if matches!(ev.kind, 22242 | 27235) {
                    state.metrics.record_error(
                        "relay-server::ws_transport",
                        ErrorCode::RelayKindUnsupported,
                    );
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

                // SEC-FB-03 (`ADR-0006` §17.2 #2): Hard-reject raw WS `kind:5` targeting Classroom
                // coordinates (`30004:`/`30023:` `a`-tags or `"30004"`/`"30023"` `k`-tags). Classroom
                // deletions MUST flow exclusively through the audited Admin API / Phone Signing path.
                if ev.kind == KIND_NIP09_DELETION {
                    let targets_classroom = ev.tags.iter().any(|t| {
                        (t.first().map(String::as_str) == Some("a")
                            && t.get(1).is_some_and(|v| {
                                let trimmed = v.trim();
                                trimmed.starts_with("30004:") || trimmed.starts_with("30023:")
                            }))
                            || (t.first().map(String::as_str) == Some("k")
                                && t.get(1).is_some_and(|v| {
                                    let trimmed = v.trim();
                                    trimmed == "30004" || trimmed == "30023"
                                }))
                    });
                    if targets_classroom {
                        state.metrics.record_error(
                            "relay-server::ws_transport",
                            ErrorCode::RelayChannelAclDenied,
                        );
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
                }

                // SEC-P4S1-04 & CR-P4S1-07: `kind:1059` (NIP-59 gift wrap) MUST use ephemeral outer key
                // (`ev.pubkey != authed_pk`) and carry exactly ONE `p`-tag pointing to an admitted member!
                if ev.kind == KIND_NIP59_GIFT_WRAP {
                    let p_tags = ev.tag_values("p");
                    let target_admitted = p_tags.len() == 1
                        && state.subscriptions.get_member_acl(p_tags[0]).is_some();
                    if ev.pubkey == *authed_pk || !target_admitted {
                        state.metrics.record_error(
                            "relay-server::ws_transport",
                            ErrorCode::RelayChannelAclDenied,
                        );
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
                    state.metrics.record_error(
                        "relay-server::ws_transport",
                        ErrorCode::RelayAuthChallengeFailed,
                    );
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
                .and_then(|()| check_community_event_write(&ev, &roles, &policy, "ws-event-write"))
                .and_then(|()| enforce_zero_gps_on_event(&ev, "ws-event-gps"))
                .and_then(|()| parse_nip40_expiration(&ev, "ws-event-exp"));

                let expiration_unix = match policy_result {
                    Ok(exp) => exp,
                    Err(err) => {
                        state
                            .metrics
                            .record_error("relay-server::ws_transport", err.code);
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
                    state.metrics.record_error(
                        "relay-server::ws_transport",
                        ErrorCode::MarketplaceExpiryOutOfBounds,
                    );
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

                // SEC-P4S1-02, SEC-P4S1-FU1 & SEC-FT2-02: Wire NIP-99 (`kind:30402`/`30403`)
                // Decision A1 anti-swap, delegated `ShopManager` `shop`-tag ownership binding,
                // and Decision A5 `verified_merchant_discount`-scoped caps + `ClockPort` volatile
                // `merchant_promo_broadcasts_24h` replaceability spam guard!
                let mut is_verified_merchant_promo = false;
                if matches!(ev.kind, 30402 | 30403) {
                    let is_verified_merchant_discount =
                        ev.first_tag_value("listing_type") == Some("verified_merchant_discount");
                    // Runtime kill-switch: FF_MERCHANT_DISCOUNT_PUBLISH (`PHASE_5_EXECUTION_PLAN.md` §2.3)
                    if is_verified_merchant_discount
                        && !state.feature_flags.merchant_discount_publish()
                    {
                        state.metrics.record_error(
                            "relay-server::ws_transport",
                            ErrorCode::RelayChannelAclDenied,
                        );
                        let _ = tx.try_send(
                            serde_json::json!([
                                "OK",
                                ev.id,
                                false,
                                format!(
                                    "restricted: {} (FF_MERCHANT_DISCOUNT_PUBLISH disabled)",
                                    ErrorCode::RelayChannelAclDenied.as_str()
                                )
                            ])
                            .to_string(),
                        );
                        continue;
                    }
                    let (owner_pin, expected_shop_pk, delegation_active) = match state
                        .resolve_merchant_pin_for_signer(authed_pk, &roles)
                        .await
                    {
                        Ok(res) => res,
                        Err(err) => {
                            state
                                .metrics
                                .record_error("relay-server::ws_transport", err.code);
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
                            state.metrics.record_error(
                                "relay-server::ws_transport",
                                ErrorCode::MerchantDelegationRevoked,
                            );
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

                    let is_promo = ev
                        .tag_values("h")
                        .iter()
                        .any(|h| h.trim_start_matches('#') == "discounts");
                    is_verified_merchant_promo = is_verified_merchant_discount && is_promo;

                    let (active_discounts, sql_promo_count) = match state
                        .pool
                        .fetch_all(
                            "SELECT kind, tags_json, created_at, expiration_unix, channel_scope \
                             FROM nostr_events \
                             WHERE pubkey = ?1 AND kind IN (30402, 30403)",
                            &[BindParam::Text(authed_pk)],
                        )
                        .await
                    {
                        Ok(rows) => {
                            let incoming_d = if ev.kind == 30402 {
                                ev.first_tag_value("d")
                            } else {
                                None
                            };
                            let cutoff_24h = now.saturating_sub(86_400);
                            let mut active_cnt: usize = 0;
                            let mut promo_cnt: usize = 0;
                            for row in rows {
                                let (
                                    Ok(row_kind),
                                    Ok(row_tags_json),
                                    Ok(row_created_at),
                                    Ok(row_exp),
                                    Ok(row_scope),
                                ) = (
                                    row.try_get_i32("kind"),
                                    row.try_get_string("tags_json"),
                                    row.try_get_i64("created_at"),
                                    row.try_get_opt_i64("expiration_unix"),
                                    row.try_get_opt_string("channel_scope"),
                                ) else {
                                    // Fail closed on corrupted row storage
                                    active_cnt = active_cnt.saturating_add(1);
                                    promo_cnt = promo_cnt.saturating_add(1);
                                    continue;
                                };
                                let Ok(row_tags) =
                                    serde_json::from_str::<Vec<Vec<String>>>(&row_tags_json)
                                else {
                                    // Fail closed on corrupted tag storage
                                    active_cnt = active_cnt.saturating_add(1);
                                    promo_cnt = promo_cnt.saturating_add(1);
                                    continue;
                                };
                                let row_is_vmd = row_tags.iter().any(|t| {
                                    t.len() >= 2
                                        && t[0] == "listing_type"
                                        && t[1] == "verified_merchant_discount"
                                });
                                if !row_is_vmd {
                                    continue;
                                }
                                let row_d = row_tags
                                    .iter()
                                    .find(|t| t.len() >= 2 && t[0] == "d")
                                    .map(|t| t[1].as_str());
                                let is_unexpired = row_exp.is_none_or(|exp| exp > now);
                                let is_same_d_update = row_kind == 30402_i32
                                    && incoming_d.is_some()
                                    && row_d == incoming_d;
                                if is_unexpired && !is_same_d_update {
                                    active_cnt = active_cnt.saturating_add(1);
                                }
                                let row_is_promo = row_scope
                                    .as_deref()
                                    .is_some_and(|s| s.trim_start_matches('#') == "discounts")
                                    || row_tags.iter().any(|t| {
                                        t.len() >= 2
                                            && t[0] == "h"
                                            && t[1].trim_start_matches('#') == "discounts"
                                    });
                                if row_is_promo && row_created_at >= cutoff_24h {
                                    promo_cnt = promo_cnt.saturating_add(1);
                                }
                            }
                            (active_cnt, promo_cnt)
                        }
                        Err(_) => (usize::MAX, usize::MAX),
                    };

                    let volatile_window_count =
                        state.merchant_promo_broadcasts_24h_count(authed_pk, now);
                    let effective_broadcasts_24h = sql_promo_count.max(volatile_window_count);

                    if let Err(err) = validate_nip99_marketplace_event(
                        &ev,
                        &roles,
                        owner_pin.as_deref(),
                        delegation_active,
                        active_discounts,
                        effective_broadcasts_24h,
                        is_promo,
                        now,
                        "ws-event-nip99",
                    ) {
                        state
                            .metrics
                            .record_error("relay-server::ws_transport", err.code);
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
                    state.metrics.record_error(
                        "relay-server::ws_transport",
                        ErrorCode::ExportBundleIntegrityFailed,
                    );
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

                // NIP-01 Replaceable kind:0 Profile Metadata + Shop pinned_payout_target sync (`SEC-P4S5-05`, `SEC-P4S5-09`)
                if ev.kind == 0 {
                    handle_replaceable_kind0(&state, &ev, authed_pk, &roles, now, &tx).await;
                    continue;
                }

                // NIP-99 Parameterized Replaceable kind:30402 Market Listings (`SEC-FT2-02`)
                if ev.kind == 30402 {
                    handle_parameterized_replaceable_30402(
                        &state,
                        &ev,
                        authed_pk,
                        expiration_unix,
                        now,
                        is_verified_merchant_promo,
                        &tx,
                    )
                    .await;
                    continue;
                }

                // Dynamic NIP-29 Community Group metadata gate (`kind:30078`, `d = kijiji/group/...`)
                // Serialized atomically under `group_meta_write_lock` -> `audit_log_write_lock`
                // with durable Steward archival (`SEC-D-02`, `SEC-D-03`, `SEC-D-04`, `CR-SD-NB05`)!
                if is_community_group_meta_30078_event(&ev) {
                    handle_community_group_meta_30078(&state, &ev, authed_pk, now, &tx).await;
                    continue;
                }

                // Parameterized Replaceable Classroom syllabi (`kind:30004`) & lessons (`kind:30023`)
                // (`HIGH-3`, `CR-FA-03`, `CR-FA-06`: serialized under `audit_log_write_lock`, rejects
                // multi-`d`-tag & NIP-40 `expiration` on `kind:30004`, atomic refresh before broadcast).
                if matches!(ev.kind, KIND_CLASSROOM_SYLLABUS | KIND_CLASSROOM_LESSON) {
                    handle_parameterized_replaceable_classroom_event(
                        &state,
                        &ev,
                        authed_pk,
                        expiration_unix,
                        &tx,
                    )
                    .await;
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
                let inserted = state
                    .pool
                    .execute(
                        "INSERT INTO nostr_events \
                         (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                         ON CONFLICT (id) DO NOTHING",
                        &[
                            BindParam::Text(&ev.id),
                            BindParam::Text(&ev.pubkey),
                            BindParam::I64(ev.created_at),
                            BindParam::I32(i32::from(ev.kind)),
                            BindParam::Text(&tags_json),
                            BindParam::Text(&ev.content),
                            BindParam::Text(&ev.sig),
                            BindParam::OptText(scope.as_deref()),
                            BindParam::OptI64(expiration_unix),
                        ],
                    )
                    .await;

                if inserted.is_err() {
                    state
                        .metrics
                        .record_error("relay-server::ws_transport", ErrorCode::RelayUnreachable);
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

                if is_verified_merchant_promo {
                    state.record_merchant_promo_broadcast(authed_pk, now);
                }

                let _ = tx.try_send(serde_json::json!(["OK", ev.id, true, ""]).to_string());

                // Atomic lock-protected broadcast enforcing `can_read_event_for_pubkey_with_classroom_acl`
                // + inherited scope (`FA1`, `MED-1`, `SEC-P4S1-04`, `SEC-P4S5-01`)
                state.broadcast_authorized_event_with_classroom_acl(&ev, scope.as_deref());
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

/// Atomically handles incoming WS `kind:30004` Classroom syllabi and `kind:30023` lessons
/// (`HIGH-3`, `CR-FA-03`, `CR-FA-06`):
/// 1. Rejects NIP-40 `expiration` tags on `kind:30004` fail-closed (matching `SEC-D-02` on `kind:30078`).
/// 2. Enforces strictly ONE non-empty `["d", "<slug>"]` tag (rejects multi-`d`-tag smuggling).
/// 3. Acquires `audit_log_write_lock`, re-verifies live `Owner | BoardAdmin | Educator` standing,
///    and applies parameterized replaceable `(pubkey, kind, d-tag)` monotonic delete-on-replace
///    inside `begin_write_tx()`.
/// 4. For `kind:30004`, refreshes `ClassroomLessonAclIndex` STILL holding `audit_log_write_lock`
///    and fails closed (zero broadcast, `OK false`) if refresh fails.
async fn handle_parameterized_replaceable_classroom_event(
    state: &Arc<RelayAppState>,
    ev: &NostrEventEnvelope,
    authed_pk: &str,
    expiration_unix: Option<i64>,
    tx: &mpsc::Sender<String>,
) {
    if ev.kind == KIND_CLASSROOM_SYLLABUS
        && (expiration_unix.is_some()
            || ev.tags.iter().any(|t| {
                t.first()
                    .is_some_and(|k| k.eq_ignore_ascii_case("expiration"))
            }))
    {
        state
            .metrics
            .record_error("relay-server::ws_transport", ErrorCode::RelayChannelAclDenied);
        let _ = tx.try_send(
            serde_json::json!([
                "OK",
                ev.id,
                false,
                format!("blocked: {}", ErrorCode::RelayChannelAclDenied.as_str())
            ])
            .to_string(),
        );
        return;
    }

    let d_tags: Vec<&Vec<String>> = ev
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("d"))
        .collect();
    let d_val_opt = if d_tags.len() == 1 {
        d_tags[0]
            .get(1)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let Some(d_val) = d_val_opt else {
        state
            .metrics
            .record_error("relay-server::ws_transport", ErrorCode::RelayChannelAclDenied);
        let _ = tx.try_send(
            serde_json::json!([
                "OK",
                ev.id,
                false,
                format!("blocked: {}", ErrorCode::RelayChannelAclDenied.as_str())
            ])
            .to_string(),
        );
        return;
    };

    let Ok(tags_json) = serde_json::to_string(&ev.tags) else {
        send_ws_unreachable(state, tx, &ev.id);
        return;
    };
    let scope = extract_event_channel_scopes(ev)
        .first()
        .map(|s| (*s).to_string());
    let effective_expiration = if ev.kind == KIND_CLASSROOM_SYLLABUS {
        None
    } else {
        expiration_unix
    };

    let _write_guard = state.audit_log_write_lock.lock().await;

    let live_roles_opt = state
        .subscriptions
        .get_member_acl(authed_pk)
        .map(|(live_roles, _)| live_roles);
    let still_classroom_author = live_roles_opt.as_ref().is_some_and(|live_roles| {
        live_roles.iter().any(|r| {
            matches!(
                r,
                CommunityRole::Owner | CommunityRole::BoardAdmin | CommunityRole::Educator
            )
        })
    });
    if !still_classroom_author {
        drop(_write_guard);
        state
            .metrics
            .record_error("relay-server::ws_transport", ErrorCode::RelayChannelAclDenied);
        let _ = tx.try_send(
            serde_json::json!([
                "OK",
                ev.id,
                false,
                format!("blocked: {}", ErrorCode::RelayChannelAclDenied.as_str())
            ])
            .to_string(),
        );
        return;
    }

    // SEC-FB-04 (`ADR-0006` §17.1): Invoke centralized Classroom tag & content validator identically
    // on direct WS `kind:30004` and non-`community-news` `kind:30023` ingestion.
    let is_community_news = ev.kind == KIND_CLASSROOM_LESSON
        && ev
            .tag_values("t")
            .iter()
            .any(|t| t.eq_ignore_ascii_case("community-news"));
    if ev.kind == KIND_CLASSROOM_SYLLABUS || !is_community_news {
        let caller_is_steward = live_roles_opt.as_ref().is_some_and(|live_roles| {
            live_roles
                .iter()
                .any(|r| matches!(r, CommunityRole::Owner | CommunityRole::BoardAdmin))
        });
        if let Err(err) = validate_classroom_event_tags_and_content(
            ev.kind,
            &ev.tags,
            &ev.content,
            &state.blossom_host,
            authed_pk,
            caller_is_steward,
            false,
            "ws-event-classroom-schema",
        ) {
            drop(_write_guard);
            state
                .metrics
                .record_error("relay-server::ws_transport", err.code);
            let _ = tx.try_send(
                serde_json::json!([
                    "OK",
                    ev.id,
                    false,
                    format!("blocked: {}", err.code.as_str())
                ])
                .to_string(),
            );
            return;
        }
    }

    let Ok(mut tx_db) = state.pool.begin_write_tx().await else {
        drop(_write_guard);
        send_ws_unreachable(state, tx, &ev.id);
        return;
    };

    let existing_rows = match tx_db
        .fetch_all(
            "SELECT id, created_at, tags_json FROM nostr_events WHERE kind = ?1 AND pubkey = ?2",
            &[
                BindParam::I32(i32::from(ev.kind)),
                BindParam::Text(authed_pk),
            ],
        )
        .await
    {
        Ok(rows) => rows,
        Err(_) => {
            let _ = tx_db.rollback().await;
            drop(_write_guard);
            send_ws_unreachable(state, tx, &ev.id);
            return;
        }
    };

    let mut matching_rows: Vec<(String, i64)> = Vec::new();
    for row in existing_rows {
        let Ok(row_tags_json) = row.try_get_string("tags_json") else {
            continue;
        };
        let Ok(row_tags) = serde_json::from_str::<Vec<Vec<String>>>(&row_tags_json) else {
            continue;
        };
        let matches_d = row_tags
            .iter()
            .any(|t| t.len() >= 2 && t[0] == "d" && t[1].trim() == d_val);
        if matches_d {
            let (Ok(rid), Ok(rts)) = (row.try_get_string("id"), row.try_get_i64("created_at"))
            else {
                continue;
            };
            matching_rows.push((rid, rts));
        }
    }

    if !matching_rows.is_empty() {
        let mut best_ts = matching_rows[0].1;
        let mut best_id = matching_rows[0].0.as_str();
        for (rid, rts) in matching_rows.iter().skip(1) {
            if *rts > best_ts || (*rts == best_ts && rid.as_str() < best_id) {
                best_ts = *rts;
                best_id = rid.as_str();
            }
        }
        let is_newer =
            ev.created_at > best_ts || (ev.created_at == best_ts && ev.id.as_str() < best_id);
        if !is_newer {
            let _ = tx_db.rollback().await;
            drop(_write_guard);
            let _ = tx.try_send(
                serde_json::json!([
                    "OK",
                    ev.id,
                    false,
                    "duplicate: stale replaceable classroom event ignored"
                ])
                .to_string(),
            );
            return;
        }
        for (old_id, _) in &matching_rows {
            if tx_db
                .execute(
                    "DELETE FROM nostr_events WHERE kind = ?1 AND pubkey = ?2 AND id = ?3",
                    &[
                        BindParam::I32(i32::from(ev.kind)),
                        BindParam::Text(authed_pk),
                        BindParam::Text(old_id),
                    ],
                )
                .await
                .is_err()
            {
                let _ = tx_db.rollback().await;
                drop(_write_guard);
                send_ws_unreachable(state, tx, &ev.id);
                return;
            }
        }
    }

    let inserted = tx_db
        .execute(
            "INSERT INTO nostr_events \
             (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            &[
                BindParam::Text(&ev.id),
                BindParam::Text(&ev.pubkey),
                BindParam::I64(ev.created_at),
                BindParam::I32(i32::from(ev.kind)),
                BindParam::Text(&tags_json),
                BindParam::Text(&ev.content),
                BindParam::Text(&ev.sig),
                BindParam::OptText(scope.as_deref()),
                BindParam::OptI64(effective_expiration),
            ],
        )
        .await;
    if inserted.is_err() {
        let _ = tx_db.rollback().await;
        drop(_write_guard);
        send_ws_unreachable(state, tx, &ev.id);
        return;
    }

    if tx_db.commit().await.is_err() {
        drop(_write_guard);
        send_ws_unreachable(state, tx, &ev.id);
        return;
    }

    if ev.kind == KIND_CLASSROOM_SYLLABUS
        && state
            .refresh_classroom_lesson_acl_index_locked("ws-event-syllabus")
            .await
            .is_err()
    {
        drop(_write_guard);
        send_ws_unreachable(state, tx, &ev.id);
        return;
    }
    drop(_write_guard);

    let _ = tx.try_send(serde_json::json!(["OK", ev.id, true, ""]).to_string());
    state.broadcast_authorized_event_with_classroom_acl(ev, scope.as_deref());
}

/// Atomically handles incoming `kind:30078` NIP-29 community group metadata events
/// (`d = kijiji/group/...`) under `group_meta_write_lock` -> `audit_log_write_lock`
/// (`SEC-D-02`, `SEC-D-03`, `SEC-D-04`, `CR-SD-NB05`):
/// 1. Re-reads live member roles & validates slug/creator-tag/NIP-40/rate-limit/archival gates
/// 2. Persists `nostr_events` (`channel_scope = Some(slug)`, `expiration_unix = NULL`) and, for
///    Steward archival (`archived == true`), appends `GROUP_ARCHIVED_BY_STEWARD` to hash-chained
///    `moderation_audit_log` inside the SAME `begin_write_tx()`
/// 3. Fails closed if `refresh_community_groups_and_member_acls_locked` errors (never discarded)
/// 4. Broadcasts with `effective_channel_scope = Some(slug)` so live WS fanout gates `Tourist`
///    and non-invited `Neighbor` visibility automatically.
async fn handle_community_group_meta_30078(
    state: &Arc<RelayAppState>,
    ev: &NostrEventEnvelope,
    authed_pk: &str,
    now: i64,
    tx: &mpsc::Sender<String>,
) {
    let _group_guard = state.group_meta_write_lock.lock().await;
    let _audit_guard = state.audit_log_write_lock.lock().await;

    let Some((live_roles, _)) = state.subscriptions.get_member_acl(authed_pk) else {
        state
            .metrics
            .record_error("relay-server::ws_transport", ErrorCode::RelayMembershipDenied);
        let _ = tx.try_send(
            serde_json::json!([
                "OK",
                ev.id,
                false,
                format!("restricted: {}", ErrorCode::RelayMembershipDenied.as_str())
            ])
            .to_string(),
        );
        return;
    };

    let (parsed, is_new_group) =
        match state.validate_incoming_community_group_event_30078(ev, &live_roles, now) {
            Ok(res) => res,
            Err(code) => {
                state
                    .metrics
                    .record_error("relay-server::ws_transport", code);
                let prefix = if code == ErrorCode::RelayRateLimited {
                    "rate-limited"
                } else {
                    "blocked"
                };
                let _ = tx.try_send(
                    serde_json::json!([
                        "OK",
                        ev.id,
                        false,
                        format!("{prefix}: {}", code.as_str())
                    ])
                    .to_string(),
                );
                return;
            }
        };

    let Ok(tags_json) = serde_json::to_string(&ev.tags) else {
        state
            .metrics
            .record_error("relay-server::ws_transport", ErrorCode::RelayUnreachable);
        let _ = tx.try_send(
            serde_json::json!([
                "OK",
                ev.id,
                false,
                format!("error: {}", ErrorCode::RelayUnreachable.as_str())
            ])
            .to_string(),
        );
        return;
    };

    let is_steward = live_roles.iter().any(|r| r.is_steward());
    let mut db_tx = match state.pool.begin_write_tx().await {
        Ok(t) => t,
        Err(_) => {
            state
                .metrics
                .record_error("relay-server::ws_transport", ErrorCode::RelayUnreachable);
            let _ = tx.try_send(
                serde_json::json!([
                    "OK",
                    ev.id,
                    false,
                    format!("error: {}", ErrorCode::RelayUnreachable.as_str())
                ])
                .to_string(),
            );
            return;
        }
    };

    let inserted_rows = match db_tx
        .execute(
            "INSERT INTO nostr_events \
             (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL) \
             ON CONFLICT (id) DO NOTHING",
            &[
                BindParam::Text(&ev.id),
                BindParam::Text(&ev.pubkey),
                BindParam::I64(ev.created_at),
                BindParam::I32(i32::from(ev.kind)),
                BindParam::Text(&tags_json),
                BindParam::Text(&ev.content),
                BindParam::Text(&ev.sig),
                BindParam::OptText(Some(parsed.slug.as_str())),
            ],
        )
        .await
    {
        Ok(n) => n,
        Err(_) => {
            let _ = db_tx.rollback().await;
            state
                .metrics
                .record_error("relay-server::ws_transport", ErrorCode::RelayUnreachable);
            let _ = tx.try_send(
                serde_json::json!([
                    "OK",
                    ev.id,
                    false,
                    format!("error: {}", ErrorCode::RelayUnreachable.as_str())
                ])
                .to_string(),
            );
            return;
        }
    };

    if inserted_rows > 0 && is_steward && parsed.archived {
        let target_ref = format!("group:{}", parsed.slug);
        if let Err(err) = append_audit_log_in_tx(
            &mut db_tx,
            authed_pk,
            AUDIT_ACTION_GROUP_ARCHIVED_BY_STEWARD,
            &target_ref,
            AUDIT_REASON_STEWARD_GROUP_ARCHIVED,
            now,
            "ws-group-archive",
        )
        .await
        {
            let _ = db_tx.rollback().await;
            state
                .metrics
                .record_error("relay-server::ws_transport", err.code);
            let _ = tx.try_send(
                serde_json::json!([
                    "OK",
                    ev.id,
                    false,
                    format!("error: {}", err.code.as_str())
                ])
                .to_string(),
            );
            return;
        }
    }

    if db_tx.commit().await.is_err() {
        state
            .metrics
            .record_error("relay-server::ws_transport", ErrorCode::RelayUnreachable);
        let _ = tx.try_send(
            serde_json::json!([
                "OK",
                ev.id,
                false,
                format!("error: {}", ErrorCode::RelayUnreachable.as_str())
            ])
            .to_string(),
        );
        return;
    }

    // CR-SD-NB05: Fail closed if live ACL refresh fails (never discard result with `let _ =`)!
    if let Err(err) = state
        .refresh_community_groups_and_member_acls_locked("ws-group-meta")
        .await
    {
        state
            .metrics
            .record_error("relay-server::ws_transport", err.code);
        let _ = tx.try_send(
            serde_json::json!([
                "OK",
                ev.id,
                false,
                format!("error: {}", err.code.as_str())
            ])
            .to_string(),
        );
        return;
    }

    if inserted_rows > 0 && is_new_group && !is_steward {
        state.record_member_group_create(authed_pk, now);
    }

    drop(_audit_guard);
    drop(_group_guard);

    let _ = tx.try_send(serde_json::json!(["OK", ev.id, true, ""]).to_string());

    // SEC-D-04: Broadcast with `effective_channel_scope = Some(&parsed.slug)` so live WS fanout
    // strictly enforces `can_read_channel`: Tourist gets ZERO `kijiji/group/...` metadata, and
    // `invite_only` metadata is delivered ONLY to Stewards, creator, and listed `member_pubkeys`.
    state.subscriptions.broadcast_authorized_event(
        &state.config.community_slug,
        ev,
        Some(parsed.slug.as_str()),
    );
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

fn recorded_auth_err(
    state: &RelayAppState,
    boundary: &'static str,
    status: StatusCode,
    code: ErrorCode,
) -> (StatusCode, Json<Value>) {
    state.metrics.record_error(boundary, code);
    auth_err(status, code)
}

pub(crate) fn record_nip98_auth_err_pub(
    state: &RelayAppState,
    boundary: &'static str,
    status: StatusCode,
) {
    record_nip98_auth_err(state, boundary, status);
}

fn record_nip98_auth_err(state: &RelayAppState, boundary: &'static str, status: StatusCode) {
    state.metrics.record_error(
        boundary,
        if status == StatusCode::FORBIDDEN {
            ErrorCode::RelayMembershipDenied
        } else if status == StatusCode::TOO_MANY_REQUESTS {
            ErrorCode::RelayRateLimited
        } else {
            ErrorCode::RelayAuthChallengeFailed
        },
    );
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

/// Strictly authenticates `X-Nostr-Auth` (`kind:27235` `NIP-98` / `BUD-11`) for admitted members,
/// checking membership ACL BEFORE inserting into `blossom_auth_replay` (`SEC-P4S1-FU2`).
async fn authenticate_nip98_for_origin_with_payload_code(
    headers: &HeaderMap,
    state: &RelayAppState,
    expected_origin: &str,
    expected_method: &str,
    expected_path: &str,
    expected_body_sha256: Option<&str>,
    payload_mismatch_code: ErrorCode,
) -> Result<(String, Vec<CommunityRole>), (StatusCode, Json<Value>)> {
    let now = state.clock.now_unix();
    let auth_ev = verify_nip98_envelope_and_sig(
        headers,
        now,
        expected_origin,
        expected_method,
        expected_path,
        expected_body_sha256,
        payload_mismatch_code,
    )?;

    // SEC-P4S1-FU2: Verify closed membership ACL BEFORE inserting into `blossom_auth_replay`
    // so non-members can NEVER pollute or churn the bounded replay cache!
    let Some((roles, _)) = state.subscriptions.get_member_acl(&auth_ev.pubkey) else {
        return Err(auth_err(
            StatusCode::FORBIDDEN,
            ErrorCode::RelayMembershipDenied,
        ));
    };

    // SEC-P4S2-08: Per-pubkey 60s HTTP rate limit preventing replay-table saturation DoS!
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

pub(crate) async fn authenticate_nip98_for_origin_pub(
    headers: &HeaderMap,
    state: &RelayAppState,
    expected_origin: &str,
    expected_method: &str,
    expected_path: &str,
    expected_body_sha256: Option<&str>,
) -> Result<(String, Vec<CommunityRole>), (StatusCode, Json<Value>)> {
    authenticate_nip98_for_origin(
        headers,
        state,
        expected_origin,
        expected_method,
        expected_path,
        expected_body_sha256,
    )
    .await
}

/// Authenticates member Merchant Verification Claim endpoints (`ADR-0007` §10.3):
/// - Fresh single-use `NIP-98` (`401 RELAY_AUTH_CHALLENGE_FAILED` if missing/invalid/replayed).
/// - Active non-banned `Neighbor | ProbationMember | ProgramMember | Educator | VerifiedMerchant`
///   (plus `Owner | BoardAdmin | Moderator`) ONLY.
/// - `CommunityRole::Tourist` (whether DB-enrolled or volatile) DENIED `403 RELAY_CHANNEL_ACL_DENIED`.
pub(crate) async fn authenticate_nip98_for_merchant_claim_member_pub(
    headers: &HeaderMap,
    state: &RelayAppState,
    expected_method: &str,
    expected_path: &str,
    expected_body_sha256: Option<&str>,
) -> Result<(String, Vec<CommunityRole>), (StatusCode, Json<Value>)> {
    let now = state.clock.now_unix();
    let auth_ev = verify_nip98_envelope_and_sig(
        headers,
        now,
        &state.relay_https_origin,
        expected_method,
        expected_path,
        expected_body_sha256,
        ErrorCode::RelayAuthChallengeFailed,
    )?;

    let roles = match state.subscriptions.get_member_acl(&auth_ev.pubkey) {
        Some((roles, _)) => {
            if !crate::map_merchants::is_allowed_merchant_claim_member(&roles) {
                return Err(auth_err(
                    StatusCode::FORBIDDEN,
                    ErrorCode::RelayChannelAclDenied,
                ));
            }
            roles
        }
        None => {
            if state.is_active_tourist(&auth_ev.pubkey).await {
                return Err(auth_err(
                    StatusCode::FORBIDDEN,
                    ErrorCode::RelayChannelAclDenied,
                ));
            }
            return Err(auth_err(
                StatusCode::FORBIDDEN,
                ErrorCode::RelayMembershipDenied,
            ));
        }
    };

    if !state.try_consume_blossom_http_quota(&auth_ev.pubkey, now) {
        return Err(auth_err(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RelayRateLimited,
        ));
    }

    if !state.try_record_blossom_auth_id(&auth_ev.id, now) {
        return Err(auth_err(
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        ));
    }

    Ok((auth_ev.pubkey, roles))
}

/// Authenticates `POST /api/v1/townsquare/report-signal` (`ADR-0006` §15.3 #1):
/// - Fresh single-use `NIP-98` (`401 RELAY_AUTH_CHALLENGE_FAILED` if missing/invalid/replayed).
/// - Active non-banned non-`Tourist` member ONLY.
/// - Pure `CommunityRole::Tourist` DENIED `403 RELAY_CHANNEL_ACL_DENIED`.
/// - Non-member or banned DENIED `403 RELAY_MEMBERSHIP_DENIED`.
pub(crate) async fn authenticate_nip98_for_non_tourist_member_pub(
    headers: &HeaderMap,
    state: &RelayAppState,
    expected_method: &str,
    expected_path: &str,
    expected_body_sha256: Option<&str>,
) -> Result<(String, Vec<CommunityRole>), (StatusCode, Json<Value>)> {
    let now = state.clock.now_unix();
    let auth_ev = verify_nip98_envelope_and_sig(
        headers,
        now,
        &state.relay_https_origin,
        expected_method,
        expected_path,
        expected_body_sha256,
        ErrorCode::RelayAuthChallengeFailed,
    )?;

    let roles = match state.subscriptions.get_member_acl(&auth_ev.pubkey) {
        Some((roles, _)) => {
            if !roles.iter().any(|r| *r != CommunityRole::Tourist) {
                return Err(auth_err(
                    StatusCode::FORBIDDEN,
                    ErrorCode::RelayChannelAclDenied,
                ));
            }
            roles
        }
        None => {
            if state.is_active_tourist(&auth_ev.pubkey).await {
                return Err(auth_err(
                    StatusCode::FORBIDDEN,
                    ErrorCode::RelayChannelAclDenied,
                ));
            }
            return Err(auth_err(
                StatusCode::FORBIDDEN,
                ErrorCode::RelayMembershipDenied,
            ));
        }
    };

    if !state.try_consume_blossom_http_quota(&auth_ev.pubkey, now) {
        return Err(auth_err(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RelayRateLimited,
        ));
    }

    if !state.try_record_blossom_auth_id(&auth_ev.id, now) {
        return Err(auth_err(
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        ));
    }

    Ok((auth_ev.pubkey, roles))
}

/// Authenticates `GET /api/v1/map/merchants` (`ADR-0007` §4.4 #3, `NEG-24D`):
/// permits active `NIP-43` members AND active `Tourist` visitors (`401` unauth, `403` banned/non-member).
pub(crate) async fn authenticate_nip98_for_map_reader(
    headers: &HeaderMap,
    state: &RelayAppState,
    expected_method: &str,
    expected_path: &str,
) -> Result<String, (StatusCode, Json<Value>)> {
    let now = state.clock.now_unix();
    let auth_ev = verify_nip98_envelope_and_sig(
        headers,
        now,
        &state.relay_https_origin,
        expected_method,
        expected_path,
        None,
        ErrorCode::RelayAuthChallengeFailed,
    )?;

    let is_member = state.subscriptions.get_member_acl(&auth_ev.pubkey).is_some();
    let is_tourist = if is_member {
        false
    } else {
        state.is_active_tourist(&auth_ev.pubkey).await
    };
    if !is_member && !is_tourist {
        return Err(auth_err(
            StatusCode::FORBIDDEN,
            ErrorCode::RelayMembershipDenied,
        ));
    }

    if !state.try_consume_blossom_http_quota(&auth_ev.pubkey, now) {
        return Err(auth_err(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RelayRateLimited,
        ));
    }

    if !state.try_record_blossom_auth_id(&auth_ev.id, now) {
        return Err(auth_err(
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        ));
    }

    Ok(auth_ev.pubkey)
}

async fn authenticate_nip98_for_origin(
    headers: &HeaderMap,
    state: &RelayAppState,
    expected_origin: &str,
    expected_method: &str,
    expected_path: &str,
    expected_body_sha256: Option<&str>,
) -> Result<(String, Vec<CommunityRole>), (StatusCode, Json<Value>)> {
    authenticate_nip98_for_origin_with_payload_code(
        headers,
        state,
        expected_origin,
        expected_method,
        expected_path,
        expected_body_sha256,
        ErrorCode::BlossomHashMismatch,
    )
    .await
}

async fn authenticate_blossom_member(
    headers: &HeaderMap,
    state: &RelayAppState,
    expected_method: &str,
    expected_path: &str,
    expected_body_sha256: Option<&str>,
) -> Result<(String, Vec<CommunityRole>), (StatusCode, Json<Value>)> {
    authenticate_nip98_for_origin(
        headers,
        state,
        &state.config.blossom_url,
        expected_method,
        expected_path,
        expected_body_sha256,
    )
    .await
}

async fn is_blob_denylisted_fail_closed(
    pool: &RelayDbPool,
    sha256: &str,
) -> Result<bool, StatusCode> {
    pool.fetch_optional(
        "SELECT 1 FROM blossom_denylist WHERE lower(sha256) = ?1 LIMIT 1",
        &[BindParam::Text(sha256)],
    )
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
        state.metrics.record_error(
            "relay-server::blossom",
            ErrorCode::RelayFailClosedMisconfigured,
        );
        return err.into_response();
    }
    // Runtime kill-switch: FF_BLOSSOM_UPLOADS_ENABLED (`PHASE_5_EXECUTION_PLAN.md` §2.3)
    if !state.feature_flags.blossom_uploads_enabled() {
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::BlossomQuotaExceeded,
        )
        .into_response();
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
        Err(err) => {
            state.metrics.record_error(
                "relay-server::blossom",
                if err.0 == StatusCode::FORBIDDEN {
                    ErrorCode::RelayMembershipDenied
                } else if err.0 == StatusCode::TOO_MANY_REQUESTS {
                    ErrorCode::RelayRateLimited
                } else {
                    ErrorCode::RelayAuthChallengeFailed
                },
            );
            return err.into_response();
        }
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
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::BAD_REQUEST,
                ErrorCode::BlossomMimeRejected,
            )
            .into_response()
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
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::FORBIDDEN,
            ErrorCode::RelayChannelAclDenied,
        )
        .into_response();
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
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::BlossomQuotaExceeded,
        )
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
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::BAD_REQUEST,
            err.code,
        )
        .into_response();
    }

    // SEC-P4S1-FU3 & NEG-05: Structural EXIF/GPS/IPTC/XMP/comment verification on image uploads
    // (clients MUST strip via `adapter-blossom-security` before content-addressed hashing & upload!).
    if media_class != MediaClass::ClassB2 && mime.starts_with("image/") {
        if let Err(err) = assert_image_metadata_clean(&body, &mime, "blossom-put-exif") {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::BAD_REQUEST,
                err.code,
            )
            .into_response();
        }
    }

    // FA1: Fail-closed `>= 95%` Blossom storage & optional data-dir circuit breaker
    if let Err(err) = state
        .check_blossom_disk_headroom(size_u64, "blossom-put-headroom")
        .await
    {
        let status = if err.code == ErrorCode::BlossomQuotaExceeded {
            StatusCode::INSUFFICIENT_STORAGE
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        return recorded_auth_err(&state, "relay-server::blossom", status, err.code)
            .into_response();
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
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::BAD_REQUEST,
                ErrorCode::BlossomDeleteTokenInvalid,
            )
            .into_response();
        };
        if !state.try_consume_homework_quota(&caller_pk, size_u64, now) {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::TOO_MANY_REQUESTS,
                ErrorCode::BlossomQuotaExceeded,
            )
            .into_response();
        }
        (None, Some(tok_hash))
    } else {
        (Some(caller_pk), None)
    };

    // Fail-closed denylist & Tombstone Ledger check (`CR-P4S1-02`)
    let denied = match is_blob_denylisted_fail_closed(&state.pool, &sha256).await {
        Ok(d) => d,
        Err(status) => {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                status,
                ErrorCode::RelayUnreachable,
            )
            .into_response()
        }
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
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::RelayUnreachable,
            )
            .into_response()
        }
    };
    if denied || tombstoned {
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::FORBIDDEN,
            ErrorCode::BlossomHashDenylisted,
        )
        .into_response();
    }

    // SEC-P4S1-06 & FF_INT06_STRICT_QUARANTINE (`PHASE_5_EXECUTION_PLAN.md` §2.3):
    // - Raw untrusted `application/pdf` ALWAYS persists `QUARANTINED` until jailed worker flattening.
    // - When `FF_INT06_STRICT_QUARANTINE == true`, Class A & Class B-1 persist `QUARANTINED` and
    //   refuse `200` on `GET` until scanned `CLEAN`; Class B-2 remains opaque client-side E2EE!
    let scan_status = if mime == "application/pdf"
        || (state.is_strict_quarantine() && media_class != MediaClass::ClassB2)
    {
        "QUARANTINED"
    } else {
        "CLEAN"
    };

    let Ok(size_i64) = i64::try_from(body.len()) else {
        return auth_err(StatusCode::PAYLOAD_TOO_LARGE, ErrorCode::BlossomQuotaExceeded)
            .into_response();
    };
    let insert_res = state
        .pool
        .execute(
            "INSERT INTO blossom_blobs \
             (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT (sha256) DO NOTHING",
            &[
                BindParam::Text(&sha256),
                BindParam::Text(class_str),
                BindParam::Text(&mime),
                BindParam::I64(size_i64),
                BindParam::OptText(uploader_pubkey.as_deref()),
                BindParam::OptText(delete_token_hash.as_deref()),
                BindParam::Text(scan_status),
                BindParam::I64(now),
                BindParam::Bytes(body.as_ref()),
            ],
        )
        .await;

    let Ok(rows_affected) = insert_res else {
        return auth_err(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::RelayUnreachable)
            .into_response();
    };

    // SEC-P4S1-07, CR-P4S1-08 & C3 #1:
    // On SHA-256 collision (`rows_affected == 0`), inspect the existing row fail-closed:
    // - Re-verify denylist / tombstone (`410 Gone` / `403 Forbidden`).
    // - Refuse `QUARANTINED` blobs (`403 Forbidden` -> `MODERATION_SCAN_QUARANTINED`).
    // - Refuse unauthorized higher-class access (e.g., non-educator touching Class A -> `403`).
    // - Never silently downgrade/re-tag `storage_class` or drop a Class B-2 `delete_token_hash` (`409 Conflict`).
    // - Otherwise, for an authenticated authorized member re-uploading an identical CLEAN Class A / Class B-1 blob,
    //   return idempotent `200 OK` with matching metadata (never leaking another member's `uploader_pubkey`)!
    if rows_affected == 0 {
        let recheck_denied = match is_blob_denylisted_fail_closed(&state.pool, &sha256).await {
            Ok(d) => d,
            Err(status) => {
                return recorded_auth_err(
                    &state,
                    "relay-server::blossom",
                    status,
                    ErrorCode::RelayUnreachable,
                )
                .into_response();
            }
        };
        let recheck_tombstoned = match is_tombstoned(
            &state.pool,
            TombstoneArtifactType::Blob,
            &sha256,
            "blossom-tomb-dup",
        )
        .await
        {
            Ok(t) => t,
            Err(_) => {
                return recorded_auth_err(
                    &state,
                    "relay-server::blossom",
                    StatusCode::SERVICE_UNAVAILABLE,
                    ErrorCode::RelayUnreachable,
                )
                .into_response();
            }
        };
        if recheck_denied || recheck_tombstoned {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::GONE,
                ErrorCode::BlossomHashDenylisted,
            )
            .into_response();
        }

        let existing_opt = match state
            .pool
            .fetch_optional(
                "SELECT storage_class, mime, size_bytes, uploader_pubkey, scan_status \
                 FROM blossom_blobs WHERE sha256 = ?1 LIMIT 1",
                &[BindParam::Text(&sha256)],
            )
            .await
        {
            Ok(opt) => opt,
            Err(_) => {
                return auth_err(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::RelayUnreachable)
                    .into_response();
            }
        };
        let Some(existing) = existing_opt else {
            return auth_err(StatusCode::CONFLICT, ErrorCode::BlossomHashMismatch).into_response();
        };
        let (
            Ok(existing_class_str),
            Ok(existing_mime),
            Ok(existing_size_i64),
            Ok(existing_uploader),
            Ok(existing_scan_status),
        ) = (
            existing.try_get_string("storage_class"),
            existing.try_get_string("mime"),
            existing.try_get_i64("size_bytes"),
            existing.try_get_opt_string("uploader_pubkey"),
            existing.try_get_string("scan_status"),
        )
        else {
            return auth_err(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::RelayUnreachable)
                .into_response();
        };
        let Ok(existing_size_u64) = u64::try_from(existing_size_i64) else {
            return auth_err(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::RelayUnreachable)
                .into_response();
        };
        let existing_media_class = match existing_class_str.as_str() {
            "A" => MediaClass::ClassA,
            "B-1" => MediaClass::ClassB1,
            "B-2" => MediaClass::ClassB2,
            _ => {
                return auth_err(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::RelayUnreachable)
                    .into_response();
            }
        };

        if existing_scan_status != "CLEAN" {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::FORBIDDEN,
                ErrorCode::ModerationScanQuarantined,
            )
            .into_response();
        }
        // Fail closed (`403`) if existing blob belongs to an unauthorized higher class (`ClassA` for non-educator,
        // or `ClassB2` accessed from a non-B-2 upload).
        if (existing_media_class == MediaClass::ClassA && !is_educator_or_steward)
            || (existing_media_class == MediaClass::ClassB2 && media_class != MediaClass::ClassB2)
        {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::FORBIDDEN,
                ErrorCode::RelayChannelAclDenied,
            )
            .into_response();
        }
        // Never silently re-tag storage_class, drop a fresh Class B-2 delete_token_hash, or mask MIME/size drift!
        if existing_media_class == MediaClass::ClassB2
            || media_class == MediaClass::ClassB2
            || existing_media_class != media_class
            || existing_mime != mime
            || existing_size_u64 != size_u64
        {
            return auth_err(StatusCode::CONFLICT, ErrorCode::BlossomHashMismatch).into_response();
        }

        // Preserve privacy: only echo `uploader_pubkey` when the caller matches the original uploader.
        let safe_uploader = if existing_uploader.as_deref() == uploader_pubkey.as_deref() {
            uploader_pubkey
        } else {
            None
        };
        return (
            StatusCode::OK,
            Json(BlossomUploadResponse {
                sha256,
                storage_class: existing_media_class,
                mime: existing_mime,
                size_bytes: existing_size_u64,
                uploader_pubkey: safe_uploader,
                scan_status: existing_scan_status,
            }),
        )
            .into_response();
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
        state.metrics.record_error(
            "relay-server::blossom",
            ErrorCode::RelayFailClosedMisconfigured,
        );
        return err.into_response();
    }
    if !is_canonical_lower_hex(&raw_sha256, 64) {
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::BAD_REQUEST,
            ErrorCode::BlossomHashMismatch,
        )
        .into_response();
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
            state.metrics.record_error(
                "relay-server::blossom",
                if err.0 == StatusCode::FORBIDDEN {
                    ErrorCode::RelayMembershipDenied
                } else if err.0 == StatusCode::TOO_MANY_REQUESTS {
                    ErrorCode::RelayRateLimited
                } else {
                    ErrorCode::RelayAuthChallengeFailed
                },
            );
            return err.into_response();
        }
        true
    } else {
        false
    };

    let denied = match is_blob_denylisted_fail_closed(&state.pool, &sha256).await {
        Ok(d) => d,
        Err(status) => {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                status,
                ErrorCode::RelayUnreachable,
            )
            .into_response()
        }
    };
    if denied {
        return if is_authenticated {
            recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::GONE,
                ErrorCode::BlossomHashDenylisted,
            )
            .into_response()
        } else {
            recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::UNAUTHORIZED,
                ErrorCode::RelayAuthChallengeFailed,
            )
            .into_response()
        };
    }

    let row = match state
        .pool
        .fetch_optional(
            "SELECT storage_class, mime, scan_status, payload FROM blossom_blobs WHERE sha256 = ?1 LIMIT 1",
            &[BindParam::Text(&sha256)],
        )
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return if is_authenticated {
                StatusCode::NOT_FOUND.into_response()
            } else {
                recorded_auth_err(
                    &state,
                    "relay-server::blossom",
                    StatusCode::UNAUTHORIZED,
                    ErrorCode::RelayAuthChallengeFailed,
                )
                .into_response()
            }
        }
        Err(_) => {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::RelayUnreachable,
            )
            .into_response()
        }
    };

    let Ok(storage_class) = row.try_get_string("storage_class") else {
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        )
        .into_response();
    };
    if storage_class != "A" && !is_authenticated {
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        )
        .into_response();
    }

    let Ok(scan_status) = row.try_get_string("scan_status") else {
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        )
        .into_response();
    };
    if scan_status != "CLEAN" {
        return if is_authenticated {
            recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::FORBIDDEN,
                ErrorCode::ModerationScanQuarantined,
            )
            .into_response()
        } else {
            recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::UNAUTHORIZED,
                ErrorCode::RelayAuthChallengeFailed,
            )
            .into_response()
        };
    }

    let Ok(payload) = row.try_get_bytes("payload") else {
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        )
        .into_response();
    };
    if sha256_hex(&payload) != sha256 {
        return auth_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::BlossomHashMismatch,
        )
        .into_response();
    }

    let Ok(mime) = row.try_get_string("mime") else {
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        )
        .into_response();
    };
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
        state.metrics.record_error(
            "relay-server::blossom",
            ErrorCode::RelayFailClosedMisconfigured,
        );
        return err.into_response();
    }
    if !is_canonical_lower_hex(&raw_sha256, 64) {
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::BAD_REQUEST,
            ErrorCode::BlossomHashMismatch,
        )
        .into_response();
    }
    let sha256 = raw_sha256;
    let expected_path = format!("/blossom/{sha256}");

    // SEC-P4S1-07 & ADR-0004 §4.2 #4: Require authenticated `BUD-11` member auth BEFORE DB lookup
    // on ALL storage classes (eliminating unauth class/existence oracle while preserving `0` pubkey
    // correlation on Class B-2 capability-token deletion)!
    let (caller_pk, roles) =
        match authenticate_blossom_member(&headers, &state, "DELETE", &expected_path, None).await {
            Ok(ok) => ok,
            Err(err) => {
                record_nip98_auth_err(&state, "relay-server::blossom", err.0);
                return err.into_response();
            }
        };

    let row = match state
        .pool
        .fetch_optional(
            "SELECT storage_class, uploader_pubkey, delete_token_hash FROM blossom_blobs WHERE sha256 = ?1 LIMIT 1",
            &[BindParam::Text(&sha256)],
        )
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::RelayUnreachable,
            )
            .into_response()
        }
    };

    let Ok(storage_class) = row.try_get_string("storage_class") else {
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        )
        .into_response();
    };
    let now = state.clock.now_unix();

    if storage_class == "B-2" {
        // SEC-P3-01: Zero-correlation capability-token deletion (`SHA256(token) == delete_token_hash`, 0 pubkey lookup!)
        let Ok(stored_hash) = row.try_get_opt_string("delete_token_hash") else {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::RelayUnreachable,
            )
            .into_response();
        };
        let raw_token_hex = headers
            .get("x-delete-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let Ok(token_bytes) = hex::decode(raw_token_hex) else {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::FORBIDDEN,
                ErrorCode::BlossomDeleteTokenInvalid,
            )
            .into_response();
        };
        let Ok(token_arr): Result<[u8; 32], _> = token_bytes.try_into() else {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::FORBIDDEN,
                ErrorCode::BlossomDeleteTokenInvalid,
            )
            .into_response();
        };
        let Some(ref expected_hash) = stored_hash else {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::FORBIDDEN,
                ErrorCode::BlossomDeleteTokenInvalid,
            )
            .into_response();
        };
        if let Err(err) = verify_delete_capability_token(&token_arr, expected_hash, "blossom-del") {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::FORBIDDEN,
                err.code,
            )
            .into_response();
        }
    } else {
        // Class A / B-1: requires uploader or Steward auth
        let Ok(uploader) = row.try_get_opt_string("uploader_pubkey") else {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::RelayUnreachable,
            )
            .into_response();
        };
        let is_owner_or_steward =
            uploader.as_deref() == Some(caller_pk.as_str()) || roles.iter().any(|r| r.is_steward());
        if !is_owner_or_steward {
            return recorded_auth_err(
                &state,
                "relay-server::blossom",
                StatusCode::FORBIDDEN,
                ErrorCode::RelayChannelAclDenied,
            )
            .into_response();
        }
    }

    // CR-P4S1-01: Atomic transaction for blob delete + immutable Tombstone Ledger (`0` swallowed errors!)
    let Ok(mut tx) = state.pool.begin().await else {
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::RelayUnreachable,
        )
        .into_response();
    };
    if tx
        .execute(
            "DELETE FROM blossom_blobs WHERE sha256 = ?1",
            &[BindParam::Text(&sha256)],
        )
        .await
        .is_err()
    {
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::RelayUnreachable,
        )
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
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::RelayUnreachable,
        )
        .into_response();
    }
    if tx.commit().await.is_err() {
        return recorded_auth_err(
            &state,
            "relay-server::blossom",
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::RelayUnreachable,
        )
        .into_response();
    }

    (StatusCode::OK, Json(serde_json::json!({ "deleted": sha256 }))).into_response()
}

// =========================================================================
// Phase 4 Slice 5: 7-Point NIP-57 kind:9735 Verifier, NIP-01 Replaceable kind:0,
// Authenticated `PUT /api/v1/handles/{slot}` & Public Discovery Routes
// (`SEC-P4S5-01`..`SEC-P4S5-10`)
// =========================================================================

fn send_zap_invalid(state: &RelayAppState, tx: &mpsc::Sender<String>, event_id: &str) {
    state.metrics.record_error(
        "relay-server::ws_transport",
        ErrorCode::WalletZapReceiptInvalid,
    );
    let _ = tx.try_send(
        serde_json::json!([
            "OK",
            event_id,
            false,
            format!("blocked: {}", ErrorCode::WalletZapReceiptInvalid.as_str())
        ])
        .to_string(),
    );
}

/// 7-Point Cryptographic `kind: 9735` NIP-57 Zap Receipt Verifier (`SEC-P4S5-01`, `SEC-P4S5-02`).
/// Uniform failure response (`WALLET_ZAP_RECEIPT_INVALID`) guarantees zero existence/channel oracles!
async fn handle_zap_receipt_9735(
    state: &RelayAppState,
    ev: &NostrEventEnvelope,
    authed_pk: &str,
    peer_kind: WsPeerKind,
    now_unix: i64,
    tx: &mpsc::Sender<String>,
) {
    // 1. Verify outer kind:9735 BIP-340 Schnorr signature
    if verify_nostr_event_signature(ev, "ws-9735-sig").is_err() {
        send_zap_invalid(state, tx, &ev.id);
        return;
    }

    // 2. Resolve recipient_pk and authoritative pinned LNURL signer pubkey strictly from server state
    let p_tags = ev.tag_values("p");
    if p_tags.len() != 1 || !is_canonical_lower_hex(p_tags[0], 64) {
        send_zap_invalid(state, tx, &ev.id);
        return;
    }
    let recipient_pk = p_tags[0];

    let Some((recipient_roles, recipient_policy)) = state.subscriptions.get_member_acl(recipient_pk)
    else {
        send_zap_invalid(state, tx, &ev.id);
        return;
    };

    // Resolve recipient's active handle row(s) from `community_handles` and determine server-pinned
    // dual-domain signer (`SEC-P4S5-02`, `ARCH-M2S3-001` §1.5) strictly from server config.
    let active_handle_domains: Vec<String> = match state
        .pool
        .fetch_all(
            "SELECT lnurl_domain FROM community_handles WHERE pubkey_hex64 = ?1 AND status = 'active'",
            &[BindParam::Text(recipient_pk)],
        )
        .await
    {
        Ok(rows) => rows
            .into_iter()
            .filter_map(|r| r.try_get_string("lnurl_domain").ok())
            .map(|d| d.trim().to_ascii_lowercase())
            .collect(),
        Err(_) => {
            send_zap_invalid(state, tx, &ev.id);
            return;
        }
    };

    let community_signer_opt = state
        .config
        .lnurl_profile
        .as_ref()
        .filter(|lp| lp.mode != CommunityLnurlMode::SharedFallbackDomain)
        .map(|lp| {
            (
                lp.authoritative_lnurl_nostr_pubkey.as_str(),
                lp.mode != CommunityLnurlMode::SelfHostedCommunityLnurl,
                lp.lnurl_domain.as_str(),
            )
        });

    let platform_signer_opt = state
        .config
        .platform_lnurl_nostr_pubkey
        .as_deref()
        .or_else(|| {
            state
                .config
                .lnurl_profile
                .as_ref()
                .filter(|lp| lp.mode == CommunityLnurlMode::SharedFallbackDomain)
                .map(|lp| lp.authoritative_lnurl_nostr_pubkey.as_str())
        });

    let has_community_alias_handle = community_signer_opt.is_some_and(|(_, _, comm_dom)| {
        active_handle_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(comm_dom))
    });
    let has_only_non_community_handle =
        !active_handle_domains.is_empty() && !has_community_alias_handle;

    let (pinned_signer, is_external_lnurl) =
        if let Some((comm_pk, comm_is_external, _)) = community_signer_opt.filter(|(comm_pk, _, _)| {
            !has_only_non_community_handle && ev.pubkey.as_str() == *comm_pk
        }) {
            (comm_pk, comm_is_external)
        } else if let Some(plat_pk) =
            platform_signer_opt.filter(|plat_pk| ev.pubkey.as_str() == *plat_pk)
        {
            (plat_pk, true)
        } else {
            send_zap_invalid(state, tx, &ev.id);
            return;
        };

    // 3. Resolve optional target event (`e`-tag and/or `a`-tag) against positive zappable-kind allowlist
    let e_tags = ev.tag_values("e");
    let a_tags = ev.tag_values("a");
    if e_tags.len() > 1 || a_tags.len() > 1 {
        send_zap_invalid(state, tx, &ev.id);
        return;
    }

    let mut target_event_id: Option<String> = None;
    let mut target_scope: Option<String> = None;
    let mut target_meta_from_e: Option<(u16, String, Option<String>, Option<String>)> = None;

    if let Some(&e_id) = e_tags.first() {
        if !is_canonical_lower_hex(e_id, 64) {
            send_zap_invalid(state, tx, &ev.id);
            return;
        }
        if is_tombstoned(&state.pool, TombstoneArtifactType::Event, e_id, "ws-9735-e-tomb")
            .await
            .unwrap_or(true)
        {
            send_zap_invalid(state, tx, &ev.id);
            return;
        }
        let row = state
            .pool
            .fetch_optional(
                "SELECT pubkey, kind, tags_json, channel_scope FROM nostr_events \
                 WHERE id = ?1 AND (expiration_unix IS NULL OR expiration_unix > ?2) LIMIT 1",
                &[BindParam::Text(e_id), BindParam::I64(now_unix)],
            )
            .await;
        let Ok(Some(row)) = row else {
            send_zap_invalid(state, tx, &ev.id);
            return;
        };
        let Ok(t_kind_i32) = row.try_get_i32("kind") else {
            send_zap_invalid(state, tx, &ev.id);
            return;
        };
        let Ok(t_kind) = u16::try_from(t_kind_i32) else {
            send_zap_invalid(state, tx, &ev.id);
            return;
        };
        if !is_zappable_kind(t_kind) {
            send_zap_invalid(state, tx, &ev.id);
            return;
        }
        let (Ok(t_pubkey), Ok(t_tags_json), Ok(t_scope)) = (
            row.try_get_string("pubkey"),
            row.try_get_string("tags_json"),
            row.try_get_opt_string("channel_scope"),
        ) else {
            send_zap_invalid(state, tx, &ev.id);
            return;
        };
        let t_tags: Vec<Vec<String>> = serde_json::from_str(&t_tags_json).unwrap_or_default();
        let t_d = t_tags
            .iter()
            .find(|t| t.first().map(String::as_str) == Some("d") && t.len() >= 2)
            .and_then(|t| t.get(1))
            .cloned();
        target_event_id = Some(e_id.to_string());
        target_scope = t_scope.clone();
        target_meta_from_e = Some((t_kind, t_pubkey, t_d, t_scope));
    }

    if let Some(&coord) = a_tags.first() {
        let Some((a_kind, a_pk, a_d)) = parse_addressable_coord(coord) else {
            send_zap_invalid(state, tx, &ev.id);
            return;
        };
        if !is_zappable_addressable_kind(a_kind) {
            send_zap_invalid(state, tx, &ev.id);
            return;
        }
        let rows = state
            .pool
            .fetch_all(
                "SELECT id, tags_json, channel_scope FROM nostr_events \
                 WHERE kind = ?1 AND pubkey = ?2 \
                   AND (expiration_unix IS NULL OR expiration_unix > ?3) \
                 ORDER BY created_at DESC, id ASC",
                &[
                    BindParam::I32(i32::from(a_kind)),
                    BindParam::Text(a_pk),
                    BindParam::I64(now_unix),
                ],
            )
            .await;
        let Ok(rows) = rows else {
            send_zap_invalid(state, tx, &ev.id);
            return;
        };
        let mut matched_a: Option<(String, Option<String>)> = None;
        for row in rows {
            let Ok(row_id) = row.try_get_string("id") else {
                continue;
            };
            if is_tombstoned(&state.pool, TombstoneArtifactType::Event, &row_id, "ws-9735-a-tomb")
                .await
                .unwrap_or(true)
            {
                continue;
            }
            let Ok(tags_json) = row.try_get_string("tags_json") else {
                continue;
            };
            let tags: Vec<Vec<String>> = serde_json::from_str(&tags_json).unwrap_or_default();
            let has_d = tags
                .iter()
                .any(|t| t.len() >= 2 && t[0] == "d" && t[1] == a_d);
            if has_d {
                let Ok(sc) = row.try_get_opt_string("channel_scope") else {
                    continue;
                };
                matched_a = Some((row_id, sc));
                break;
            }
        }
        let Some((a_ev_id, a_scope)) = matched_a else {
            send_zap_invalid(state, tx, &ev.id);
            return;
        };
        if let Some((e_kind, ref e_pk, ref e_d, ref e_scope)) = target_meta_from_e {
            if e_kind != a_kind
                || e_pk != a_pk
                || e_d.as_deref() != Some(a_d)
                || e_scope != &a_scope
            {
                send_zap_invalid(state, tx, &ev.id);
                return;
            }
        } else {
            target_event_id = Some(a_ev_id);
            target_scope = a_scope;
        }
    }

    let is_restricted_channel = target_scope
        .as_deref()
        .is_some_and(|s| !matches!(s, "general" | "announcements" | "discounts"));

    // 4. Core NIP-57 envelope, BOLT11 Bech32/description_hash/preimage, exact-length relays & Zero-GPS check
    let Ok((verified, inner_req, _bolt11)) = verify_local_zap_receipt_envelope(
        ev,
        pinned_signer,
        &state.config.boot.canonical_wss_url,
        is_restricted_channel,
        is_external_lnurl,
        "ws-9735",
    ) else {
        send_zap_invalid(state, tx, &ev.id);
        return;
    };

    // 5. Verify embedded kind:9734 BIP-340 Schnorr signature
    if verify_nostr_event_signature(&inner_req, "ws-9734-sig").is_err() {
        send_zap_invalid(state, tx, &ev.id);
        return;
    }

    // 6. Verify sender is an active member, submitter authorization, and tri-party channel ACL!
    let Some((sender_roles, sender_policy)) =
        state.subscriptions.get_member_acl(&verified.sender_pubkey)
    else {
        send_zap_invalid(state, tx, &ev.id);
        return;
    };

    let submitter_authorized = match peer_kind {
        WsPeerKind::ModeAZapPublisher => true,
        WsPeerKind::AdmittedMember => {
            authed_pk == verified.sender_pubkey || authed_pk == verified.recipient_pubkey
        }
    };
    if !submitter_authorized {
        send_zap_invalid(state, tx, &ev.id);
        return;
    }

    if let Some(ref sc) = target_scope {
        if !can_read_channel(sc, &sender_roles, &sender_policy)
            || !can_read_channel(sc, &recipient_roles, &recipient_policy)
        {
            send_zap_invalid(state, tx, &ev.id);
            return;
        }
        if peer_kind == WsPeerKind::AdmittedMember {
            let Some((sub_roles, sub_policy)) = state.subscriptions.get_member_acl(authed_pk)
            else {
                send_zap_invalid(state, tx, &ev.id);
                return;
            };
            if !can_read_channel(sc, &sub_roles, &sub_policy) {
                send_zap_invalid(state, tx, &ev.id);
                return;
            }
        }
    }

    if is_tombstoned(&state.pool, TombstoneArtifactType::Event, &ev.id, "ws-9735-tomb")
        .await
        .unwrap_or(true)
    {
        send_zap_invalid(state, tx, &ev.id);
        return;
    }

    let Ok(tags_json) = serde_json::to_string(&ev.tags) else {
        send_zap_invalid(state, tx, &ev.id);
        return;
    };
    let Ok(amount_msat_i64) = i64::try_from(verified.amount_msat) else {
        send_zap_invalid(state, tx, &ev.id);
        return;
    };

    // 7. Single-tx payment_hash dedup + nostr_events persistence with inherited channel_scope!
    let Ok(mut tx_db) = state.pool.begin().await else {
        send_zap_invalid(state, tx, &ev.id);
        return;
    };

    let existing_receipt = tx_db
        .fetch_optional_scalar_string(
            "SELECT receipt_event_id FROM zap_receipt_payments WHERE payment_hash = ?1 LIMIT 1",
            &[BindParam::Text(&verified.payment_hash_hex)],
        )
        .await;

    match existing_receipt {
        Ok(Some(existing_id)) if existing_id == ev.id => {
            // Identical receipt re-submitted (e.g. both sender & recipient relayed): idempotent OK!
            let _ = tx_db.rollback().await;
            let _ = tx.try_send(serde_json::json!(["OK", ev.id, true, ""]).to_string());
            return;
        }
        Ok(Some(_)) | Err(_) => {
            // Different event ID reusing an existing payment_hash -> anti-inflation REJECT!
            let _ = tx_db.rollback().await;
            send_zap_invalid(state, tx, &ev.id);
            return;
        }
        Ok(None) => {}
    }

    if tx_db
        .execute(
            "INSERT INTO zap_receipt_payments \
             (payment_hash, receipt_event_id, target_event_id, recipient_pubkey, amount_msat, created_at_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            &[
                BindParam::Text(&verified.payment_hash_hex),
                BindParam::Text(&ev.id),
                BindParam::OptText(target_event_id.as_deref()),
                BindParam::Text(&verified.recipient_pubkey),
                BindParam::I64(amount_msat_i64),
                BindParam::I64(now_unix),
            ],
        )
        .await
        .is_err()
    {
        let _ = tx_db.rollback().await;
        send_zap_invalid(state, tx, &ev.id);
        return;
    }

    if tx_db
        .execute(
            "INSERT INTO nostr_events \
             (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL) \
             ON CONFLICT (id) DO NOTHING",
            &[
                BindParam::Text(&ev.id),
                BindParam::Text(&ev.pubkey),
                BindParam::I64(ev.created_at),
                BindParam::I32(i32::from(ev.kind)),
                BindParam::Text(&tags_json),
                BindParam::Text(&ev.content),
                BindParam::Text(&ev.sig),
                BindParam::OptText(target_scope.as_deref()),
            ],
        )
        .await
        .is_err()
    {
        let _ = tx_db.rollback().await;
        send_zap_invalid(state, tx, &ev.id);
        return;
    }

    if tx_db.commit().await.is_err() {
        send_zap_invalid(state, tx, &ev.id);
        return;
    }

    let _ = tx.try_send(serde_json::json!(["OK", ev.id, true, ""]).to_string());

    // Broadcast ONLY to members authorized for inherited target_scope (`SEC-P4S5-01` / `NEG-13`)!
    state.subscriptions.broadcast_authorized_event(
        &state.config.community_slug,
        ev,
        target_scope.as_deref(),
    );
}

fn send_ws_unreachable(state: &RelayAppState, tx: &mpsc::Sender<String>, event_id: &str) {
    state
        .metrics
        .record_error("relay-server::ws_transport", ErrorCode::RelayUnreachable);
    let _ = tx.try_send(
        serde_json::json!([
            "OK",
            event_id,
            false,
            format!("error: {}", ErrorCode::RelayUnreachable.as_str())
        ])
        .to_string(),
    );
}

fn relay_unreachable_response(state: &RelayAppState) -> Response {
    recorded_auth_err(
        state,
        "relay-server::handles",
        StatusCode::INTERNAL_SERVER_ERROR,
        ErrorCode::RelayUnreachable,
    )
    .into_response()
}

/// Canonical NIP-01 Replaceable `kind: 0` Profile Metadata handler (`SEC-P4S5-05`, `SEC-P4S5-09`):
/// enforces `validate_profile_metadata`, strictly newer `created_at` (or tie-break `new.id < old.id`),
/// unbacked reserved-handle rejection (`WALLET_BACKUP_REQUIRED`), and atomic Shop
/// `pinned_payout_target` + `payout_target_updated_at_unix` synchronization with zero silent DB errors!
async fn handle_replaceable_kind0(
    state: &RelayAppState,
    ev: &NostrEventEnvelope,
    authed_pk: &str,
    roles: &[CommunityRole],
    now_unix: i64,
    tx: &mpsc::Sender<String>,
) {
    let Ok(meta) = serde_json::from_str::<NostrProfileMetadata>(&ev.content) else {
        state.metrics.record_error(
            "relay-server::ws_transport",
            ErrorCode::ProfileMetadataInvalid,
        );
        let _ = tx.try_send(
            serde_json::json!([
                "OK",
                ev.id,
                false,
                format!("blocked: {}", ErrorCode::ProfileMetadataInvalid.as_str())
            ])
            .to_string(),
        );
        return;
    };

    if let Err(err) = validate_profile_metadata(
        &meta,
        RelayScope::LocalCommunity,
        Some(&state.config.blossom_url),
        "ws-kind0",
    ) {
        state
            .metrics
            .record_error("relay-server::ws_transport", err.code);
        let _ = tx.try_send(
            serde_json::json!([
                "OK",
                ev.id,
                false,
                format!("blocked: {}", err.code.as_str())
            ])
            .to_string(),
        );
        return;
    }

    let normalized_lud16 = meta
        .lud16
        .as_deref()
        .map(|raw| raw.trim().to_ascii_lowercase());

    let Ok(tags_json) = serde_json::to_string(&ev.tags) else {
        send_ws_unreachable(state, tx, &ev.id);
        return;
    };

    let Ok(mut tx_db) = state.pool.begin().await else {
        send_ws_unreachable(state, tx, &ev.id);
        return;
    };

    // SEC-P4S5-CODE-04: Reject non-null `meta.lud16` matching a `reserved_pending_backup` handle row for `authed_pk`!
    if let Some(ref lud16_norm) = normalized_lud16 {
        if let Some((user, domain)) = lud16_norm.split_once('@') {
            let reserved_match = match tx_db
                .fetch_optional_scalar_i32(
                    "SELECT 1 FROM community_handles \
                     WHERE pubkey_hex64 = ?1 \
                       AND status = 'reserved_pending_backup' \
                       AND lower(handle_normalized) = ?2 \
                       AND lower(lnurl_domain) = ?3 \
                     LIMIT 1",
                    &[
                        BindParam::Text(authed_pk),
                        BindParam::Text(user),
                        BindParam::Text(domain),
                    ],
                )
                .await
            {
                Ok(opt) => opt,
                Err(_) => {
                    let _ = tx_db.rollback().await;
                    send_ws_unreachable(state, tx, &ev.id);
                    return;
                }
            };
            if reserved_match.is_some() {
                let _ = tx_db.rollback().await;
                state.metrics.record_error(
                    "relay-server::ws_transport",
                    ErrorCode::WalletBackupRequired,
                );
                let _ = tx.try_send(
                    serde_json::json!([
                        "OK",
                        ev.id,
                        false,
                        format!("error: {}", ErrorCode::WalletBackupRequired.as_str())
                    ])
                    .to_string(),
                );
                return;
            }
        }
    }

    let existing = tx_db
        .fetch_optional(
            "SELECT id, created_at FROM nostr_events WHERE kind = 0 AND pubkey = ?1 \
             ORDER BY created_at DESC, id ASC LIMIT 1",
            &[BindParam::Text(authed_pk)],
        )
        .await;

    match existing {
        Ok(Some(row)) => {
            let (Ok(old_id), Ok(old_ts)) = (row.try_get_string("id"), row.try_get_i64("created_at"))
            else {
                let _ = tx_db.rollback().await;
                send_ws_unreachable(state, tx, &ev.id);
                return;
            };
            let is_newer =
                ev.created_at > old_ts || (ev.created_at == old_ts && ev.id < old_id);
            if !is_newer {
                let _ = tx_db.rollback().await;
                let _ = tx.try_send(
                    serde_json::json!([
                        "OK",
                        ev.id,
                        false,
                        "duplicate: stale replaceable kind:0 ignored"
                    ])
                    .to_string(),
                );
                return;
            }
        }
        Ok(None) => {}
        Err(_) => {
            let _ = tx_db.rollback().await;
            send_ws_unreachable(state, tx, &ev.id);
            return;
        }
    }

    if tx_db
        .execute(
            "DELETE FROM nostr_events WHERE kind = 0 AND pubkey = ?1",
            &[BindParam::Text(authed_pk)],
        )
        .await
        .is_err()
    {
        let _ = tx_db.rollback().await;
        send_ws_unreachable(state, tx, &ev.id);
        return;
    }

    if tx_db
        .execute(
            "INSERT INTO nostr_events \
             (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
             VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, NULL, NULL)",
            &[
                BindParam::Text(&ev.id),
                BindParam::Text(&ev.pubkey),
                BindParam::I64(ev.created_at),
                BindParam::Text(&tags_json),
                BindParam::Text(&ev.content),
                BindParam::Text(&ev.sig),
            ],
        )
        .await
        .is_err()
    {
        let _ = tx_db.rollback().await;
        send_ws_unreachable(state, tx, &ev.id);
        return;
    }

    // Atomic Shop pinned_payout_target & payout_target_updated_at_unix sync (`SEC-P4S5-05`, `CR-P4S5-01`, `CR-P4S5-04`)
    if roles.contains(&CommunityRole::VerifiedMerchant) {
        if let Some(ref lud16_norm) = normalized_lud16 {
            if let Some((user, domain)) = lud16_norm.split_once('@') {
                let canonical_target = format!("https://{domain}/.well-known/lnurlp/{user}");
                let current_pin: Option<String> = match tx_db
                    .fetch_optional_scalar_opt_string(
                        "SELECT pinned_payout_target FROM community_members WHERE pubkey_hex64 = ?1 LIMIT 1",
                        &[BindParam::Text(authed_pk)],
                    )
                    .await
                {
                    Ok(opt) => opt.flatten(),
                    Err(_) => {
                        let _ = tx_db.rollback().await;
                        send_ws_unreachable(state, tx, &ev.id);
                        return;
                    }
                };
                if current_pin.as_deref() != Some(canonical_target.as_str())
                    && tx_db
                        .execute(
                            "UPDATE community_members \
                             SET pinned_payout_target = ?1, payout_target_updated_at_unix = ?2, updated_at_unix = ?2 \
                             WHERE pubkey_hex64 = ?3",
                            &[
                                BindParam::Text(&canonical_target),
                                BindParam::I64(now_unix),
                                BindParam::Text(authed_pk),
                            ],
                        )
                        .await
                        .is_err()
                {
                    let _ = tx_db.rollback().await;
                    send_ws_unreachable(state, tx, &ev.id);
                    return;
                }
            }
        }
    }

    if tx_db.commit().await.is_err() {
        send_ws_unreachable(state, tx, &ev.id);
        return;
    }

    let _ = tx.try_send(serde_json::json!(["OK", ev.id, true, ""]).to_string());
    state
        .subscriptions
        .broadcast_authorized_event(&state.config.community_slug, ev, None);
}

/// Canonical NIP-99 Parameterized Replaceable `kind: 30402` handler (`SEC-FT2-02`):
/// enforces `validate_market_listing_30402`, opens ONE atomic SQLite transaction scoped strictly
/// to `(kind = 30402, pubkey = authed_pk, d-tag)`, selects canonical winner by `(created_at DESC,
/// id ASC)`, rejects stale or identical `ev.id`, deletes superseded rows, inserts preserving real
/// `channel_scope` and `expiration_unix`, records accepted `#discounts` promos in volatile
/// `merchant_promo_broadcasts_24h`, and broadcasts with `scope.as_deref()`!
async fn handle_parameterized_replaceable_30402(
    state: &RelayAppState,
    ev: &NostrEventEnvelope,
    authed_pk: &str,
    expiration_unix: Option<i64>,
    now_unix: i64,
    is_verified_merchant_promo: bool,
    tx: &mpsc::Sender<String>,
) {
    if let Err(err) = validate_market_listing_30402(
        ev,
        Some(&state.config.blossom_url),
        "ws-kind30402",
    ) {
        state
            .metrics
            .record_error("relay-server::ws_transport", err.code);
        let _ = tx.try_send(
            serde_json::json!([
                "OK",
                ev.id,
                false,
                format!("blocked: {}", err.code.as_str())
            ])
            .to_string(),
        );
        return;
    }

    let d_tags: Vec<&Vec<String>> = ev
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("d"))
        .collect();
    if d_tags.len() > 1 {
        state.metrics.record_error(
            "relay-server::ws_transport",
            ErrorCode::MarketplaceListingTypeInvalid,
        );
        let _ = tx.try_send(
            serde_json::json!([
                "OK",
                ev.id,
                false,
                format!("blocked: {}", ErrorCode::MarketplaceListingTypeInvalid.as_str())
            ])
            .to_string(),
        );
        return;
    }
    let d_val_opt: Option<&str> = d_tags.first().and_then(|t| t.get(1).map(String::as_str));

    let Ok(tags_json) = serde_json::to_string(&ev.tags) else {
        send_ws_unreachable(state, tx, &ev.id);
        return;
    };
    let scope = extract_event_channel_scopes(ev)
        .first()
        .map(|s| (*s).to_string());

    let Ok(mut tx_db) = state.pool.begin().await else {
        send_ws_unreachable(state, tx, &ev.id);
        return;
    };

    let inserted_rows: u64 = if let Some(d_val) = d_val_opt {
        let existing_rows = match tx_db
            .fetch_all(
                "SELECT id, created_at, tags_json FROM nostr_events WHERE kind = 30402 AND pubkey = ?1",
                &[BindParam::Text(authed_pk)],
            )
            .await
        {
            Ok(rows) => rows,
            Err(_) => {
                let _ = tx_db.rollback().await;
                send_ws_unreachable(state, tx, &ev.id);
                return;
            }
        };

        let mut matching_rows: Vec<(String, i64)> = Vec::new();
        for row in existing_rows {
            let Ok(row_tags_json) = row.try_get_string("tags_json") else {
                continue;
            };
            let Ok(row_tags) = serde_json::from_str::<Vec<Vec<String>>>(&row_tags_json) else {
                continue;
            };
            let matches_d = row_tags
                .iter()
                .any(|t| t.len() >= 2 && t[0] == "d" && t[1] == d_val);
            if matches_d {
                let (Ok(row_id), Ok(row_ts)) =
                    (row.try_get_string("id"), row.try_get_i64("created_at"))
                else {
                    continue;
                };
                matching_rows.push((row_id, row_ts));
            }
        }

        if !matching_rows.is_empty() {
            let mut best_ts = matching_rows[0].1;
            let mut best_id = matching_rows[0].0.as_str();
            for (rid, rts) in matching_rows.iter().skip(1) {
                if *rts > best_ts || (*rts == best_ts && rid.as_str() < best_id) {
                    best_ts = *rts;
                    best_id = rid.as_str();
                }
            }
            let is_newer =
                ev.created_at > best_ts || (ev.created_at == best_ts && ev.id.as_str() < best_id);
            if !is_newer {
                let _ = tx_db.rollback().await;
                let _ = tx.try_send(
                    serde_json::json!([
                        "OK",
                        ev.id,
                        false,
                        "duplicate: stale replaceable kind:30402 ignored"
                    ])
                    .to_string(),
                );
                return;
            }

            for (old_id, _) in &matching_rows {
                if tx_db
                    .execute(
                        "DELETE FROM nostr_events WHERE kind = 30402 AND pubkey = ?1 AND id = ?2",
                        &[BindParam::Text(authed_pk), BindParam::Text(old_id)],
                    )
                    .await
                    .is_err()
                {
                    let _ = tx_db.rollback().await;
                    send_ws_unreachable(state, tx, &ev.id);
                    return;
                }
            }
        }

        match tx_db
            .execute(
                "INSERT INTO nostr_events \
                 (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, 30402, ?4, ?5, ?6, ?7, ?8)",
                &[
                    BindParam::Text(&ev.id),
                    BindParam::Text(&ev.pubkey),
                    BindParam::I64(ev.created_at),
                    BindParam::Text(&tags_json),
                    BindParam::Text(&ev.content),
                    BindParam::Text(&ev.sig),
                    BindParam::OptText(scope.as_deref()),
                    BindParam::OptI64(expiration_unix),
                ],
            )
            .await
        {
            Ok(rows_affected) => rows_affected,
            Err(_) => {
                let _ = tx_db.rollback().await;
                send_ws_unreachable(state, tx, &ev.id);
                return;
            }
        }
    } else {
        match tx_db
            .execute(
                "INSERT INTO nostr_events \
                 (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, 30402, ?4, ?5, ?6, ?7, ?8) \
                 ON CONFLICT (id) DO NOTHING",
                &[
                    BindParam::Text(&ev.id),
                    BindParam::Text(&ev.pubkey),
                    BindParam::I64(ev.created_at),
                    BindParam::Text(&tags_json),
                    BindParam::Text(&ev.content),
                    BindParam::Text(&ev.sig),
                    BindParam::OptText(scope.as_deref()),
                    BindParam::OptI64(expiration_unix),
                ],
            )
            .await
        {
            Ok(rows_affected) => rows_affected,
            Err(_) => {
                let _ = tx_db.rollback().await;
                send_ws_unreachable(state, tx, &ev.id);
                return;
            }
        }
    };

    if tx_db.commit().await.is_err() {
        send_ws_unreachable(state, tx, &ev.id);
        return;
    }

    if inserted_rows > 0 && is_verified_merchant_promo {
        state.record_merchant_promo_broadcast(authed_pk, now_unix);
    }

    let _ = tx.try_send(serde_json::json!(["OK", ev.id, true, ""]).to_string());
    if inserted_rows > 0 {
        state.subscriptions.broadcast_authorized_event(
            &state.config.community_slug,
            ev,
            scope.as_deref(),
        );
    }
}

/// Extracts the per-client IP key strictly trusting the **rightmost** `X-Forwarded-For` hop ONLY
/// when the direct TCP peer socket (`ConnectInfo<SocketAddr>`) is either a loopback reverse proxy
/// (`127.0.0.1` / `::1`) OR matches the explicit opt-in single pinned `trusted_proxy_ip`
/// (`SEC-P4S5-07`, `SEC-P4S5-CODE-01`, `SEC-P5S1-02`, `OPS-P5S1-04`). Untrusted `X-Forwarded-For`
/// headers from any other peer or spoofed left-side hops are ignored!
pub(crate) fn extract_public_discovery_ip_key(
    headers: &HeaderMap,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    trusted_proxy_ip: Option<IpAddr>,
) -> String {
    match connect_info {
        Some(ConnectInfo(addr))
            if addr.ip().is_loopback()
                || trusted_proxy_ip.is_some_and(|trusted| trusted == addr.ip()) =>
        {
            if let Some(xff) = headers
                .get_all("x-forwarded-for")
                .iter()
                .next_back()
                .and_then(|v| v.to_str().ok())
            {
                if let Some(rightmost_hop) = xff.rsplit(',').next().map(str::trim) {
                    if let Ok(parsed_ip) = rightmost_hop.parse::<IpAddr>() {
                        return parsed_ip.to_string();
                    }
                }
            }
            addr.ip().to_string()
        }
        Some(ConnectInfo(addr)) => addr.ip().to_string(),
        None => "direct-local".to_string(),
    }
}

#[derive(Deserialize)]
struct NostrJsonQuery {
    name: Option<String>,
}

/// Zero-enumeration `GET /.well-known/nostr.json` (`SEC-P4S5-07`):
/// - Opt-in via `expose_public_nip05` (defaults to `false`)
/// - Resolves ONLY `status == 'active'` non-banned members on exact `?name=<handle>`
/// - Uniform `200 OK {"names":{}}` for missing/unknown/reserved/banned/malformed queries
/// - Guarded by bounded volatile RAM IP rate limiter with loopback/pinned-proxy `X-Forwarded-For`.
async fn well_known_nostr_json_handler(
    State(state): State<Arc<RelayAppState>>,
    Query(query): Query<NostrJsonQuery>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ip_key = extract_public_discovery_ip_key(
        &headers,
        connect_info.map(|Extension(ci)| ci),
        state.trusted_proxy_ip,
    );
    let now = state.clock.now_unix();
    let allowed = state
        .public_discovery_ip_limiter
        .lock()
        .is_ok_and(|mut lim| lim.try_consume(&ip_key, now));
    if !allowed {
        return recorded_auth_err(
            &state,
            "relay-server::discovery",
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RelayRateLimited,
        )
        .into_response();
    }

    let cors_headers = [(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    )];
    let empty_response = || {
        (
            StatusCode::OK,
            cors_headers.clone(),
            Json(serde_json::json!({ "names": {} })),
        )
            .into_response()
    };

    let expose = state
        .config
        .lnurl_profile
        .as_ref()
        .is_some_and(|p| p.expose_public_nip05);
    if !expose {
        return empty_response();
    }

    let Some(raw_name) = query.name.as_deref() else {
        return empty_response();
    };
    let Ok(norm_handle) = normalize_and_validate_handle(raw_name, "nostr-json") else {
        return empty_response();
    };

    let pubkey_opt = state
        .pool
        .fetch_optional_scalar_string(
            "SELECT h.pubkey_hex64 \
             FROM community_handles h \
             INNER JOIN community_members m ON h.pubkey_hex64 = m.pubkey_hex64 \
             WHERE h.handle_normalized = ?1 \
               AND h.status = 'active' \
               AND m.is_banned = 0 \
             LIMIT 1",
            &[BindParam::Text(&norm_handle)],
        )
        .await
        .ok()
        .flatten();

    let Some(pubkey) = pubkey_opt else {
        return empty_response();
    };

    (
        StatusCode::OK,
        cors_headers,
        Json(serde_json::json!({
            "names": { norm_handle: pubkey },
            "relays": {}
        })),
    )
        .into_response()
}

/// Mode A (`SelfHostedCommunityLnurl`) LUD-16 / NIP-57 discovery endpoint (`GET /.well-known/lnurlp/{handle}`):
/// serves strictly `status == 'active'` non-banned handles (`404` during `reserved_pending_backup` or ban!)
/// with `allowsNostr: true` and server-pinned `nostrPubkey` (`SEC-P4S5-02`, `SEC-P4S5-07`).
async fn well_known_lnurlp_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(raw_handle): Path<String>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ip_key = extract_public_discovery_ip_key(
        &headers,
        connect_info.map(|Extension(ci)| ci),
        state.trusted_proxy_ip,
    );
    let now = state.clock.now_unix();
    let allowed = state
        .public_discovery_ip_limiter
        .lock()
        .is_ok_and(|mut lim| lim.try_consume(&ip_key, now));
    if !allowed {
        return recorded_auth_err(
            &state,
            "relay-server::discovery",
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RelayRateLimited,
        )
        .into_response();
    }

    let Some(ref lp) = state.config.lnurl_profile else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if lp.mode != CommunityLnurlMode::SelfHostedCommunityLnurl {
        return StatusCode::NOT_FOUND.into_response();
    }

    let Ok(norm_handle) = normalize_and_validate_handle(&raw_handle, "lnurlp") else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let active_row = state
        .pool
        .fetch_optional_scalar_string(
            "SELECT h.pubkey_hex64 \
             FROM community_handles h \
             INNER JOIN community_members m ON h.pubkey_hex64 = m.pubkey_hex64 \
             WHERE h.handle_normalized = ?1 \
               AND h.status = 'active' \
               AND m.is_banned = 0 \
             LIMIT 1",
            &[BindParam::Text(&norm_handle)],
        )
        .await
        .ok()
        .flatten();

    if active_row.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }

    let identifier = format!("{norm_handle}@{}", lp.lnurl_domain);
    let metadata = serde_json::json!([
        ["text/identifier", identifier],
        ["text/plain", format!("Pay {norm_handle}@{}", lp.lnurl_domain)]
    ])
    .to_string();

    (
        StatusCode::OK,
        [(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        )],
        Json(serde_json::json!({
            "tag": "payRequest",
            "callback": format!("https://{}/lnurlp/{norm_handle}/callback", lp.lnurl_domain),
            "minSendable": state.config.lnurl_min_sendable_msats,
            "maxSendable": state.config.lnurl_max_sendable_msats,
            "metadata": metadata,
            "commentAllowed": 140u32,
            "allowsNostr": true,
            "nostrPubkey": lp.authoritative_lnurl_nostr_pubkey,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HandlePutRequest {
    handle: String,
    status: String,
}

/// Authenticated Handle Reservation / Activation / Rename endpoint (`PUT /api/v1/handles/{slot}` — `SEC-P4S5-09`):
/// - Single-use `NIP-98` (`kind: 27235`) bound strictly to `state.relay_https_origin` (NOT Blossom origin!)
/// - `slot` in `"personal" | "shop"`; `"shop"` strictly gated to active `VerifiedMerchant` (`ShopManager` / `CashierPos` rejected)
/// - Atomic eviction of expired `reserved_pending_backup` rows, `handle_skeleton` & `confusable_skeleton`
///   anti-squatting, `ProbationMember` `0` renames / `Neighbor+` `<= 2/30d`, `30d` privileged cooldowns,
///   server-pinned `lnurl_nostr_pubkey`, and atomic Shop `pinned_payout_target` + `payout_target_updated_at_unix` update!
async fn handle_put_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(raw_slot): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let slot = raw_slot.trim().to_ascii_lowercase();
    if !matches!(slot.as_str(), "personal" | "shop") {
        return recorded_auth_err(
            &state,
            "relay-server::handles",
            StatusCode::BAD_REQUEST,
            ErrorCode::HandleFormatInvalid,
        )
        .into_response();
    }

    let body_sha = sha256_hex(&body);
    let expected_path = format!("/api/v1/handles/{slot}");
    let (caller_pk, roles) = match authenticate_nip98_for_origin(
        &headers,
        &state,
        &state.relay_https_origin,
        "PUT",
        &expected_path,
        Some(&body_sha),
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            record_nip98_auth_err(&state, "relay-server::handles", err.0);
            return err.into_response();
        }
    };

    // Decision A1 / SEC-P4S5-05: Shop handle strictly Owner (`VerifiedMerchant`) only!
    if slot == "shop" && !roles.contains(&CommunityRole::VerifiedMerchant) {
        if roles.contains(&CommunityRole::ShopManager) {
            return recorded_auth_err(
                &state,
                "relay-server::handles",
                StatusCode::FORBIDDEN,
                ErrorCode::MerchantManagerPayoutEditForbidden,
            )
            .into_response();
        }
        if roles.contains(&CommunityRole::CashierPos) {
            return recorded_auth_err(
                &state,
                "relay-server::handles",
                StatusCode::FORBIDDEN,
                ErrorCode::MerchantPosPayoutEditForbidden,
            )
            .into_response();
        }
        return recorded_auth_err(
            &state,
            "relay-server::handles",
            StatusCode::FORBIDDEN,
            ErrorCode::RelayChannelAclDenied,
        )
        .into_response();
    }

    let Ok(req) = serde_json::from_slice::<HandlePutRequest>(&body) else {
        return recorded_auth_err(
            &state,
            "relay-server::handles",
            StatusCode::BAD_REQUEST,
            ErrorCode::HandleFormatInvalid,
        )
        .into_response();
    };
    if !matches!(req.status.as_str(), "reserved_pending_backup" | "active") {
        return recorded_auth_err(
            &state,
            "relay-server::handles",
            StatusCode::BAD_REQUEST,
            ErrorCode::HandleFormatInvalid,
        )
        .into_response();
    }

    let norm_handle = match normalize_and_validate_handle_for_community(
        &req.handle,
        Some(&state.config.community_slug),
        "handle-put",
    ) {
        Ok(h) => h,
        Err(err) => {
            let status = if err.code == ErrorCode::HandleReservedOrImpersonation {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            };
            return recorded_auth_err(&state, "relay-server::handles", status, err.code)
                .into_response();
        }
    };

    let skel = handle_skeleton(&norm_handle);
    let conf = confusable_skeleton(&norm_handle);
    let now = state.clock.now_unix();
    let caller_is_owner_or_board = roles
        .iter()
        .any(|r| matches!(r, CommunityRole::Owner | CommunityRole::BoardAdmin));
    let caller_is_privileged = roles
        .iter()
        .any(|r| r.is_steward() || *r == CommunityRole::VerifiedMerchant);
    let caller_is_probation_only = roles.iter().all(|r| *r == CommunityRole::ProbationMember);

    let (lnurl_domain, pinned_lnurl_pk) = match state.config.lnurl_profile {
        Some(ref lp) => (
            lp.lnurl_domain.clone(),
            Some(lp.authoritative_lnurl_nostr_pubkey.clone()),
        ),
        None => (DEFAULT_FALLBACK_LNURL_DOMAIN.to_string(), None),
    };

    let Ok(mut tx) = state.pool.begin().await else {
        return relay_unreachable_response(&state);
    };

    // 1. Atomically evict expired `reserved_pending_backup` rows first (`SEC-P4S5-04`)
    if tx
        .execute(
            "DELETE FROM community_handles \
             WHERE status = 'reserved_pending_backup' \
               AND reserved_until_unix IS NOT NULL \
               AND reserved_until_unix <= ?1",
            &[BindParam::I64(now)],
        )
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return relay_unreachable_response(&state);
    }

    // 2. Check 30-day `released_handle_cooldowns` against handle_skeleton AND confusable_skeleton (`SEC-P4S5-04`, `SEC-P4S5-08`, `CR-P4S5-01`)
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
            return relay_unreachable_response(&state);
        }
    };
    if let Some(prior_pk) = cooldown_hit {
        if prior_pk != caller_pk && !caller_is_owner_or_board {
            let _ = tx.rollback().await;
            return recorded_auth_err(
                &state,
                "relay-server::handles",
                StatusCode::CONFLICT,
                ErrorCode::HandleReservedOrImpersonation,
            )
            .into_response();
        }
    }

    // 3. Check exact / skeleton collisions owned by another member or other slot (`CR-P4S5-01` fail-closed)
    let collision_owner: Option<(String, String)> = match tx
        .fetch_optional(
            "SELECT pubkey_hex64, profile_slot FROM community_handles \
             WHERE handle_normalized = ?1 OR handle_skeleton = ?2 LIMIT 1",
            &[BindParam::Text(&norm_handle), BindParam::Text(&skel)],
        )
        .await
    {
        Ok(Some(r)) => match (
            r.try_get_string("pubkey_hex64"),
            r.try_get_string("profile_slot"),
        ) {
            (Ok(pk), Ok(sl)) => Some((pk, sl)),
            _ => {
                let _ = tx.rollback().await;
                return relay_unreachable_response(&state);
            }
        },
        Ok(None) => None,
        Err(_) => {
            let _ = tx.rollback().await;
            return relay_unreachable_response(&state);
        }
    };

    if let Some((owner_pk, owner_slot)) = collision_owner {
        if owner_pk != caller_pk || owner_slot != slot {
            let _ = tx.rollback().await;
            return recorded_auth_err(
                &state,
                "relay-server::handles",
                StatusCode::CONFLICT,
                ErrorCode::HandleAlreadyTaken,
            )
            .into_response();
        }
    }

    // 4. Check `confusable_skeleton` against active VerifiedMerchant / Steward handles (`SEC-P4S5-08`, `CR-P4S5-01`)
    let confusable_rows = match tx
        .fetch_all(
            "SELECT h.pubkey_hex64, h.profile_slot, m.roles_json \
             FROM community_handles h \
             INNER JOIN community_members m ON h.pubkey_hex64 = m.pubkey_hex64 \
             WHERE h.confusable_skeleton = ?1 AND m.is_banned = 0",
            &[BindParam::Text(&conf)],
        )
        .await
    {
        Ok(rows) => rows,
        Err(_) => {
            let _ = tx.rollback().await;
            return relay_unreachable_response(&state);
        }
    };
    for row in confusable_rows {
        let (Ok(other_pk), Ok(other_slot), Ok(roles_json)) = (
            row.try_get_string("pubkey_hex64"),
            row.try_get_string("profile_slot"),
            row.try_get_string("roles_json"),
        ) else {
            let _ = tx.rollback().await;
            return relay_unreachable_response(&state);
        };
        if other_pk == caller_pk && other_slot == slot {
            continue;
        }
        let other_roles: Vec<CommunityRole> = match serde_json::from_str(&roles_json) {
            Ok(parsed) => parsed,
            Err(_) => {
                let _ = tx.rollback().await;
                return relay_unreachable_response(&state);
            }
        };
        let other_is_privileged = other_roles
            .iter()
            .any(|r| r.is_steward() || *r == CommunityRole::VerifiedMerchant);
        if other_is_privileged {
            let _ = tx.rollback().await;
            return recorded_auth_err(
                &state,
                "relay-server::handles",
                StatusCode::CONFLICT,
                ErrorCode::HandleReservedOrImpersonation,
            )
            .into_response();
        }
    }

    // 5. Inspect caller's existing handle for `(caller_pk, slot)` and enforce anti-downgrade, rename limits + cooldowns
    let existing_own = match tx
        .fetch_optional(
            "SELECT handle_normalized, handle_skeleton, confusable_skeleton, status, rename_count_30d, \
             last_renamed_at_unix, created_at_unix \
             FROM community_handles \
             WHERE pubkey_hex64 = ?1 AND profile_slot = ?2 LIMIT 1",
            &[BindParam::Text(&caller_pk), BindParam::Text(&slot)],
        )
        .await
    {
        Ok(opt) => opt,
        Err(_) => {
            let _ = tx.rollback().await;
            return relay_unreachable_response(&state);
        }
    };

    let reserved_until = if req.status == "reserved_pending_backup" {
        Some(now.saturating_add(DEFAULT_HANDLE_RESERVATION_TTL_SECONDS as i64))
    } else {
        None
    };

    let (next_rename_count, next_last_renamed, created_at) = match existing_own {
        Some(row) => {
            let (
                Ok(old_norm),
                Ok(old_skel),
                Ok(old_conf),
                Ok(old_status),
                Ok(old_count),
                Ok(old_last_renamed),
                Ok(old_created),
            ) = (
                row.try_get_string("handle_normalized"),
                row.try_get_string("handle_skeleton"),
                row.try_get_string("confusable_skeleton"),
                row.try_get_string("status"),
                row.try_get_i32("rename_count_30d"),
                row.try_get_opt_i64("last_renamed_at_unix"),
                row.try_get_i64("created_at_unix"),
            ) else {
                let _ = tx.rollback().await;
                return relay_unreachable_response(&state);
            };

            // SEC-P4S5-CODE-04: Reject `active -> reserved_pending_backup` downgrade (prevents 30d cooldown bypass!)
            if old_status == "active" && req.status == "reserved_pending_backup" {
                let _ = tx.rollback().await;
                return recorded_auth_err(
                    &state,
                    "relay-server::handles",
                    StatusCode::CONFLICT,
                    ErrorCode::HandleFormatInvalid,
                )
                .into_response();
            }

            if old_norm != norm_handle {
                if caller_is_probation_only {
                    let _ = tx.rollback().await;
                    return recorded_auth_err(
                        &state,
                        "relay-server::handles",
                        StatusCode::FORBIDDEN,
                        ErrorCode::RelayRateLimited,
                    )
                    .into_response();
                }
                let rolling_window = (30 * SECONDS_PER_DAY) as i64;
                let within_window = old_last_renamed.is_some_and(|ts| {
                    let elapsed = now.saturating_sub(ts);
                    elapsed < 0 || elapsed < rolling_window
                });
                let effective_count: i32 = if within_window { old_count } else { 0 };
                if i64::from(effective_count) >= i64::from(MAX_HANDLE_RENAMES_PER_30D) {
                    let _ = tx.rollback().await;
                    return recorded_auth_err(
                        &state,
                        "relay-server::handles",
                        StatusCode::TOO_MANY_REQUESTS,
                        ErrorCode::RelayRateLimited,
                    )
                    .into_response();
                }
                if caller_is_privileged {
                    let cooldown_until =
                        now.saturating_add(PRIVILEGED_HANDLE_COOLDOWN_SECONDS as i64);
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
                        return relay_unreachable_response(&state);
                    }
                }
                if tx
                    .execute(
                        "DELETE FROM community_handles WHERE pubkey_hex64 = ?1 AND profile_slot = ?2",
                        &[BindParam::Text(&caller_pk), BindParam::Text(&slot)],
                    )
                    .await
                    .is_err()
                {
                    let _ = tx.rollback().await;
                    return relay_unreachable_response(&state);
                }
                (effective_count + 1, Some(now), old_created)
            } else {
                if tx
                    .execute(
                        "DELETE FROM community_handles WHERE pubkey_hex64 = ?1 AND profile_slot = ?2",
                        &[BindParam::Text(&caller_pk), BindParam::Text(&slot)],
                    )
                    .await
                    .is_err()
                {
                    let _ = tx.rollback().await;
                    return relay_unreachable_response(&state);
                }
                (old_count, old_last_renamed, old_created)
            }
        }
        None => (0_i32, None, now),
    };

    if tx
        .execute(
            "INSERT INTO community_handles \
             (handle_normalized, handle_skeleton, confusable_skeleton, pubkey_hex64, profile_slot, \
              status, lnurl_domain, lnurl_nostr_pubkey, reserved_until_unix, rename_count_30d, \
              last_renamed_at_unix, created_at_unix, updated_at_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            &[
                BindParam::Text(&norm_handle),
                BindParam::Text(&skel),
                BindParam::Text(&conf),
                BindParam::Text(&caller_pk),
                BindParam::Text(&slot),
                BindParam::Text(&req.status),
                BindParam::Text(&lnurl_domain),
                BindParam::OptText(pinned_lnurl_pk.as_deref()),
                BindParam::OptI64(reserved_until),
                BindParam::I32(next_rename_count),
                BindParam::OptI64(next_last_renamed),
                BindParam::I64(created_at),
                BindParam::I64(now),
            ],
        )
        .await
        .is_err()
    {
        let _ = tx.rollback().await;
        return recorded_auth_err(
            &state,
            "relay-server::handles",
            StatusCode::CONFLICT,
            ErrorCode::HandleAlreadyTaken,
        )
        .into_response();
    }

    // 6. Atomic Shop `pinned_payout_target` + `payout_target_updated_at_unix` update ONLY when changed (`CR-P4S5-05`)
    if slot == "shop" && req.status == "active" {
        let canonical_target = format!("https://{lnurl_domain}/.well-known/lnurlp/{norm_handle}");
        let current_pin: Option<String> = match tx
            .fetch_optional_scalar_opt_string(
                "SELECT pinned_payout_target FROM community_members WHERE pubkey_hex64 = ?1 LIMIT 1",
                &[BindParam::Text(&caller_pk)],
            )
            .await
        {
            Ok(opt) => opt.flatten(),
            Err(_) => {
                let _ = tx.rollback().await;
                return relay_unreachable_response(&state);
            }
        };
        if current_pin.as_deref() != Some(canonical_target.as_str())
            && tx
                .execute(
                    "UPDATE community_members \
                     SET pinned_payout_target = ?1, payout_target_updated_at_unix = ?2, updated_at_unix = ?2 \
                     WHERE pubkey_hex64 = ?3",
                    &[
                        BindParam::Text(&canonical_target),
                        BindParam::I64(now),
                        BindParam::Text(&caller_pk),
                    ],
                )
                .await
                .is_err()
        {
            let _ = tx.rollback().await;
            return relay_unreachable_response(&state);
        }
    }

    if tx.commit().await.is_err() {
        return relay_unreachable_response(&state);
    }

    let active_lud16 = if req.status == "active" {
        Some(format!("{norm_handle}@{lnurl_domain}"))
    } else {
        None
    };

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "handle_normalized": norm_handle,
            "handle_skeleton": skel,
            "confusable_skeleton": conf,
            "profile_slot": slot,
            "status": req.status,
            "lnurl_domain": lnurl_domain,
            "lud16": active_lud16,
            "reserved_until_unix": reserved_until,
        })),
    )
        .into_response()
}

// =========================================================================
// Phase 4 Slice 6: Pre-Live Authenticated 2nd-Screen POS Read-Only Session Channel
// (`ARCH-P4S6-001` §6.2, `SEC-P4S6-SPEC-05`)
// - Strictly RAM-only bounded volatile store (`<= 1_000` global, `<= 5`/creator, TTL `<= 300s`)
// - Dedicated `PosDisplayIpRateLimiter` (`120 req/min`, `<= 4_096` IPs, loopback rightmost XFF)
// - ZERO `Access-Control-Allow-Origin: *`, ALWAYS `Cache-Control: no-store` / `Pragma: no-cache`
//   / `X-Content-Type-Options: nosniff` / `Referrer-Policy: no-referrer` on EVERY response
// - Uniform `404` `{ "error_code": "WALLET_INVOICE_EXPIRED" }` (zero existence/revocation/cross-shop oracle!)
// =========================================================================

fn pos_display_security_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h
}

fn attach_pos_display_headers(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.remove(header::ACCESS_CONTROL_ALLOW_ORIGIN);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

fn pos_display_json_response(status: StatusCode, body: Value) -> Response {
    (status, pos_display_security_headers(), Json(body)).into_response()
}

fn pos_display_error_response(status: StatusCode, code: ErrorCode) -> Response {
    pos_display_json_response(status, serde_json::json!({ "error_code": code.as_str() }))
}

fn pos_display_uniform_not_found() -> Response {
    pos_display_error_response(StatusCode::NOT_FOUND, ErrorCode::WalletInvoiceExpired)
}

fn is_valid_pos_display_token(token: &str) -> bool {
    token.len() == 36
        && token.starts_with("pos_")
        && is_canonical_lower_hex(&token[4..], 32)
}

fn generate_pos_display_token(entropy: &dyn EntropyPort) -> String {
    let mut raw = [0u8; 16];
    entropy.fill_bytes(&mut raw);
    let token = format!("pos_{}", hex::encode(raw));
    raw.fill(0);
    std::hint::black_box(&raw);
    token
}

/// Validates strict mainnet Spark address syntax `^spark1[02-9ac-hj-np-z]{6,200}$` (`SEC-P4S6-SPEC-05`).
fn is_valid_mainnet_spark_address(raw: &str) -> bool {
    let Some(data) = raw.strip_prefix("spark1") else {
        return false;
    };
    (6..=200).contains(&data.len())
        && data.bytes().all(|b| {
            matches!(
                b,
                b'0' | b'2'..=b'9' | b'a' | b'c'..=b'h' | b'j'..=b'n' | b'p'..=b'z'
            )
        })
}

fn validate_pos_display_invoice(invoice: &str, amount_sats: u64) -> Result<(), ErrorCode> {
    if invoice.is_empty()
        || invoice.len() > POS_DISPLAY_MAX_INVOICE_BYTES
        || !invoice.is_ascii()
        || invoice.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || invoice.contains('<')
        || invoice.contains('>')
        || has_forbidden_control_or_bidi(invoice, false)
    {
        return Err(ErrorCode::WalletInvoiceMalformed);
    }
    if invoice.starts_with("spark1") {
        if is_valid_mainnet_spark_address(invoice) {
            return Ok(());
        }
        return Err(ErrorCode::WalletInvoiceMalformed);
    }
    validate_mainnet_bolt11_amount_sats(invoice, amount_sats, "pos-display-create")
        .map(|_| ())
        .map_err(|err| err.code)
}

fn validate_pos_display_shop_name(raw: &str) -> Result<String, ErrorCode> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > POS_DISPLAY_MAX_SHOP_NAME_CHARS
        || trimmed.contains('<')
        || trimmed.contains('>')
        || has_forbidden_control_or_bidi(trimmed, false)
        || reject_raw_html_or_script(trimmed, "pos-display-shop-name").is_err()
    {
        return Err(ErrorCode::WalletInvoiceMalformed);
    }
    if contains_gps_pattern(&trimmed.to_ascii_lowercase()) {
        return Err(ErrorCode::ZeroGpsViolation);
    }
    let scrub = scrub_text_value(trimmed);
    if scrub.matched_classes.iter().any(|c| {
        matches!(
            c,
            RedactionClass::MemberPersonalPii | RedactionClass::GpsOrFineGeohash
        )
    }) {
        return Err(ErrorCode::WalletInvoiceMalformed);
    }
    Ok(trimmed.to_string())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PosDisplayCreateRequest {
    amount_sats: u64,
    invoice: String,
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    shop_name: Option<String>,
    #[serde(default)]
    fiat_currency: Option<String>,
    #[serde(default)]
    fiat_major: Option<u64>,
}

/// Endpoint 1 — `POST /api/v1/pos-display/sessions` (`SEC-P4S6-SPEC-05`).
async fn pos_display_create_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.feature_flags.pos_display_enabled() {
        state
            .metrics
            .record_error("relay-server::pos_display", ErrorCode::RelayUnreachable);
        return pos_display_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        );
    }
    let body_sha = sha256_hex(&body);
    let (caller_pk, _roles) = match authenticate_nip98_for_origin(
        &headers,
        &state,
        &state.relay_https_origin,
        "POST",
        "/api/v1/pos-display/sessions",
        Some(&body_sha),
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            state.metrics.record_error(
                "relay-server::pos_display",
                if err.0 == StatusCode::FORBIDDEN {
                    ErrorCode::RelayMembershipDenied
                } else if err.0 == StatusCode::TOO_MANY_REQUESTS {
                    ErrorCode::RelayRateLimited
                } else {
                    ErrorCode::RelayAuthChallengeFailed
                },
            );
            return attach_pos_display_headers(err.into_response());
        }
    };

    let shop_pubkey = match state.resolve_active_pos_shop_pubkey(&caller_pk).await {
        Ok(pk) => pk,
        Err(code) => {
            state.metrics.record_error("relay-server::pos_display", code);
            let status = if code == ErrorCode::RelayUnreachable {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::FORBIDDEN
            };
            return pos_display_error_response(status, code);
        }
    };

    let Ok(req) = serde_json::from_slice::<PosDisplayCreateRequest>(&body) else {
        return pos_display_error_response(
            StatusCode::BAD_REQUEST,
            ErrorCode::WalletInvoiceMalformed,
        );
    };

    if !(1..=POS_DISPLAY_MAX_AMOUNT_SATS).contains(&req.amount_sats) {
        return pos_display_error_response(
            StatusCode::BAD_REQUEST,
            ErrorCode::WalletInvoiceMalformed,
        );
    }

    let ttl_seconds = req.ttl_seconds.unwrap_or(POS_DISPLAY_MAX_TTL_SECONDS);
    if !(1..=POS_DISPLAY_MAX_TTL_SECONDS).contains(&ttl_seconds) {
        return pos_display_error_response(
            StatusCode::BAD_REQUEST,
            ErrorCode::WalletInvoiceMalformed,
        );
    }

    if let Err(code) = validate_pos_display_invoice(&req.invoice, req.amount_sats) {
        return pos_display_error_response(StatusCode::BAD_REQUEST, code);
    }

    let shop_name = match req.shop_name.as_deref() {
        None => None,
        Some(raw) => match validate_pos_display_shop_name(raw) {
            Ok(clean) => Some(clean),
            Err(code) => return pos_display_error_response(StatusCode::BAD_REQUEST, code),
        },
    };

    let fiat_currency = match req.fiat_currency {
        None => None,
        Some(cur) => {
            if cur.len() != 3 || !cur.bytes().all(|b| b.is_ascii_uppercase()) {
                return pos_display_error_response(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::WalletInvoiceMalformed,
                );
            }
            Some(cur)
        }
    };

    if let Some(fm) = req.fiat_major {
        if !(1..=POS_DISPLAY_MAX_FIAT_MAJOR).contains(&fm) {
            return pos_display_error_response(
                StatusCode::BAD_REQUEST,
                ErrorCode::WalletInvoiceMalformed,
            );
        }
    }

    let now = state.clock.now_unix();
    let expires_at_unix = now.saturating_add(ttl_seconds as i64);

    let Ok(mut store) = state.pos_display_sessions.lock() else {
        return pos_display_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        );
    };
    store.prune_expired(now);

    // Enforce max 5 concurrent active sessions per creator_pubkey (evicting oldest for same creator)
    loop {
        let mut creator_keys: Vec<(i64, String)> = store
            .sessions
            .iter()
            .filter(|(_, s)| s.creator_pubkey == caller_pk)
            .map(|(k, s)| (s.created_at_unix, k.clone()))
            .collect();
        if creator_keys.len() < POS_DISPLAY_MAX_ACTIVE_PER_CREATOR {
            break;
        }
        creator_keys.sort();
        if let Some((_, oldest_tok)) = creator_keys.first() {
            store.sessions.remove(oldest_tok);
        } else {
            break;
        }
    }

    if store.sessions.len() >= POS_DISPLAY_MAX_GLOBAL_SESSIONS {
        return pos_display_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RelayRateLimited,
        );
    }

    let mut token = generate_pos_display_token(state.entropy.as_ref());
    for _ in 0..4 {
        if !store.sessions.contains_key(&token) {
            break;
        }
        token = generate_pos_display_token(state.entropy.as_ref());
    }
    if store.sessions.contains_key(&token) {
        return pos_display_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        );
    }

    store.sessions.insert(
        token.clone(),
        PosDisplaySession {
            creator_pubkey: caller_pk,
            shop_pubkey,
            status: PosSessionStatus::Pending,
            amount_sats: req.amount_sats,
            invoice: Some(req.invoice),
            created_at_unix: now,
            expires_at_unix,
            settled_at_unix: None,
            shop_name,
            fiat_currency,
            fiat_major: req.fiat_major,
        },
    );
    state
        .metrics
        .set_pos_display_active_sessions(store.sessions.len() as i64);

    pos_display_json_response(
        StatusCode::CREATED,
        serde_json::json!({
            "token": token,
            "status": PosSessionStatus::Pending.as_str(),
            "expires_at_unix": expires_at_unix,
        }),
    )
}

/// Endpoint 2 — `GET /api/v1/pos-display/sessions/{token}` (Unauthenticated Read-Only Poll, `SEC-P4S6-SPEC-05`).
async fn pos_display_get_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(token): Path<String>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    if !state.feature_flags.pos_display_enabled() {
        state
            .metrics
            .record_error("relay-server::pos_display", ErrorCode::RelayUnreachable);
        return pos_display_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        );
    }
    let ip_key = extract_public_discovery_ip_key(
        &headers,
        connect_info.map(|Extension(ci)| ci),
        state.trusted_proxy_ip,
    );
    let now = state.clock.now_unix();
    let allowed = state
        .pos_display_ip_limiter
        .lock()
        .is_ok_and(|mut lim| lim.try_consume(&ip_key, now));
    if !allowed {
        state
            .metrics
            .record_error("relay-server::pos_display", ErrorCode::RelayRateLimited);
        return pos_display_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RelayRateLimited,
        );
    }

    if !is_valid_pos_display_token(&token) {
        return pos_display_uniform_not_found();
    }

    let snapshot = {
        let Ok(mut store) = state.pos_display_sessions.lock() else {
            return pos_display_uniform_not_found();
        };
        store.prune_expired(now);
        store.sessions.get(&token).map(|s| {
            let invoice = if s.status == PosSessionStatus::Paid {
                None
            } else {
                s.invoice.clone()
            };
            (
                s.creator_pubkey.clone(),
                s.shop_pubkey.clone(),
                s.status,
                s.amount_sats,
                invoice,
                s.expires_at_unix,
                s.shop_name.clone(),
                s.fiat_currency.clone(),
                s.fiat_major,
            )
        })
    };

    let Some((
        creator_pk,
        shop_pk,
        status,
        amount_sats,
        invoice,
        expires_at_unix,
        shop_name,
        fiat_currency,
        fiat_major,
    )) = snapshot
    else {
        return pos_display_uniform_not_found();
    };

    // Live Revocation / Ban Re-Verification on EVERY `GET` (`SEC-P4S6-SPEC-05`)!
    if !state
        .is_pos_session_still_authorized(&creator_pk, &shop_pk)
        .await
    {
        if let Ok(mut store) = state.pos_display_sessions.lock() {
            store.sessions.remove(&token);
            state
                .metrics
                .set_pos_display_active_sessions(store.sessions.len() as i64);
        }
        state
            .metrics
            .record_error("relay-server::pos_display", ErrorCode::WalletInvoiceExpired);
        return pos_display_uniform_not_found();
    }

    pos_display_json_response(
        StatusCode::OK,
        serde_json::json!({
            "status": status.as_str(),
            "amount_sats": amount_sats,
            "invoice": invoice,
            "expires_at_unix": expires_at_unix,
            "shop_name": shop_name,
            "fiat_currency": fiat_currency,
            "fiat_major": fiat_major,
        }),
    )
}

/// Endpoint 3a — `POST /api/v1/pos-display/sessions/{token}/settle` (`SEC-P4S6-SPEC-05`).
async fn pos_display_settle_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.feature_flags.pos_display_enabled() {
        state
            .metrics
            .record_error("relay-server::pos_display", ErrorCode::RelayUnreachable);
        return pos_display_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        );
    }
    let body_sha = sha256_hex(&body);
    let expected_path = format!("/api/v1/pos-display/sessions/{token}/settle");
    let (caller_pk, _roles) = match authenticate_nip98_for_origin(
        &headers,
        &state,
        &state.relay_https_origin,
        "POST",
        &expected_path,
        Some(&body_sha),
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => return attach_pos_display_headers(err.into_response()),
    };

    if !is_valid_pos_display_token(&token) {
        return pos_display_uniform_not_found();
    }

    let now = state.clock.now_unix();
    let owner_pair = {
        let Ok(mut store) = state.pos_display_sessions.lock() else {
            return pos_display_uniform_not_found();
        };
        store.prune_expired(now);
        store
            .sessions
            .get(&token)
            .map(|s| (s.creator_pubkey.clone(), s.shop_pubkey.clone()))
    };

    let Some((creator_pk, shop_pk)) = owner_pair else {
        return pos_display_uniform_not_found();
    };

    if !state
        .can_caller_mutate_pos_session(&caller_pk, &creator_pk, &shop_pk)
        .await
    {
        return pos_display_uniform_not_found();
    }

    let Ok(mut store) = state.pos_display_sessions.lock() else {
        return pos_display_uniform_not_found();
    };
    store.prune_expired(now);
    let Some(session) = store.sessions.get_mut(&token) else {
        return pos_display_uniform_not_found();
    };
    if session.creator_pubkey != creator_pk || session.shop_pubkey != shop_pk {
        return pos_display_uniform_not_found();
    }

    if session.status != PosSessionStatus::Paid {
        session.status = PosSessionStatus::Paid;
        if let Some(mut inv) = session.invoice.take() {
            zeroize_string(&mut inv);
        }
        session.settled_at_unix = Some(now);
        session.expires_at_unix = session
            .expires_at_unix
            .min(now.saturating_add(POS_DISPLAY_PAID_GRACE_SECONDS));
    }
    let next_expires_at = session.expires_at_unix;

    pos_display_json_response(
        StatusCode::OK,
        serde_json::json!({
            "token": token,
            "status": PosSessionStatus::Paid.as_str(),
            "expires_at_unix": next_expires_at,
        }),
    )
}

/// Endpoint 3b — `DELETE /api/v1/pos-display/sessions/{token}` (`SEC-P4S6-SPEC-05`).
async fn pos_display_delete_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !state.feature_flags.pos_display_enabled() {
        state
            .metrics
            .record_error("relay-server::pos_display", ErrorCode::RelayUnreachable);
        return pos_display_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        );
    }
    let expected_path = format!("/api/v1/pos-display/sessions/{token}");
    let (caller_pk, _roles) = match authenticate_nip98_for_origin(
        &headers,
        &state,
        &state.relay_https_origin,
        "DELETE",
        &expected_path,
        None,
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => return attach_pos_display_headers(err.into_response()),
    };

    if !is_valid_pos_display_token(&token) {
        return pos_display_uniform_not_found();
    }

    let now = state.clock.now_unix();
    let owner_pair = {
        let Ok(mut store) = state.pos_display_sessions.lock() else {
            return pos_display_uniform_not_found();
        };
        store.prune_expired(now);
        store
            .sessions
            .get(&token)
            .map(|s| (s.creator_pubkey.clone(), s.shop_pubkey.clone()))
    };

    let Some((creator_pk, shop_pk)) = owner_pair else {
        return pos_display_uniform_not_found();
    };

    if !state
        .can_caller_mutate_pos_session(&caller_pk, &creator_pk, &shop_pk)
        .await
    {
        return pos_display_uniform_not_found();
    }

    let Ok(mut store) = state.pos_display_sessions.lock() else {
        return pos_display_uniform_not_found();
    };
    store.prune_expired(now);
    let matches_owner = store
        .sessions
        .get(&token)
        .is_some_and(|s| s.creator_pubkey == creator_pk && s.shop_pubkey == shop_pk);
    if !matches_owner {
        return pos_display_uniform_not_found();
    }
    store.sessions.remove(&token);
    state
        .metrics
        .set_pos_display_active_sessions(store.sessions.len() as i64);

    (StatusCode::NO_CONTENT, pos_display_security_headers()).into_response()
}

// =========================================================================
// Live Relay Admission Redemption & Steward Invite Management (`ARCH-M2S2B-001`)
// =========================================================================

fn attach_admission_security_headers(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

fn admission_err_response(
    state: &RelayAppState,
    status: StatusCode,
    code: ErrorCode,
) -> Response {
    attach_admission_security_headers(
        recorded_auth_err(state, "relay-server::admission", status, code).into_response(),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmissionRedeemRequest {
    invite_code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmissionCreateInviteRequest {
    #[serde(default)]
    target_role: Option<String>,
    #[serde(default)]
    max_uses: Option<u32>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

/// Strictly empty body contract for `POST /api/v1/admission/physical-qr-invite` (`SEC-SJ-04`):
/// rejects any client-supplied `ttl_seconds`/`max_uses`/`target_role` override fail-closed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmissionPhysicalQrRequest {}

/// Non-member live admission redemption (`POST /api/v1/admission/redeem`, `ARCH-M2S2B-001` §2.2):
/// - Bounded `4 KiB` body & `4 KiB` pre-parse `X-Nostr-Auth` header (`SEC-M22B-SPEC-04`).
/// - Dual bounded (`4_096` actors × `4_096` IPs, `5` failures / `900 s`) sliding-window rate limiter.
/// - Isolated `admission_auth_replay` cache (`4_096` cap, `120 s` TTL) separate from `blossom_auth_replay`.
/// - Single serialized `begin_write_tx()` under `audit_log_write_lock` held across commit + live ACL sync (`SEC-M22B-SPEC-03`).
/// - Uniform `403 ADMISSION_INVITE_INVALID` anti-enumeration across all invalid/expired/revoked/banned/demoted cases.
async fn admission_redeem_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    body: Bytes,
) -> Response {
    let ip_key = extract_public_discovery_ip_key(
        &headers,
        connect_info.map(|Extension(ci)| ci),
        state.trusted_proxy_ip,
    );
    let now = state.clock.now_unix();

    // 1. Pre-check IP rate limit BEFORE auth or DB access (`SEC-M22B-SPEC-03`)
    let ip_allowed = state
        .admission_claim_limiter
        .lock()
        .is_ok_and(|mut lim| lim.check_ip_allowed(&ip_key, now));
    if !ip_allowed {
        return admission_err_response(
            &state,
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::AdmissionRateLimited,
        );
    }

    // 2. Verify NIP-98 (`kind:27235`, empty content, ±60s, method/u/body SHA-256, BIP-340 sig)
    let body_sha = sha256_hex(&body);
    let auth_ev = match verify_nip98_envelope_and_sig(
        &headers,
        now,
        &state.relay_https_origin,
        "POST",
        "/api/v1/admission/redeem",
        Some(&body_sha),
        ErrorCode::RelayAuthChallengeFailed,
    ) {
        Ok(ev) => ev,
        Err(err) => {
            if let Ok(mut lim) = state.admission_claim_limiter.lock() {
                lim.record_ip_failure(&ip_key, now);
            }
            state
                .metrics
                .record_error("relay-server::admission", ErrorCode::RelayAuthChallengeFailed);
            return attach_admission_security_headers(err.into_response());
        }
    };

    // 3. Pre-check actor rate limit immediately after verifying claimant pubkey
    let actor_allowed = state
        .admission_claim_limiter
        .lock()
        .is_ok_and(|mut lim| lim.check_actor_allowed(&auth_ev.pubkey, now));
    if !actor_allowed {
        return admission_err_response(
            &state,
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::AdmissionRateLimited,
        );
    }

    // 4. Isolated non-member replay cache (`SEC-M22B-SPEC-03`: record dual failure on replay/saturation!)
    if !state.try_record_admission_auth_id(&auth_ev.id, now) {
        if let Ok(mut lim) = state.admission_claim_limiter.lock() {
            lim.record_dual_failure(&auth_ev.pubkey, &ip_key, now);
        }
        return admission_err_response(
            &state,
            StatusCode::UNAUTHORIZED,
            ErrorCode::RelayAuthChallengeFailed,
        );
    }

    // 5. Reject non-human LNURL signer / Mode A zap publisher pubkeys (`SEC-P4S6-SPEC-06`)
    if state.is_configured_lnurl_service_pubkey(&auth_ev.pubkey) {
        if let Ok(mut lim) = state.admission_claim_limiter.lock() {
            lim.record_dual_failure(&auth_ev.pubkey, &ip_key, now);
        }
        return admission_err_response(
            &state,
            StatusCode::FORBIDDEN,
            ErrorCode::AdmissionInviteInvalid,
        );
    }

    // 6. Strict JSON parse + zeroize + SHA-256 hash (`SEC-M22B-SPEC-03`: dual fail on malformed JSON!)
    let code_sha256 = match serde_json::from_slice::<AdmissionRedeemRequest>(&body) {
        Ok(req) => {
            let raw_code = Zeroizing::new(req.invite_code);
            match hash_validated_invite_code(raw_code) {
                Some(digest) => digest,
                None => {
                    if let Ok(mut lim) = state.admission_claim_limiter.lock() {
                        lim.record_dual_failure(&auth_ev.pubkey, &ip_key, now);
                    }
                    return admission_err_response(
                        &state,
                        StatusCode::FORBIDDEN,
                        ErrorCode::AdmissionInviteInvalid,
                    );
                }
            }
        }
        Err(_) => {
            if let Ok(mut lim) = state.admission_claim_limiter.lock() {
                lim.record_dual_failure(&auth_ev.pubkey, &ip_key, now);
            }
            return admission_err_response(
                &state,
                StatusCode::FORBIDDEN,
                ErrorCode::AdmissionInviteInvalid,
            );
        }
    };

    // 7. Single atomic write transaction under `audit_log_write_lock` held across commit + live ACL update
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admission_err_response(
                &state,
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::RelayUnreachable,
            );
        }
    };

    let update = match redeem_invite_in_tx_for_community(
        &mut tx,
        &auth_ev.pubkey,
        &code_sha256,
        &state.config.community_slug,
        now,
        "admission-redeem",
    )
    .await
    {
        Ok(upd) => upd,
        Err(RedeemInviteError::Invalid) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            if let Ok(mut lim) = state.admission_claim_limiter.lock() {
                lim.record_dual_failure(&auth_ev.pubkey, &ip_key, now);
            }
            return admission_err_response(
                &state,
                StatusCode::FORBIDDEN,
                ErrorCode::AdmissionInviteInvalid,
            );
        }
        Err(RedeemInviteError::ShopAlreadyClaimed) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admission_err_response(
                &state,
                StatusCode::CONFLICT,
                ErrorCode::MerchantShopAlreadyClaimed,
            );
        }
        Err(RedeemInviteError::DbUnavailable) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admission_err_response(
                &state,
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::RelayUnreachable,
            );
        }
    };

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admission_err_response(
            &state,
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        );
    }

    // Still holding `_write_guard` so concurrent bans can NEVER be overwritten in RAM!
    let next_policy = state.build_member_channel_acl_policy(
        &auth_ev.pubkey,
        &update.merged_roles,
        update.enrolled_cohorts,
    );
    let _ = state.subscriptions.apply_member_acl_update(
        &state.config.community_slug,
        &auth_ev.pubkey,
        Some((update.merged_roles, next_policy)),
        None,
    );
    state.revoke_tourist(&auth_ev.pubkey);
    drop(_write_guard);

    attach_admission_security_headers(
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "admitted": true,
                "role": update.target_role,
            })),
        )
            .into_response(),
    )
}

/// Steward HTTP invite issuance (`POST /api/v1/admission/invites`, `ARCH-M2S2B-001` §2.3).
async fn admission_create_invite_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body_sha = sha256_hex(&body);
    let (caller_pk, roles) = match authenticate_nip98_for_origin_with_payload_code(
        &headers,
        &state,
        &state.relay_https_origin,
        "POST",
        "/api/v1/admission/invites",
        Some(&body_sha),
        ErrorCode::RelayAuthChallengeFailed,
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            record_nip98_auth_err(&state, "relay-server::admission", err.0);
            return attach_admission_security_headers(err.into_response());
        }
    };

    if !roles.iter().any(|r| r.is_steward()) {
        return admission_err_response(
            &state,
            StatusCode::FORBIDDEN,
            ErrorCode::RelayChannelAclDenied,
        );
    }

    let req: AdmissionCreateInviteRequest = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(_) => {
            return admission_err_response(
                &state,
                StatusCode::BAD_REQUEST,
                ErrorCode::AdmissionInviteMalformed,
            );
        }
    };

    let target_role = match req.target_role.as_deref() {
        None => CommunityRole::Neighbor,
        Some(raw) => match parse_grantable_role_str(raw) {
            Some(role) => role,
            None => {
                return admission_err_response(
                    &state,
                    StatusCode::BAD_REQUEST,
                    ErrorCode::AdmissionInviteMalformed,
                );
            }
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
        return admission_err_response(
            &state,
            StatusCode::BAD_REQUEST,
            ErrorCode::AdmissionInviteMalformed,
        );
    }

    if !steward_can_issue_role(&roles, target_role) {
        return admission_err_response(
            &state,
            StatusCode::FORBIDDEN,
            ErrorCode::RelayChannelAclDenied,
        );
    }

    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admission_err_response(
                &state,
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::RelayUnreachable,
            );
        }
    };

    let issued = match issue_invite_in_tx(
        &mut tx,
        &caller_pk,
        &state.relay_host,
        target_role,
        max_uses,
        ttl_seconds,
        "STEWARD_INVITE_ISSUED",
        now,
        state.entropy.as_ref(),
        "admission-issue",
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
            return admission_err_response(&state, status, err.code);
        }
    };

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admission_err_response(
            &state,
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        );
    }
    drop(_write_guard);

    let payload = serde_json::json!({
        "invite_code": issued.invite_code.as_str(),
        "code_sha256": issued.code_sha256.as_str(),
        "target_role": issued.target_role,
        "max_uses": issued.max_uses,
        "expires_at_unix": issued.expires_at_unix,
        "invite_uri": issued.invite_uri.as_str(),
    });
    drop(issued);

    attach_admission_security_headers((StatusCode::CREATED, Json(payload)).into_response())
}

/// Member 90-second single-use physical in-person QR invite issuance
/// (`POST /api/v1/admission/physical-qr-invite`, `ADR-0006` §19.1 #1, `SEC-SJ-04`):
/// - Member `NIP-98` (`kind:27235` + bounded `120 s` replay cache), body strictly `<= 1 KiB` (empty or `{}`).
/// - Live DB `!is_banned` + tightened `can_role_issue_physical_qr` (`Neighbor | ProgramMember |
///   VerifiedMerchant | Educator | Moderator | BoardAdmin | Owner` ONLY).
/// - Bounded per-member rate limit (`<= 5 / 3_600 s`, `<= 4_096` map cap -> `429 RELAY_RATE_LIMITED`).
/// - Server-hardcoded `90 s` TTL, `max_uses = 1`, `target_role = "neighbor"`, atomic revocation of prior
///   active physical QR, partitioned active ceiling `500`, hash-chained `PHYSICAL_QR_INVITE_ISSUED`,
///   `Zeroizing` `qr_uri`, `Cache-Control: no-store`, `0` raw invite/URI logs.
async fn admission_physical_qr_invite_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > PHYSICAL_QR_MAX_BODY_BYTES {
        return admission_err_response(
            &state,
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::AdmissionInviteMalformed,
        );
    }

    let body_sha = sha256_hex(&body);
    let (caller_pk, _cached_roles) = match authenticate_nip98_for_origin_with_payload_code(
        &headers,
        &state,
        &state.relay_https_origin,
        "POST",
        "/api/v1/admission/physical-qr-invite",
        Some(&body_sha),
        ErrorCode::RelayAuthChallengeFailed,
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            record_nip98_auth_err(&state, "relay-server::admission", err.0);
            return attach_admission_security_headers(err.into_response());
        }
    };

    // Reject any client-supplied override fields fail-closed (only empty body or `{}` allowed)
    if !body.is_empty()
        && !body.iter().all(|b| b.is_ascii_whitespace())
        && serde_json::from_slice::<AdmissionPhysicalQrRequest>(&body).is_err()
    {
        return admission_err_response(
            &state,
            StatusCode::BAD_REQUEST,
            ErrorCode::AdmissionInviteMalformed,
        );
    }

    // SEC-SJ-04: Authoritative live DB `!is_banned` & tightened `can_role_issue_physical_qr`
    let member_row = match state
        .pool
        .fetch_optional(
            "SELECT roles_json, is_banned FROM community_members WHERE pubkey_hex64 = ?1 LIMIT 1",
            &[BindParam::Text(&caller_pk)],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            return admission_err_response(
                &state,
                StatusCode::FORBIDDEN,
                ErrorCode::RelayMembershipDenied,
            );
        }
        Err(_) => {
            return admission_err_response(
                &state,
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::RelayUnreachable,
            );
        }
    };
    let is_banned = member_row.try_get_i32("is_banned").unwrap_or(1);
    if is_banned != 0 {
        return admission_err_response(
            &state,
            StatusCode::FORBIDDEN,
            ErrorCode::RelayMembershipDenied,
        );
    }
    let db_roles: Vec<CommunityRole> = member_row
        .try_get_string("roles_json")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    if !core_protocol_engine::workshop::can_role_issue_physical_qr(&db_roles) {
        return admission_err_response(
            &state,
            StatusCode::FORBIDDEN,
            ErrorCode::RelayChannelAclDenied,
        );
    }

    let now = state.clock.now_unix();
    let rate_allowed = state
        .physical_qr_rate_limiter
        .lock()
        .is_ok_and(|mut lim| lim.try_consume(&caller_pk, now));
    if !rate_allowed {
        return admission_err_response(
            &state,
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RelayRateLimited,
        );
    }

    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admission_err_response(
                &state,
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::RelayUnreachable,
            );
        }
    };

    let issued = match issue_physical_qr_invite_in_tx(
        &mut tx,
        &caller_pk,
        &state.relay_host,
        now,
        state.entropy.as_ref(),
        "admission-physical-qr",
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
            return admission_err_response(&state, status, err.code);
        }
    };

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admission_err_response(
            &state,
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        );
    }
    drop(_write_guard);

    let payload = serde_json::json!({
        "qr_uri": issued.qr_uri.as_str(),
        "token_preview": issued.token_preview.as_str(),
        "issued_at_unix": issued.issued_at_unix,
        "expires_at_unix": issued.expires_at_unix,
        "ttl_seconds": issued.ttl_seconds,
    });
    drop(issued);

    attach_admission_security_headers((StatusCode::CREATED, Json(payload)).into_response())
}

/// Steward HTTP invite revocation (`DELETE /api/v1/admission/invites/{code_sha256}`, `ARCH-M2S2B-001` §2.3).
async fn admission_revoke_invite_handler(
    State(state): State<Arc<RelayAppState>>,
    Path(code_sha256): Path<String>,
    headers: HeaderMap,
) -> Response {
    let expected_path = format!("/api/v1/admission/invites/{code_sha256}");
    let (caller_pk, roles) = match authenticate_nip98_for_origin_with_payload_code(
        &headers,
        &state,
        &state.relay_https_origin,
        "DELETE",
        &expected_path,
        None,
        ErrorCode::RelayAuthChallengeFailed,
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            record_nip98_auth_err(&state, "relay-server::admission", err.0);
            return attach_admission_security_headers(err.into_response());
        }
    };

    if !roles.iter().any(|r| r.is_steward()) {
        return admission_err_response(
            &state,
            StatusCode::FORBIDDEN,
            ErrorCode::RelayChannelAclDenied,
        );
    }

    if !is_canonical_hex64(&code_sha256) {
        return admission_err_response(
            &state,
            StatusCode::BAD_REQUEST,
            ErrorCode::AdmissionInviteMalformed,
        );
    }

    let now = state.clock.now_unix();
    let _write_guard = state.audit_log_write_lock.lock().await;
    let mut tx = match state.pool.begin_write_tx().await {
        Ok(tx) => tx,
        Err(_) => {
            drop(_write_guard);
            return admission_err_response(
                &state,
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::RelayUnreachable,
            );
        }
    };

    match revoke_invite_in_tx(
        &mut tx,
        &caller_pk,
        &roles,
        &code_sha256,
        now,
        "admission-revoke",
    )
    .await
    {
        Ok(()) => {}
        Err(RevokeInviteError::NotFoundOrAlreadyRevoked) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admission_err_response(
                &state,
                StatusCode::NOT_FOUND,
                ErrorCode::AdmissionInviteInvalid,
            );
        }
        Err(RevokeInviteError::Forbidden) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admission_err_response(
                &state,
                StatusCode::FORBIDDEN,
                ErrorCode::RelayChannelAclDenied,
            );
        }
        Err(RevokeInviteError::DbUnavailable) => {
            let _ = tx.rollback().await;
            drop(_write_guard);
            return admission_err_response(
                &state,
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::RelayUnreachable,
            );
        }
    }

    if tx.commit().await.is_err() {
        drop(_write_guard);
        return admission_err_response(
            &state,
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        );
    }
    drop(_write_guard);

    attach_admission_security_headers(
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "revoked": true,
                "code_sha256": code_sha256,
            })),
        )
            .into_response(),
    )
}

// =========================================================================
// Authenticated Member Role-Refresh Endpoint (`GET /api/v1/member/me`)
// =========================================================================

fn member_me_security_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h
}

fn member_me_error_response(status: StatusCode, code: ErrorCode) -> Response {
    (
        status,
        member_me_security_headers(),
        Json(serde_json::json!({ "error_code": code.as_str() })),
    )
        .into_response()
}

/// Authenticated `GET /api/v1/member/me` role-refresh endpoint:
/// - Authenticates strictly via `NIP-98` (`GET`, exact `/api/v1/member/me` URL, `relay` origin)
/// - Queries authoritative `community_members` row for `caller_pk`
/// - Uniform `403 FORBIDDEN` (`{"error_code":"RELAY_MEMBERSHIP_DENIED"}`) when missing or banned
/// - Returns canonical `primary_role`, `roles`, `enrolled_cohorts`, and `is_banned: false` with
///   `Cache-Control: private, no-store` and `X-Content-Type-Options: nosniff`.
async fn member_me_handler(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
) -> Response {
    let (caller_pk, _cached_roles) = match authenticate_nip98_for_origin(
        &headers,
        &state,
        &state.relay_https_origin,
        "GET",
        "/api/v1/member/me",
        None,
    )
    .await
    {
        Ok(ok) => ok,
        Err((status, _)) => {
            record_nip98_auth_err(&state, "relay-server::member_me", status);
            let code = if status == StatusCode::FORBIDDEN {
                ErrorCode::RelayMembershipDenied
            } else if status == StatusCode::TOO_MANY_REQUESTS {
                ErrorCode::RelayRateLimited
            } else {
                ErrorCode::RelayAuthChallengeFailed
            };
            return member_me_error_response(status, code);
        }
    };

    let row_opt = match state
        .pool
        .fetch_optional(
            "SELECT roles_json, enrolled_cohorts_json, is_banned \
             FROM community_members WHERE pubkey_hex64 = ?1 LIMIT 1",
            &[BindParam::Text(&caller_pk)],
        )
        .await
    {
        Ok(opt) => opt,
        Err(_) => {
            state
                .metrics
                .record_error("relay-server::member_me", ErrorCode::RelayUnreachable);
            return member_me_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::RelayUnreachable,
            );
        }
    };

    let Some(row) = row_opt else {
        state
            .metrics
            .record_error("relay-server::member_me", ErrorCode::RelayMembershipDenied);
        return member_me_error_response(StatusCode::FORBIDDEN, ErrorCode::RelayMembershipDenied);
    };

    let is_banned = row.try_get_i32("is_banned").unwrap_or(1);
    if is_banned != 0 {
        state
            .metrics
            .record_error("relay-server::member_me", ErrorCode::RelayMembershipDenied);
        return member_me_error_response(StatusCode::FORBIDDEN, ErrorCode::RelayMembershipDenied);
    }

    let (Ok(roles_json), Ok(cohorts_json)) = (
        row.try_get_string("roles_json"),
        row.try_get_string("enrolled_cohorts_json"),
    ) else {
        state
            .metrics
            .record_error("relay-server::member_me", ErrorCode::RelayUnreachable);
        return member_me_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        );
    };

    let Ok(roles) = serde_json::from_str::<Vec<CommunityRole>>(&roles_json) else {
        state
            .metrics
            .record_error("relay-server::member_me", ErrorCode::RelayMembershipDenied);
        return member_me_error_response(StatusCode::FORBIDDEN, ErrorCode::RelayMembershipDenied);
    };
    let Some(primary_role) = primary_community_role(&roles) else {
        state
            .metrics
            .record_error("relay-server::member_me", ErrorCode::RelayMembershipDenied);
        return member_me_error_response(StatusCode::FORBIDDEN, ErrorCode::RelayMembershipDenied);
    };
    let Ok(enrolled_cohorts) = serde_json::from_str::<Vec<String>>(&cohorts_json) else {
        state
            .metrics
            .record_error("relay-server::member_me", ErrorCode::RelayUnreachable);
        return member_me_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::RelayUnreachable,
        );
    };

    (
        StatusCode::OK,
        member_me_security_headers(),
        Json(serde_json::json!({
            "pubkey": caller_pk,
            "roles": roles,
            "primary_role": primary_role,
            "enrolled_cohorts": enrolled_cohorts,
            "is_banned": false,
        })),
    )
        .into_response()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::startup_preflight::{
        DEFAULT_LNURL_MAX_SENDABLE_MSATS, DEFAULT_LNURL_MIN_SENDABLE_MSATS,
    };
    use core_protocol_engine::nip42::RelayBootConfig;
    use core_types::DirectoryCard7Fields;
    use std::collections::BTreeSet;
    use test_doubles::{SeededDeterministicRng, VirtualClock};

    #[tokio::test]
    async fn cr_ft2_07_merchant_promo_24h_map_prunes_empty_keys() {
        let clock = Arc::new(VirtualClock::new(1_700_800_000));
        let rng = Arc::new(SeededDeterministicRng::new(7207));
        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let owner_pk = "a".repeat(64);
        let cfg = RelayServerConfig {
            community_slug: "kimbo-ruiru".to_string(),
            boot: RelayBootConfig {
                require_relay_membership: true,
                nip42_enforce_read: true,
                nip42_enforce_write: true,
                reject_legacy_nip04: true,
                canonical_wss_url: "wss://kimbo.bitcoinbabies.org".to_string(),
                rate_limiter_enabled: true,
                owner_pubkey_hex64: owner_pk,
            },
            blossom_url: "https://media.kimbo.bitcoinbabies.org".to_string(),
            max_connections_per_pubkey: 5,
            events_per_minute_per_pubkey: 60,
            pre_auth_timeout_secs: 15,
            enforce_blossom_host_header: false,
            allow_shop_manager_in_merchants: true,
            directory_card: DirectoryCard7Fields {
                name: "Kimbo".to_string(),
                welcome_summary: "Closed Bitcoin circular economy.".to_string(),
                approx_member_count: 100,
                verified_merchant_count: 10,
                supported_languages: vec!["en".to_string()],
                local_currency: "KES".to_string(),
                public_classroom_preview_refs: vec![],
            },
            lnurl_profile: None,
            lnurl_min_sendable_msats: DEFAULT_LNURL_MIN_SENDABLE_MSATS,
            lnurl_max_sendable_msats: DEFAULT_LNURL_MAX_SENDABLE_MSATS,
            platform_lnurl_nostr_pubkey: None,
        };
        let state = RelayAppState::try_new(pool, cfg, clock, rng, "t-cr07")
            .await
            .unwrap();

        let merchant_a = "1".repeat(64);
        let merchant_b = "2".repeat(64);
        let t0 = 1_700_800_000_i64;

        state.record_merchant_promo_broadcast(&merchant_a, t0);
        assert_eq!(state.merchant_promo_broadcasts_24h_count(&merchant_a, t0), 1);
        assert_eq!(state.merchant_promo_broadcasts_24h.lock().unwrap().len(), 1);

        // Read-prune after 24h removes empty Vec<i64> key completely!
        assert_eq!(
            state.merchant_promo_broadcasts_24h_count(&merchant_a, t0 + 86_401),
            0
        );
        assert!(
            state.merchant_promo_broadcasts_24h.lock().unwrap().is_empty(),
            "expired key must be evicted from merchant_promo_broadcasts_24h"
        );

        // Write-prune by merchant_b after 24h also evicts stale merchant_a key!
        state.record_merchant_promo_broadcast(&merchant_a, t0);
        state.record_merchant_promo_broadcast(&merchant_b, t0 + 86_401);
        let guard = state.merchant_promo_broadcasts_24h.lock().unwrap();
        assert_eq!(guard.len(), 1);
        assert!(!guard.contains_key(&merchant_a));
        assert!(guard.contains_key(&merchant_b));
    }

    fn strip_sql_comments(sql: &str) -> String {
        sql.lines()
            .map(|line| match line.find("--") {
                Some(idx) => &line[..idx],
                None => line,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn split_top_level_commas(body: &str) -> Vec<String> {
        let mut items = Vec::new();
        let mut cur = String::new();
        let mut depth = 0usize;
        for ch in body.chars() {
            match ch {
                '(' => {
                    depth += 1;
                    cur.push(ch);
                }
                ')' => {
                    depth = depth.saturating_sub(1);
                    cur.push(ch);
                }
                ',' if depth == 0 => {
                    let trimmed = cur.trim();
                    if !trimmed.is_empty() {
                        items.push(trimmed.to_string());
                    }
                    cur.clear();
                }
                _ => cur.push(ch),
            }
        }
        let trimmed = cur.trim();
        if !trimmed.is_empty() {
            items.push(trimmed.to_string());
        }
        items
    }

    struct ParsedSchema {
        tables: BTreeMap<String, Vec<(String, bool)>>,
        indexes: BTreeSet<String>,
        table_constraints: BTreeMap<String, Vec<String>>,
    }

    fn parse_migration_ddl(combined_sql: &str) -> ParsedSchema {
        let cleaned = strip_sql_comments(combined_sql);
        let mut tables: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
        let mut indexes: BTreeSet<String> = BTreeSet::new();
        let mut table_constraints: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for raw_stmt in cleaned.split(';') {
            let stmt = raw_stmt.trim();
            if stmt.is_empty() {
                continue;
            }
            let upper = stmt.to_ascii_uppercase();
            if upper.starts_with("CREATE TABLE") {
                let open = stmt.find('(').unwrap();
                let close = stmt.rfind(')').unwrap();
                let header_tokens: Vec<&str> = stmt[..open].split_whitespace().collect();
                let table_name = (*header_tokens.last().unwrap()).to_ascii_lowercase();
                let body = &stmt[open + 1..close];
                let mut cols = Vec::new();
                let mut constraints = Vec::new();
                for item in split_top_level_commas(body) {
                    let item_upper = item.to_ascii_uppercase();
                    if item_upper.starts_with("PRIMARY KEY")
                        || item_upper.starts_with("UNIQUE")
                        || item_upper.starts_with("FOREIGN KEY")
                        || item_upper.starts_with("CHECK")
                    {
                        let normalized = item.split_whitespace().collect::<Vec<_>>().join(" ");
                        constraints.push(normalized);
                    } else {
                        let col_name = item
                            .split_whitespace()
                            .next()
                            .unwrap()
                            .to_ascii_lowercase();
                        let not_null = item_upper.contains("NOT NULL");
                        cols.push((col_name, not_null));
                    }
                }
                tables.insert(table_name.clone(), cols);
                table_constraints.insert(table_name, constraints);
            } else if upper.starts_with("ALTER TABLE") {
                let tokens: Vec<&str> = stmt.split_whitespace().collect();
                let table_name = tokens[2].to_ascii_lowercase();
                let add_col_idx = tokens
                    .iter()
                    .position(|t| t.eq_ignore_ascii_case("COLUMN"))
                    .unwrap();
                let mut name_idx = add_col_idx + 1;
                if tokens
                    .get(name_idx)
                    .is_some_and(|t| t.eq_ignore_ascii_case("IF"))
                {
                    // Skip `IF NOT EXISTS`
                    name_idx += 3;
                }
                let col_name = tokens[name_idx].to_ascii_lowercase();
                let not_null = upper.contains("NOT NULL");
                tables
                    .entry(table_name)
                    .or_default()
                    .push((col_name, not_null));
            } else if upper.starts_with("CREATE INDEX") {
                let tokens: Vec<&str> = stmt.split_whitespace().collect();
                let on_idx = tokens
                    .iter()
                    .position(|t| t.eq_ignore_ascii_case("ON"))
                    .unwrap();
                let idx_name = tokens[on_idx - 1].to_ascii_lowercase();
                indexes.insert(idx_name);
            }
        }

        ParsedSchema {
            tables,
            indexes,
            table_constraints,
        }
    }

    #[test]
    fn cr_p4s5_09_sqlite_and_postgres_0001_0003_migrations_have_verbatim_11_table_10_index_parity() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let sqlite_0001 =
            std::fs::read_to_string(repo_root.join("migrations/relay_sqlite/0001_initial_schema.sql"))
                .unwrap();
        let sqlite_0002 = std::fs::read_to_string(
            repo_root.join("migrations/relay_sqlite/0002_handles_profiles_and_zaps.sql"),
        )
        .unwrap();
        let sqlite_0003 = std::fs::read_to_string(
            repo_root.join("migrations/relay_sqlite/0003_admission_invites.sql"),
        )
        .unwrap();
        let pg_0001 = std::fs::read_to_string(
            repo_root.join("migrations/relay_postgres/0001_initial_schema.sql"),
        )
        .unwrap();
        let pg_0002 = std::fs::read_to_string(
            repo_root.join("migrations/relay_postgres/0002_handles_profiles_and_zaps.sql"),
        )
        .unwrap();
        let pg_0003 = std::fs::read_to_string(
            repo_root.join("migrations/relay_postgres/0003_admission_invites.sql"),
        )
        .unwrap();

        let sqlite_combined = format!("{sqlite_0001}\n{sqlite_0002}\n{sqlite_0003}");
        let pg_combined = format!("{pg_0001}\n{pg_0002}\n{pg_0003}");

        let sqlite_schema = parse_migration_ddl(&sqlite_combined);
        let pg_schema = parse_migration_ddl(&pg_combined);

        let expected_tables: BTreeSet<String> = [
            "community_members",
            "nostr_events",
            "blossom_blobs",
            "blossom_denylist",
            "backup_tombstone_ledger",
            "moderation_audit_log",
            "community_handles",
            "released_handle_cooldowns",
            "zap_receipt_payments",
            "admission_invites",
            "admission_invite_claims",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let expected_indexes: BTreeSet<String> = [
            "idx_nostr_events_created",
            "idx_nostr_events_kind",
            "idx_nostr_events_scope",
            "idx_nostr_events_expiration",
            "idx_blossom_class_created",
            "idx_community_handles_confusable",
            "idx_community_handles_pubkey",
            "idx_released_cooldowns_confusable",
            "idx_zap_receipt_payments_target",
            "idx_admission_invites_expires",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let sqlite_table_names: BTreeSet<String> = sqlite_schema.tables.keys().cloned().collect();
        let pg_table_names: BTreeSet<String> = pg_schema.tables.keys().cloned().collect();
        assert_eq!(sqlite_table_names, expected_tables);
        assert_eq!(pg_table_names, expected_tables);
        assert_eq!(sqlite_schema.indexes, expected_indexes);
        assert_eq!(pg_schema.indexes, expected_indexes);

        // Column names & NOT NULL parity across all 11 tables (including 0002 ALTER TABLE & 0003 admission!)
        for table in &expected_tables {
            assert_eq!(
                sqlite_schema.tables.get(table),
                pg_schema.tables.get(table),
                "column/NOT NULL mismatch on table {table}"
            );
            assert_eq!(
                sqlite_schema.table_constraints.get(table),
                pg_schema.table_constraints.get(table),
                "table-level constraint mismatch on table {table}"
            );
        }
        assert!(
            pg_schema
                .table_constraints
                .get("backup_tombstone_ledger")
                .unwrap()
                .iter()
                .any(|c| c == "PRIMARY KEY (artifact_type, artifact_id)")
        );
        assert!(
            pg_schema
                .table_constraints
                .get("admission_invite_claims")
                .unwrap()
                .iter()
                .any(|c| c == "PRIMARY KEY (code_sha256, claimant_pubkey)")
        );
        assert!(
            pg_schema
                .table_constraints
                .get("admission_invite_claims")
                .unwrap()
                .iter()
                .any(|c| c == "FOREIGN KEY (code_sha256) REFERENCES admission_invites(code_sha256)")
        );

        // Zero SQLite-only syntax in PostgreSQL migrations (strip string literals so `'blob'` in CHECK doesn't match `BLOB` type!)
        let pg_no_comments = strip_sql_comments(&pg_combined);
        let mut pg_no_strings = String::with_capacity(pg_no_comments.len());
        let mut in_single_quote = false;
        for ch in pg_no_comments.chars() {
            if ch == '\'' {
                in_single_quote = !in_single_quote;
                pg_no_strings.push(' ');
            } else if !in_single_quote {
                pg_no_strings.push(ch);
            }
        }
        let pg_tokens: Vec<&str> = pg_no_strings
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|t| !t.is_empty())
            .collect();
        for forbidden in ["BLOB", "AUTOINCREMENT", "PRAGMA"] {
            assert!(
                !pg_tokens.iter().any(|t| t.eq_ignore_ascii_case(forbidden)),
                "forbidden SQLite token {forbidden} found in relay_postgres migrations"
            );
        }

        // Mandatory PostgreSQL CHECK constraints & BYTEA payload type
        let pg_norm = pg_no_comments.split_whitespace().collect::<Vec<_>>().join(" ");
        for required in [
            "CHECK (kind NOT IN (22242, 27235))",
            "CHECK (storage_class != 'B-2' OR uploader_pubkey IS NULL)",
            "CHECK (is_banned IN (0, 1))",
            "CHECK (size_bytes >= 0)",
            "CHECK (artifact_type IN ('event', 'blob'))",
            "CHECK (storage_class IN ('A', 'B-1', 'B-2'))",
            "CHECK (scan_status IN ('CLEAN', 'QUARANTINED', 'MATCH_BLOCKED'))",
            "CHECK (profile_slot IN ('personal', 'shop'))",
            "CHECK (status IN ('reserved_pending_backup', 'active'))",
            "CHECK (amount_msat > 0)",
            "CHECK (length(code_sha256) = 64)",
            "CHECK (target_role IN ( 'probation_member', 'neighbor', 'program_member', 'verified_merchant', 'educator' ))",
            "CHECK (expires_at_unix > issued_at_unix)",
            "CHECK (max_uses >= 1 AND max_uses <= 100)",
            "CHECK (uses >= 0 AND uses <= max_uses)",
            "CHECK (revoked IN (0, 1))",
            "payload BYTEA NOT NULL",
        ] {
            assert!(
                pg_norm.contains(required),
                "missing required PostgreSQL DDL clause: {required}"
            );
        }
    }

    #[test]
    fn sec_s11_01_relay_pipeline_restricts_kind30078_workshop_manifest_to_owner_and_board_admin() {
        use core_custody::SeparatedKeyVault;
        use core_protocol_engine::{
            channel_acl::{check_community_event_write, ChannelAclPolicy},
            workshop::{KIND_WORKSHOP_MANIFEST, WORKSHOP_MANIFEST_D_TAG},
        };

        let rng = SeededDeterministicRng::new(11_777);
        let vault = SeparatedKeyVault::generate_new(&rng, "123456", "t-r-s11").unwrap();
        let ev = vault
            .sign_nostr_event_with_aux(
                1_798_100_000,
                KIND_WORKSHOP_MANIFEST,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), WORKSHOP_MANIFEST_D_TAG.to_string()],
                ],
                r#"{"ai_enabled":true,"ai_allowed_roles":["neighbor"]}"#.to_string(),
                &rng,
                "t-r-s11-ev",
            )
            .unwrap();
        let policy = ChannelAclPolicy::default();

        let run_relay_policy = |roles: &[CommunityRole]| -> Result<Option<i64>, DomainError> {
            validate_outbound_scope(
                &ev,
                RelayScope::LocalCommunity,
                RelayScope::LocalCommunity,
                &[],
                "ws-event-scope",
            )
            .and_then(|()| verify_nostr_event_signature(&ev, "ws-event-sig"))
            .and_then(|()| check_governance_kind_write(&ev, roles, "ws-event-gov"))
            .and_then(|()| check_event_channel_writes(&ev, roles, &policy, "ws-event-acl"))
            .and_then(|()| check_news_and_calendar_write(&ev, roles, "ws-event-news"))
            .and_then(|()| check_community_event_write(&ev, roles, &policy, "ws-event-write"))
            .and_then(|()| enforce_zero_gps_on_event(&ev, "ws-event-gps"))
            .and_then(|()| parse_nip40_expiration(&ev, "ws-event-exp"))
        };

        for denied in [
            CommunityRole::Tourist,
            CommunityRole::ProbationMember,
            CommunityRole::Neighbor,
            CommunityRole::Moderator,
        ] {
            assert_eq!(
                run_relay_policy(&[denied]).unwrap_err().code,
                ErrorCode::RelayChannelAclDenied,
                "expected relay pipeline to block {denied:?} on kind:30078 workshop manifest"
            );
        }

        for allowed in [CommunityRole::Owner, CommunityRole::BoardAdmin] {
            assert!(
                run_relay_policy(&[allowed]).is_ok(),
                "expected relay pipeline to admit {allowed:?} on kind:30078 workshop manifest"
            );
        }
    }

    #[tokio::test]
    async fn c3_idempotent_blossom_upload_returns_200_and_fails_closed_on_quarantine_denylist_or_unauthorized_class() {
        use axum::body::Body;
        use axum::http::{Method, Request};
        use core_custody::SeparatedKeyVault;
        use core_protocol_engine::nip42::RelayBootConfig;
        use core_types::DirectoryCard7Fields;
        use test_doubles::{SeededDeterministicRng, VirtualClock};
        use tower::ServiceExt;

        let clock = Arc::new(VirtualClock::new(1_799_500_000));
        let rng = Arc::new(SeededDeterministicRng::new(33_901));
        let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-c3-own").unwrap();
        let alice = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-c3-alice").unwrap();
        let bob = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-c3-bob").unwrap();

        let cfg = RelayServerConfig {
            community_slug: "c3-blossom-test".to_string(),
            boot: RelayBootConfig {
                require_relay_membership: true,
                nip42_enforce_read: true,
                nip42_enforce_write: true,
                reject_legacy_nip04: true,
                canonical_wss_url: "wss://relay.c3test.example".to_string(),
                rate_limiter_enabled: true,
                owner_pubkey_hex64: owner.nostr_pubkey_hex64().to_string(),
            },
            blossom_url: "https://media.c3test.example".to_string(),
            max_connections_per_pubkey: 5,
            events_per_minute_per_pubkey: 500,
            pre_auth_timeout_secs: 15,
            enforce_blossom_host_header: false,
            allow_shop_manager_in_merchants: true,
            directory_card: DirectoryCard7Fields {
                name: "C3 Test".to_string(),
                welcome_summary: "Blossom idempotency test".to_string(),
                approx_member_count: 10,
                verified_merchant_count: 1,
                supported_languages: vec!["en".to_string()],
                local_currency: "KES".to_string(),
                public_classroom_preview_refs: vec![],
            },
            lnurl_profile: None,
            lnurl_min_sendable_msats: 1_000,
            lnurl_max_sendable_msats: 10_000_000_000,
            platform_lnurl_nostr_pubkey: None,
        };
        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let state = RelayAppState::try_new(pool, cfg, clock.clone(), rng.clone(), "t-c3-boot")
            .await
            .unwrap();
        state
            .upsert_member(
                alice.nostr_pubkey_hex64(),
                &[CommunityRole::Neighbor],
                &[],
                false,
                "t-c3-a",
            )
            .await
            .unwrap();
        state
            .upsert_member(
                bob.nostr_pubkey_hex64(),
                &[CommunityRole::Neighbor],
                &[],
                false,
                "t-c3-b",
            )
            .await
            .unwrap();
        let app = build_router(state.clone());

        let sign_put = |v: &SeparatedKeyVault, sha: &str, nonce: &str| -> String {
            let ev = v
                .sign_nostr_event(
                    clock.now_unix(),
                    27235,
                    vec![
                        vec!["method".to_string(), "PUT".to_string()],
                        vec![
                            "u".to_string(),
                            "https://media.c3test.example/blossom/upload".to_string(),
                        ],
                        vec!["payload".to_string(), sha.to_string()],
                        vec!["nonce".to_string(), nonce.to_string()],
                    ],
                    String::new(),
                    "t-c3-nip98",
                )
                .unwrap();
            serde_json::to_string(&ev).unwrap()
        };

        let make_jpg = |seed: u8| -> Vec<u8> {
            vec![
                0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01,
                0x11, 0x00, 0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, seed,
                0xFF, 0xD9,
            ]
        };

        // 1. Same-class B-1: 1st upload -> 201, 2nd by same uploader -> 200 (keeps uploader_pubkey),
        //    3rd by different member -> 200 (redacts uploader_pubkey to None)!
        let jpg_b1 = make_jpg(0x31);
        let sha_b1 = sha256_hex(&jpg_b1);
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/blossom/upload")
                    .header(header::CONTENT_TYPE, "image/jpeg")
                    .header("x-blossom-class", "B-1")
                    .header("x-nostr-auth", sign_put(&alice, &sha_b1, "n1"))
                    .body(Body::from(jpg_b1.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::CREATED);

        let r2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/blossom/upload")
                    .header(header::CONTENT_TYPE, "image/jpeg")
                    .header("x-blossom-class", "B-1")
                    .header("x-nostr-auth", sign_put(&alice, &sha_b1, "n2"))
                    .body(Body::from(jpg_b1.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let r2_body: BlossomUploadResponse =
            serde_json::from_slice(&axum::body::to_bytes(r2.into_body(), 16 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(r2_body.sha256, sha_b1);
        assert_eq!(
            r2_body.uploader_pubkey.as_deref(),
            Some(alice.nostr_pubkey_hex64())
        );

        let r3 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/blossom/upload")
                    .header(header::CONTENT_TYPE, "image/jpeg")
                    .header("x-blossom-class", "B-1")
                    .header("x-nostr-auth", sign_put(&bob, &sha_b1, "n3"))
                    .body(Body::from(jpg_b1.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        let r3_body: BlossomUploadResponse =
            serde_json::from_slice(&axum::body::to_bytes(r3.into_body(), 16 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(r3_body.sha256, sha_b1);
        assert_eq!(r3_body.uploader_pubkey, None);

        // 2. Unauthorized Neighbor re-uploading an existing Class A blob as B-1 -> 403 FORBIDDEN!
        let jpg_a = make_jpg(0x32);
        let sha_a = sha256_hex(&jpg_a);
        let r_a1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/blossom/upload")
                    .header(header::CONTENT_TYPE, "image/jpeg")
                    .header("x-blossom-class", "A")
                    .header("x-nostr-auth", sign_put(&owner, &sha_a, "na1"))
                    .body(Body::from(jpg_a.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_a1.status(), StatusCode::CREATED);
        let r_a_unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/blossom/upload")
                    .header(header::CONTENT_TYPE, "image/jpeg")
                    .header("x-blossom-class", "B-1")
                    .header("x-nostr-auth", sign_put(&alice, &sha_a, "na2"))
                    .body(Body::from(jpg_a))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_a_unauth.status(), StatusCode::FORBIDDEN);

        // 3. Duplicate upload of a QUARANTINED blob (raw PDF) -> 403 FORBIDDEN (MODERATION_SCAN_QUARANTINED)!
        let pdf_bytes = b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF".to_vec();
        let pdf_sha = sha256_hex(&pdf_bytes);
        let r_pdf1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/blossom/upload")
                    .header(header::CONTENT_TYPE, "application/pdf")
                    .header("x-blossom-class", "A")
                    .header("x-blossom-surface", "classroom")
                    .header("x-nostr-auth", sign_put(&owner, &pdf_sha, "npdf1"))
                    .body(Body::from(pdf_bytes.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_pdf1.status(), StatusCode::CREATED);
        let r_pdf_dup = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/blossom/upload")
                    .header(header::CONTENT_TYPE, "application/pdf")
                    .header("x-blossom-class", "A")
                    .header("x-blossom-surface", "classroom")
                    .header("x-nostr-auth", sign_put(&owner, &pdf_sha, "npdf2"))
                    .body(Body::from(pdf_bytes))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_pdf_dup.status(), StatusCode::FORBIDDEN);

        // 4. Denylisted blob -> 403 FORBIDDEN (BLOSSOM_HASH_DENYLISTED)!
        state
            .denylist_and_purge_blob(&sha_b1, "moderation-test", "t-c3-deny")
            .await
            .unwrap();
        let r_denied = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/blossom/upload")
                    .header(header::CONTENT_TYPE, "image/jpeg")
                    .header("x-blossom-class", "B-1")
                    .header("x-nostr-auth", sign_put(&alice, &sha_b1, "n4"))
                    .body(Body::from(jpg_b1))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(matches!(
            r_denied.status(),
            StatusCode::FORBIDDEN | StatusCode::GONE
        ));
    }

    #[tokio::test]
    async fn sprint_d1_dynamic_nip29_group_acls_event_req_monotonic_archive_and_tourist_isolation() {
        use core_custody::SeparatedKeyVault;
        use tokio_tungstenite::{connect_async, tungstenite::Message as TungsteniteMsg};

        let clock = Arc::new(VirtualClock::new(1_700_960_000));
        let rng = Arc::new(SeededDeterministicRng::new(9201));
        let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-d1-own").unwrap();
        let alice = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-d1-ali").unwrap();
        let bob = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-d1-bob").unwrap();
        let charlie = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-d1-chr").unwrap();
        let tourist = SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-d1-tur").unwrap();

        let cfg = RelayServerConfig {
            community_slug: "sprint-d1-groups".to_string(),
            boot: RelayBootConfig {
                require_relay_membership: true,
                nip42_enforce_read: true,
                nip42_enforce_write: true,
                reject_legacy_nip04: true,
                canonical_wss_url: "wss://relay.d1groups.example".to_string(),
                rate_limiter_enabled: true,
                owner_pubkey_hex64: owner.nostr_pubkey_hex64().to_string(),
            },
            blossom_url: "https://media.d1groups.example".to_string(),
            max_connections_per_pubkey: 5,
            events_per_minute_per_pubkey: 60,
            pre_auth_timeout_secs: 15,
            enforce_blossom_host_header: false,
            allow_shop_manager_in_merchants: true,
            directory_card: DirectoryCard7Fields {
                name: "Sprint D1 Hub".to_string(),
                welcome_summary: "Dynamic NIP-29 group ACL verification.".to_string(),
                approx_member_count: 5,
                verified_merchant_count: 1,
                supported_languages: vec!["en".to_string()],
                local_currency: "KES".to_string(),
                public_classroom_preview_refs: vec![],
            },
            lnurl_profile: None,
            lnurl_min_sendable_msats: DEFAULT_LNURL_MIN_SENDABLE_MSATS,
            lnurl_max_sendable_msats: DEFAULT_LNURL_MAX_SENDABLE_MSATS,
            platform_lnurl_nostr_pubkey: None,
        };

        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let state = RelayAppState::try_new(pool.clone(), cfg.clone(), clock.clone(), rng.clone(), "t-d1-boot")
            .await
            .unwrap();
        for (v, role) in [
            (&alice, CommunityRole::Neighbor),
            (&bob, CommunityRole::Neighbor),
            (&charlie, CommunityRole::Neighbor),
            (&tourist, CommunityRole::Tourist),
        ] {
            state
                .upsert_member(v.nostr_pubkey_hex64(), &[role], &[], false, "t-d1-admit")
                .await
                .unwrap();
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        type TestWsStream = tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >;

        async fn connect_and_auth(
            url: &str,
            vault: &SeparatedKeyVault,
            now_ts: i64,
        ) -> TestWsStream {
            let (mut ws, _) = connect_async(url).await.unwrap();
            let auth_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let parsed: Vec<Value> = serde_json::from_str(&auth_frame).unwrap();
            assert_eq!(parsed[0], "AUTH");
            let challenge = parsed[1].as_str().unwrap();
            let auth_ev = vault
                .sign_nostr_event(
                    now_ts,
                    22242,
                    vec![
                        vec![
                            "relay".to_string(),
                            "wss://relay.d1groups.example".to_string(),
                        ],
                        vec!["challenge".to_string(), challenge.to_string()],
                    ],
                    String::new(),
                    "t-d1-nip42",
                )
                .unwrap();
            ws.send(TungsteniteMsg::Text(
                serde_json::json!(["AUTH", auth_ev]).to_string().into(),
            ))
            .await
            .unwrap();
            let ok_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let ok: Vec<Value> = serde_json::from_str(&ok_frame).unwrap();
            assert_eq!(ok[0], "OK");
            assert_eq!(ok[2], true, "NIP-42 auth failed: {ok_frame}");
            ws
        }

        async fn next_json(ws: &mut TestWsStream) -> Vec<Value> {
            let frame = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .into_text()
                .unwrap();
            serde_json::from_str::<Vec<Value>>(&frame).unwrap()
        }

        let ws_url = format!("ws://{addr}/ws");
        let now = clock.now_unix();
        let mut ws_owner = connect_and_auth(&ws_url, &owner, now).await;
        let mut ws_alice = connect_and_auth(&ws_url, &alice, now).await;
        let mut ws_bob = connect_and_auth(&ws_url, &bob, now).await;
        let mut ws_charlie = connect_and_auth(&ws_url, &charlie, now).await;
        let mut ws_tourist = connect_and_auth(&ws_url, &tourist, now).await;

        // 1. Unregistered `group-unreg` rejects both kind:9 EVENT and REQ for Neighbor
        let unreg_msg = alice
            .sign_nostr_event(
                now,
                9,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), "group-unreg".to_string()],
                ],
                "hello?".to_string(),
                "t-unreg",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", unreg_msg]).to_string().into(),
            ))
            .await
            .unwrap();
        let unreg_ok = next_json(&mut ws_alice).await;
        assert_eq!(unreg_ok[2], false);
        assert!(unreg_ok[3]
            .as_str()
            .unwrap()
            .contains("RELAY_CHANNEL_ACL_DENIED"));

        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["REQ", "s-unreg", { "kinds": [9], "#h": ["group-unreg"] }])
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        let unreg_closed = next_json(&mut ws_alice).await;
        assert_eq!(unreg_closed[0], "CLOSED");
        assert!(unreg_closed[2]
            .as_str()
            .unwrap()
            .contains("RELAY_CHANNEL_ACL_DENIED"));

        // 2. Alice creates open_community group with SEC-SB-02A 80-bit creator-bound slug suffix via kind:30078
        let alice_tag = community_group_creator_slug_tag(alice.nostr_pubkey_hex64());
        let bakers_slug = format!("group-bakers-{alice_tag}");
        let vip_slug = format!("group-vip-{alice_tag}");
        let bakers_d = format!("kijiji/group/{bakers_slug}/{}", alice.nostr_pubkey_hex64());
        let create_bakers = alice
            .sign_nostr_event(
                now,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), bakers_d.clone()]],
                serde_json::json!({
                    "slug": bakers_slug,
                    "name": "Local Bakers",
                    "access_mode": "open_community",
                    "archived": false,
                    "creator_pubkey": alice.nostr_pubkey_hex64(),
                })
                .to_string(),
                "t-create-bakers",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", create_bakers]).to_string().into(),
            ))
            .await
            .unwrap();
        let create_ok = next_json(&mut ws_alice).await;
        assert_eq!(create_ok[2], true, "group-bakers create failed: {create_ok:?}");

        // 3. Bob subscribes to `bakers_slug` -> receives EOSE, then live broadcast when Alice posts kind:9
        ws_bob
            .send(TungsteniteMsg::Text(
                serde_json::json!(["REQ", "sub-bakers", { "kinds": [9], "#h": [&bakers_slug] }])
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        let bob_eose = next_json(&mut ws_bob).await;
        assert_eq!(bob_eose[0], "EOSE");
        assert_eq!(bob_eose[1], "sub-bakers");

        let bakers_msg = alice
            .sign_nostr_event(
                now + 1,
                9,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), bakers_slug.clone()],
                ],
                "Fresh sourdough ready!".to_string(),
                "t-bakers-msg",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", bakers_msg]).to_string().into(),
            ))
            .await
            .unwrap();
        let msg_ok = next_json(&mut ws_alice).await;
        assert_eq!(msg_ok[2], true, "kind:9 in open_community group must succeed");

        let bob_live = next_json(&mut ws_bob).await;
        assert_eq!(bob_live[0], "EVENT");
        assert_eq!(bob_live[1], "sub-bakers");
        assert_eq!(bob_live[2]["content"], "Fresh sourdough ready!");

        // 4. Tourist isolation: Tourist DENIED both REQ and EVENT on open_community `bakers_slug`!
        ws_tourist
            .send(TungsteniteMsg::Text(
                serde_json::json!(["REQ", "t-bakers", { "kinds": [9], "#h": [&bakers_slug] }])
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        let t_closed = next_json(&mut ws_tourist).await;
        assert_eq!(t_closed[0], "CLOSED");
        assert!(t_closed[2]
            .as_str()
            .unwrap()
            .contains("RELAY_CHANNEL_ACL_DENIED"));

        let t_msg = tourist
            .sign_nostr_event(
                now + 1,
                9,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), bakers_slug.clone()],
                ],
                "tourist probe".to_string(),
                "t-tur-msg",
            )
            .unwrap();
        ws_tourist
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", t_msg]).to_string().into(),
            ))
            .await
            .unwrap();
        let t_ok = next_json(&mut ws_tourist).await;
        assert_eq!(t_ok[2], false);
        assert!(t_ok[3]
            .as_str()
            .unwrap()
            .contains("RELAY_CHANNEL_ACL_DENIED"));

        // 5. Alice creates invite_only group `vip_slug` with Bob in `member_pubkeys`
        let vip_d = format!("kijiji/group/{vip_slug}/{}", alice.nostr_pubkey_hex64());
        let create_vip = alice
            .sign_nostr_event(
                now + 2,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), vip_d.clone()]],
                serde_json::json!({
                    "slug": vip_slug,
                    "name": "VIP Guild",
                    "access_mode": "invite_only",
                    "member_pubkeys": [bob.nostr_pubkey_hex64()],
                    "archived": false,
                    "creator_pubkey": alice.nostr_pubkey_hex64(),
                })
                .to_string(),
                "t-create-vip",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", create_vip]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_alice).await[2], true);

        // Bob (invited) subscribes and writes; Charlie (not invited) DENIED both REQ & EVENT!
        ws_bob
            .send(TungsteniteMsg::Text(
                serde_json::json!(["REQ", "sub-vip", { "kinds": [9], "#h": [&vip_slug] }])
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_bob).await[0], "EOSE");

        let bob_vip_msg = bob
            .sign_nostr_event(
                now + 3,
                9,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), vip_slug.clone()],
                ],
                "Bob inside VIP!".to_string(),
                "t-bob-vip",
            )
            .unwrap();
        ws_bob
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", bob_vip_msg]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_bob).await[2], true);
        // Drain Bob's own echoed EVENT on sub-vip
        assert_eq!(next_json(&mut ws_bob).await[0], "EVENT");

        ws_charlie
            .send(TungsteniteMsg::Text(
                serde_json::json!(["REQ", "c-vip", { "kinds": [9], "#h": [&vip_slug] }])
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_charlie).await[0], "CLOSED");

        let charlie_vip_msg = charlie
            .sign_nostr_event(
                now + 3,
                9,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), vip_slug.clone()],
                ],
                "Charlie sneak".to_string(),
                "t-chr-vip",
            )
            .unwrap();
        ws_charlie
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", charlie_vip_msg]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_charlie).await[2], false);

        // 6. Anti-hijack: Charlie cannot claim Alice's `vip_slug` with his own d-tag
        let hijack_vip = charlie
            .sign_nostr_event(
                now + 4,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec![
                        "d".to_string(),
                        format!("kijiji/group/{vip_slug}/{}", charlie.nostr_pubkey_hex64()),
                    ],
                ],
                serde_json::json!({
                    "slug": vip_slug,
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-hijack",
            )
            .unwrap();
        ws_charlie
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", hijack_vip]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_charlie).await[2], false);

        // 7. SEC-P4S0-01 multi-tag spoofing (`vip_slug` + `board-private`) MUST still fail closed!
        let spoof_multi = alice
            .sign_nostr_event(
                now + 4,
                9,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), vip_slug.clone()],
                    vec!["h".to_string(), "board-private".to_string()],
                ],
                "multi-tag spoof".to_string(),
                "t-spoof",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", spoof_multi]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_alice).await[2], false);

        // 8. Alice removes Bob from `vip_slug` -> Bob's active `sub-vip` IMMEDIATELY receives CLOSED!
        let remove_bob = alice
            .sign_nostr_event(
                now + 5,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), vip_d.clone()]],
                serde_json::json!({
                    "slug": vip_slug,
                    "access_mode": "invite_only",
                    "member_pubkeys": [],
                    "archived": false,
                })
                .to_string(),
                "t-rm-bob",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", remove_bob]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_alice).await[2], true);

        let bob_vip_closed = next_json(&mut ws_bob).await;
        assert_eq!(bob_vip_closed[0], "CLOSED");
        assert_eq!(bob_vip_closed[1], "sub-vip");

        // 9. Steward (Owner) monotonically archives `bakers_slug` -> Bob's `sub-bakers` receives CLOSED!
        let archive_bakers = owner
            .sign_nostr_event(
                now + 6,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), bakers_d.clone()]],
                serde_json::json!({
                    "slug": bakers_slug,
                    "access_mode": "open_community",
                    "archived": true,
                })
                .to_string(),
                "t-arch-bakers",
            )
            .unwrap();
        ws_owner
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", archive_bakers]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_owner).await[2], true);

        let bob_bakers_closed = next_json(&mut ws_bob).await;
        assert_eq!(bob_bakers_closed[0], "CLOSED");
        assert_eq!(bob_bakers_closed[1], "sub-bakers");

        // 10. Creator Alice CANNOT unarchive Steward-archived `bakers_slug` (monotonic archival!)
        let unarchive_attempt = alice
            .sign_nostr_event(
                now + 100,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), bakers_d]],
                serde_json::json!({
                    "slug": bakers_slug,
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-unarch",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", unarchive_attempt]).to_string().into(),
            ))
            .await
            .unwrap();
        let unarch_ok = next_json(&mut ws_alice).await;
        assert_eq!(unarch_ok[2], false);
        assert!(unarch_ok[3]
            .as_str()
            .unwrap()
            .contains("RELAY_CHANNEL_ACL_DENIED"));

        // Alice still cannot post to archived `bakers_slug`
        let post_archived = alice
            .sign_nostr_event(
                now + 101,
                9,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), bakers_slug.clone()],
                ],
                "still archived".to_string(),
                "t-post-arch",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", post_archived]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_alice).await[2], false);

        // 11. Restart hydration: fresh RelayAppState over the same DB restores `vip_slug` active
        //     for creator Alice (not Bob) and keeps `bakers_slug` archived!
        let rebooted = RelayAppState::try_new(pool, cfg, clock, rng, "t-d1-reboot")
            .await
            .unwrap();
        let (_, alice_pol) = rebooted
            .subscriptions
            .get_member_acl(alice.nostr_pubkey_hex64())
            .unwrap();
        assert!(alice_pol.open_community_groups.is_empty());
        assert_eq!(alice_pol.joined_invite_groups, vec![vip_slug]);
        let (_, bob_pol) = rebooted
            .subscriptions
            .get_member_acl(bob.nostr_pubkey_hex64())
            .unwrap();
        assert!(bob_pol.open_community_groups.is_empty());
        assert!(bob_pol.joined_invite_groups.is_empty());

        srv.abort();
    }

    #[tokio::test]
    async fn sprint_d1_member_me_endpoint_auth_role_precedence_refresh_ban_and_headers() {
        use axum::body::Body;
        use axum::http::{Method, Request};
        use core_custody::SeparatedKeyVault;
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        // Exhaustive canonical 11-role precedence test
        let ordered_roles = [
            CommunityRole::Owner,
            CommunityRole::BoardAdmin,
            CommunityRole::Moderator,
            CommunityRole::Educator,
            CommunityRole::VerifiedMerchant,
            CommunityRole::ShopManager,
            CommunityRole::CashierPos,
            CommunityRole::ProgramMember,
            CommunityRole::Neighbor,
            CommunityRole::ProbationMember,
            CommunityRole::Tourist,
        ];
        for i in 0..ordered_roles.len() {
            let mut slice = ordered_roles[i..].to_vec();
            slice.reverse();
            assert_eq!(
                primary_community_role(&slice),
                Some(ordered_roles[i]),
                "expected {:?} to beat {:?}",
                ordered_roles[i],
                &ordered_roles[i + 1..]
            );
        }
        assert_eq!(primary_community_role(&[]), None);

        let clock = Arc::new(VirtualClock::new(1_700_970_000));
        let rng = Arc::new(SeededDeterministicRng::new(9202));
        let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-me-own").unwrap();
        let member = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-me-mem").unwrap();
        let outsider = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-me-out").unwrap();

        let cfg = RelayServerConfig {
            community_slug: "sprint-d1-me".to_string(),
            boot: RelayBootConfig {
                require_relay_membership: true,
                nip42_enforce_read: true,
                nip42_enforce_write: true,
                reject_legacy_nip04: true,
                canonical_wss_url: "wss://relay.memberme.example".to_string(),
                rate_limiter_enabled: true,
                owner_pubkey_hex64: owner.nostr_pubkey_hex64().to_string(),
            },
            blossom_url: "https://media.memberme.example".to_string(),
            max_connections_per_pubkey: 5,
            events_per_minute_per_pubkey: 60,
            pre_auth_timeout_secs: 15,
            enforce_blossom_host_header: false,
            allow_shop_manager_in_merchants: true,
            directory_card: DirectoryCard7Fields {
                name: "MemberMe Hub".to_string(),
                welcome_summary: "Role refresh verification.".to_string(),
                approx_member_count: 3,
                verified_merchant_count: 1,
                supported_languages: vec!["en".to_string()],
                local_currency: "KES".to_string(),
                public_classroom_preview_refs: vec![],
            },
            lnurl_profile: None,
            lnurl_min_sendable_msats: DEFAULT_LNURL_MIN_SENDABLE_MSATS,
            lnurl_max_sendable_msats: DEFAULT_LNURL_MAX_SENDABLE_MSATS,
            platform_lnurl_nostr_pubkey: None,
        };

        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let state = RelayAppState::try_new(pool, cfg, clock.clone(), rng, "t-me-boot")
            .await
            .unwrap();
        state
            .upsert_member(
                member.nostr_pubkey_hex64(),
                &[
                    CommunityRole::Neighbor,
                    CommunityRole::VerifiedMerchant,
                    CommunityRole::Educator,
                ],
                &["classroom-btc-101".to_string()],
                false,
                "t-me-admit",
            )
            .await
            .unwrap();
        let app = build_router(state.clone());

        let sign_me = |vault: &SeparatedKeyVault, url: &str, method: &str, ts: i64, nonce: &str| {
            let ev = vault
                .sign_nostr_event(
                    ts,
                    27235,
                    vec![
                        vec!["method".to_string(), method.to_string()],
                        vec!["u".to_string(), url.to_string()],
                        vec!["nonce".to_string(), nonce.to_string()],
                    ],
                    String::new(),
                    "t-me-nip98",
                )
                .unwrap();
            serde_json::to_string(&ev).unwrap()
        };

        let assert_sec_headers = |headers: &HeaderMap| {
            assert_eq!(
                headers.get(header::CACHE_CONTROL).unwrap(),
                "private, no-store"
            );
            assert_eq!(
                headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
                "nosniff"
            );
        };

        let me_url = "https://relay.memberme.example/api/v1/member/me";
        let now = clock.now_unix();

        // 1. Missing auth / wrong origin / wrong method -> 401 UNAUTHORIZED
        let r_unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/member/me")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);
        assert_sec_headers(r_unauth.headers());

        let wrong_origin = sign_me(
            &owner,
            "https://media.memberme.example/api/v1/member/me",
            "GET",
            now,
            "n-orig",
        );
        let r_orig = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/member/me")
                    .header("x-nostr-auth", wrong_origin)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_orig.status(), StatusCode::UNAUTHORIZED);
        assert_sec_headers(r_orig.headers());

        // 2. Non-member valid NIP-98 -> uniform 403 {"error_code":"RELAY_MEMBERSHIP_DENIED"} & 0 replay pollution
        let replay_before = state.blossom_auth_replay_len();
        let out_hdr = sign_me(&outsider, me_url, "GET", now, "n-out");
        let r_out = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/member/me")
                    .header("x-nostr-auth", out_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_out.status(), StatusCode::FORBIDDEN);
        assert_sec_headers(r_out.headers());
        let out_json: Value =
            serde_json::from_slice(&r_out.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(out_json, serde_json::json!({ "error_code": "RELAY_MEMBERSHIP_DENIED" }));
        assert_eq!(state.blossom_auth_replay_len(), replay_before);

        // 3. Owner -> 200 OK with exact canonical JSON & security headers; replay -> 401
        let own_hdr = sign_me(&owner, me_url, "GET", now, "n-own-1");
        let r_own = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/member/me")
                    .header("x-nostr-auth", own_hdr.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_own.status(), StatusCode::OK);
        assert_sec_headers(r_own.headers());
        let own_json: Value =
            serde_json::from_slice(&r_own.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(
            own_json,
            serde_json::json!({
                "pubkey": owner.nostr_pubkey_hex64(),
                "roles": ["owner"],
                "primary_role": "owner",
                "enrolled_cohorts": [],
                "is_banned": false,
            })
        );

        let r_replay = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/member/me")
                    .header("x-nostr-auth", own_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_replay.status(), StatusCode::UNAUTHORIZED);

        // 3b. Standard NIP-98 `Authorization: Nostr <base64>` header (without X-Nostr-Auth) succeeds!
        let b64_encode = |input: &[u8]| -> String {
            const TBL: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in input.chunks(3) {
                let b0 = chunk[0];
                let b1 = *chunk.get(1).unwrap_or(&0);
                let b2 = *chunk.get(2).unwrap_or(&0);
                let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
                out.push(TBL[((n >> 18) & 0x3f) as usize] as char);
                out.push(TBL[((n >> 12) & 0x3f) as usize] as char);
                out.push(if chunk.len() > 1 {
                    TBL[((n >> 6) & 0x3f) as usize] as char
                } else {
                    '='
                });
                out.push(if chunk.len() > 2 {
                    TBL[(n & 0x3f) as usize] as char
                } else {
                    '='
                });
            }
            out
        };
        let own_hdr_b64 = sign_me(&owner, me_url, "GET", now, "n-own-b64");
        let r_own_b64 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/member/me")
                    .header(
                        header::AUTHORIZATION,
                        format!("Nostr {}", b64_encode(own_hdr_b64.as_bytes())),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_own_b64.status(), StatusCode::OK);
        assert_sec_headers(r_own_b64.headers());
        let own_b64_json: Value =
            serde_json::from_slice(&r_own_b64.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(own_b64_json["primary_role"], "owner");

        // 4. Multi-role member -> primary_role resolves Educator > VerifiedMerchant > Neighbor
        let mem_hdr1 = sign_me(&member, me_url, "GET", now, "n-mem-1");
        let r_mem1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/member/me")
                    .header("x-nostr-auth", mem_hdr1)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_mem1.status(), StatusCode::OK);
        assert_sec_headers(r_mem1.headers());
        let mem_json1: Value =
            serde_json::from_slice(&r_mem1.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(
            mem_json1,
            serde_json::json!({
                "pubkey": member.nostr_pubkey_hex64(),
                "roles": ["neighbor", "verified_merchant", "educator"],
                "primary_role": "educator",
                "enrolled_cohorts": ["classroom-btc-101"],
                "is_banned": false,
            })
        );

        // 5. Live role promotion (Neighbor -> BoardAdmin) immediately reflected on next GET /api/v1/member/me
        state
            .upsert_member(
                member.nostr_pubkey_hex64(),
                &[CommunityRole::Neighbor, CommunityRole::BoardAdmin],
                &["classroom-btc-101".to_string()],
                false,
                "t-me-promote",
            )
            .await
            .unwrap();
        let mem_hdr2 = sign_me(&member, me_url, "GET", now, "n-mem-2");
        let r_mem2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/member/me")
                    .header("x-nostr-auth", mem_hdr2)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_mem2.status(), StatusCode::OK);
        let mem_json2: Value =
            serde_json::from_slice(&r_mem2.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(mem_json2["primary_role"], "board_admin");
        assert_eq!(mem_json2["roles"], serde_json::json!(["neighbor", "board_admin"]));

        // 6. Banned member -> uniform 403 {"error_code":"RELAY_MEMBERSHIP_DENIED"}
        state
            .revoke_member_access_live(member.nostr_pubkey_hex64(), &[], &[], true, None, "t-me-ban")
            .await
            .unwrap();
        let mem_hdr3 = sign_me(&member, me_url, "GET", now, "n-mem-3");
        let r_ban = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/member/me")
                    .header("x-nostr-auth", mem_hdr3)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ban.status(), StatusCode::FORBIDDEN);
        assert_sec_headers(r_ban.headers());
        let ban_json: Value =
            serde_json::from_slice(&r_ban.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(ban_json, serde_json::json!({ "error_code": "RELAY_MEMBERSHIP_DENIED" }));

        // 7. SEC-D-07: Duplicate `X-Nostr-Auth` or duplicate `Authorization` headers fail closed (401)
        let dup_x1 = sign_me(&owner, me_url, "GET", now, "n-dup-x1");
        let dup_x2 = sign_me(&owner, me_url, "GET", now, "n-dup-x2");
        let r_dup_x = build_router(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/member/me")
                    .header("x-nostr-auth", dup_x1.clone())
                    .header("x-nostr-auth", dup_x2)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_dup_x.status(), StatusCode::UNAUTHORIZED);

        let dup_a1 = format!("Nostr {}", b64_encode(sign_me(&owner, me_url, "GET", now, "n-dup-a1").as_bytes()));
        let dup_a2 = format!("Nostr {}", b64_encode(sign_me(&owner, me_url, "GET", now, "n-dup-a2").as_bytes()));
        let r_dup_a = build_router(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/member/me")
                    .header(header::AUTHORIZATION, dup_a1)
                    .header(header::AUTHORIZATION, dup_a2)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_dup_a.status(), StatusCode::UNAUTHORIZED);

        let r_bad_auth_combo = build_router(state)
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/member/me")
                    .header("x-nostr-auth", dup_x1)
                    .header(header::AUTHORIZATION, "Bearer unexpected")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bad_auth_combo.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn sprint_d1_remediation_sec_d02_d03_d04_group_meta_hardening() {
        use core_custody::SeparatedKeyVault;
        use tokio_tungstenite::{connect_async, tungstenite::Message as TungsteniteMsg};

        let clock = Arc::new(VirtualClock::new(1_700_980_000));
        let rng = Arc::new(SeededDeterministicRng::new(9203));
        let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-r-own").unwrap();
        let mod_steward = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-r-mod").unwrap();
        let alice = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-r-ali").unwrap();
        let bob = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-r-bob").unwrap();
        let charlie = SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-r-chr").unwrap();
        let tourist = SeparatedKeyVault::generate_new(rng.as_ref(), "666666", "t-r-tur").unwrap();

        let cfg = RelayServerConfig {
            community_slug: "sprint-d1-sec-rem".to_string(),
            boot: RelayBootConfig {
                require_relay_membership: true,
                nip42_enforce_read: true,
                nip42_enforce_write: true,
                reject_legacy_nip04: true,
                canonical_wss_url: "wss://relay.d1rem.example".to_string(),
                rate_limiter_enabled: true,
                owner_pubkey_hex64: owner.nostr_pubkey_hex64().to_string(),
            },
            blossom_url: "https://media.d1rem.example".to_string(),
            max_connections_per_pubkey: 5,
            events_per_minute_per_pubkey: 120,
            pre_auth_timeout_secs: 15,
            enforce_blossom_host_header: false,
            allow_shop_manager_in_merchants: true,
            directory_card: DirectoryCard7Fields {
                name: "Sprint D1 Rem Hub".to_string(),
                welcome_summary: "Security remediation regression tests.".to_string(),
                approx_member_count: 6,
                verified_merchant_count: 1,
                supported_languages: vec!["en".to_string()],
                local_currency: "KES".to_string(),
                public_classroom_preview_refs: vec![],
            },
            lnurl_profile: None,
            lnurl_min_sendable_msats: DEFAULT_LNURL_MIN_SENDABLE_MSATS,
            lnurl_max_sendable_msats: DEFAULT_LNURL_MAX_SENDABLE_MSATS,
            platform_lnurl_nostr_pubkey: None,
        };

        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let state = RelayAppState::try_new(pool.clone(), cfg.clone(), clock.clone(), rng.clone(), "t-r-boot")
            .await
            .unwrap();
        for (v, role) in [
            (&mod_steward, CommunityRole::Moderator),
            (&alice, CommunityRole::Neighbor),
            (&bob, CommunityRole::Neighbor),
            (&charlie, CommunityRole::Neighbor),
            (&tourist, CommunityRole::Tourist),
        ] {
            state
                .upsert_member(v.nostr_pubkey_hex64(), &[role], &[], false, "t-r-admit")
                .await
                .unwrap();
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        type TestWsStream = tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >;

        async fn connect_and_auth(
            url: &str,
            vault: &SeparatedKeyVault,
            now_ts: i64,
        ) -> TestWsStream {
            let (mut ws, _) = connect_async(url).await.unwrap();
            let auth_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let parsed: Vec<Value> = serde_json::from_str(&auth_frame).unwrap();
            let challenge = parsed[1].as_str().unwrap();
            let auth_ev = vault
                .sign_nostr_event(
                    now_ts,
                    22242,
                    vec![
                        vec!["relay".to_string(), "wss://relay.d1rem.example".to_string()],
                        vec!["challenge".to_string(), challenge.to_string()],
                    ],
                    String::new(),
                    "t-r-auth",
                )
                .unwrap();
            ws.send(TungsteniteMsg::Text(
                serde_json::json!(["AUTH", auth_ev]).to_string().into(),
            ))
            .await
            .unwrap();
            let ok_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let ok: Vec<Value> = serde_json::from_str(&ok_frame).unwrap();
            assert_eq!(ok[2], true, "auth failed: {ok_frame}");
            ws
        }

        async fn next_json(ws: &mut TestWsStream) -> Vec<Value> {
            let frame = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .into_text()
                .unwrap();
            serde_json::from_str::<Vec<Value>>(&frame).unwrap()
        }

        async fn expect_no_frame(ws: &mut TestWsStream) {
            let res = tokio::time::timeout(Duration::from_millis(120), ws.next()).await;
            assert!(res.is_err(), "unexpected WS frame delivered: {res:?}");
        }

        async fn collect_req_30078_slugs(ws: &mut TestWsStream, sub_id: &str) -> Vec<String> {
            ws.send(TungsteniteMsg::Text(
                serde_json::json!(["REQ", sub_id, { "kinds": [30078] }])
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
            let mut slugs = Vec::new();
            loop {
                let frame = next_json(ws).await;
                if frame[0] == "EOSE" && frame[1] == sub_id {
                    break;
                }
                if frame[0] == "EVENT" && frame[1] == sub_id {
                    let content_str = frame[2]["content"].as_str().unwrap();
                    let v: Value = serde_json::from_str(content_str).unwrap();
                    if let Some(s) = v["slug"].as_str() {
                        slugs.push(s.to_string());
                    }
                }
            }
            ws.send(TungsteniteMsg::Text(
                serde_json::json!(["CLOSE", sub_id]).to_string().into(),
            ))
            .await
            .unwrap();
            slugs
        }

        let ws_url = format!("ws://{addr}/ws");
        let now = clock.now_unix();
        let mut ws_owner = connect_and_auth(&ws_url, &owner, now).await;
        let mut ws_mod = connect_and_auth(&ws_url, &mod_steward, now).await;
        let mut ws_alice = connect_and_auth(&ws_url, &alice, now).await;
        let mut ws_bob = connect_and_auth(&ws_url, &bob, now).await;
        let mut ws_charlie = connect_and_auth(&ws_url, &charlie, now).await;
        let mut ws_tourist = connect_and_auth(&ws_url, &tourist, now).await;

        let alice_pk = alice.nostr_pubkey_hex64();
        let alice_tag = community_group_creator_slug_tag(alice_pk);
        let bob_tag = community_group_creator_slug_tag(bob.nostr_pubkey_hex64());

        // --- SEC-D-02A: Reject `#`-prefixed slug in d-tag and JSON `slug` ---
        let hash_d_ev = alice
            .sign_nostr_event(
                now,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec![
                        "d".to_string(),
                        format!("kijiji/group/#group-hash-{alice_tag}/{alice_pk}"),
                    ],
                ],
                serde_json::json!({
                    "slug": format!("#group-hash-{alice_tag}"),
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-hash-d",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", hash_d_ev]).to_string().into(),
            ))
            .await
            .unwrap();
        let res = next_json(&mut ws_alice).await;
        assert_eq!(res[2], false, "#-prefix in d-tag MUST be rejected");
        assert!(res[3].as_str().unwrap().contains("RELAY_CHANNEL_ACL_DENIED"));

        let hash_json_ev = alice
            .sign_nostr_event(
                now,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec![
                        "d".to_string(),
                        format!("kijiji/group/group-hash-{alice_tag}/{alice_pk}"),
                    ],
                ],
                serde_json::json!({
                    "slug": format!("#group-hash-{alice_tag}"),
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-hash-json",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", hash_json_ev]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_alice).await[2], false);

        // --- SEC-D-02B: Reject NIP-40 `expiration` tag on kind:30078 group metadata ---
        let expiring_ev = alice
            .sign_nostr_event(
                now,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec![
                        "d".to_string(),
                        format!("kijiji/group/group-exp-{alice_tag}/{alice_pk}"),
                    ],
                    vec!["expiration".to_string(), (now + 3600).to_string()],
                ],
                serde_json::json!({
                    "slug": format!("group-exp-{alice_tag}"),
                    "access_mode": "invite_only",
                    "archived": false,
                })
                .to_string(),
                "t-exp-meta",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", expiring_ev]).to_string().into(),
            ))
            .await
            .unwrap();
        let res = next_json(&mut ws_alice).await;
        assert_eq!(res[2], false, "NIP-40 expiration on kind:30078 MUST be rejected");
        assert!(res[3].as_str().unwrap().contains("RELAY_CHANNEL_ACL_DENIED"));

        // --- SEC-D-02C: Enforce SEC-SB-02A 80-bit creator_slug_tag for non-stewards; Steward retains vanity ---
        let bare_vanity_non_steward = alice
            .sign_nostr_event(
                now,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("kijiji/group/group-vanity/{alice_pk}")],
                ],
                serde_json::json!({
                    "slug": "group-vanity",
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-vanity-deny",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", bare_vanity_non_steward]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_alice).await[2], false);

        let wrong_tag_non_steward = alice
            .sign_nostr_event(
                now,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec![
                        "d".to_string(),
                        format!("kijiji/group/group-spoof-{bob_tag}/{alice_pk}"),
                    ],
                ],
                serde_json::json!({
                    "slug": format!("group-spoof-{bob_tag}"),
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-wrong-tag",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", wrong_tag_non_steward]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_alice).await[2], false);

        let steward_vanity = owner
            .sign_nostr_event(
                now,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "kijiji/group/group-steward-vanity".to_string()],
                ],
                serde_json::json!({
                    "slug": "group-steward-vanity",
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-steward-vanity",
            )
            .unwrap();
        ws_owner
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", steward_vanity]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_owner).await[2], true);

        // --- SEC-D-04: Live WS fanout & REQ backfill gating for invite_only & Tourist ---
        for (ws, sub) in [
            (&mut ws_owner, "live-own"),
            (&mut ws_alice, "live-ali"),
            (&mut ws_bob, "live-bob"),
            (&mut ws_charlie, "live-chr"),
            (&mut ws_tourist, "live-tur"),
        ] {
            ws.send(TungsteniteMsg::Text(
                serde_json::json!(["REQ", sub, { "kinds": [30078] }])
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
            // Drain backfill (e.g. group-steward-vanity for non-Tourists) until EOSE
            loop {
                let f = next_json(ws).await;
                if f[0] == "EOSE" {
                    break;
                }
                if sub == "live-tur" {
                    panic!("Tourist MUST NEVER receive kijiji/group kind:30078 backfill: {f:?}");
                }
            }
        }

        // Alice creates #1 (open_community) -> Owner, Alice, Bob, Charlie get live EVENT; Tourist gets NONE!
        let open_slug = format!("group-open1-{alice_tag}");
        let open_d = format!("kijiji/group/{open_slug}/{alice_pk}");
        let ev_open = alice
            .sign_nostr_event(
                now + 1,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), open_d.clone()]],
                serde_json::json!({
                    "slug": open_slug,
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-open1",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", ev_open]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_alice).await[2], true);
        // Live fanout checks
        assert_eq!(next_json(&mut ws_alice).await[0], "EVENT");
        assert_eq!(next_json(&mut ws_owner).await[0], "EVENT");
        assert_eq!(next_json(&mut ws_bob).await[0], "EVENT");
        assert_eq!(next_json(&mut ws_charlie).await[0], "EVENT");
        expect_no_frame(&mut ws_tourist).await;

        // Alice creates #2 (invite_only with Bob) -> Owner, Alice, Bob get live EVENT; Charlie & Tourist get NONE!
        let secret_slug = format!("group-sec2-{alice_tag}");
        let secret_d = format!("kijiji/group/{secret_slug}/{alice_pk}");
        let ev_secret = alice
            .sign_nostr_event(
                now + 2,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), secret_d]],
                serde_json::json!({
                    "slug": secret_slug,
                    "access_mode": "invite_only",
                    "member_pubkeys": [bob.nostr_pubkey_hex64()],
                    "archived": false,
                })
                .to_string(),
                "t-sec2",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", ev_secret]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_alice).await[2], true);
        assert_eq!(next_json(&mut ws_alice).await[0], "EVENT");
        assert_eq!(next_json(&mut ws_owner).await[0], "EVENT");
        assert_eq!(next_json(&mut ws_bob).await[0], "EVENT");
        expect_no_frame(&mut ws_charlie).await;
        expect_no_frame(&mut ws_tourist).await;

        // Close live subs before testing fresh REQ backfill
        for (ws, sub) in [
            (&mut ws_owner, "live-own"),
            (&mut ws_alice, "live-ali"),
            (&mut ws_bob, "live-bob"),
            (&mut ws_charlie, "live-chr"),
            (&mut ws_tourist, "live-tur"),
        ] {
            ws.send(TungsteniteMsg::Text(
                serde_json::json!(["CLOSE", sub]).to_string().into(),
            ))
            .await
            .unwrap();
        }

        // Fresh REQ backfill checks (`SEC-D-04`)
        let own_slugs = collect_req_30078_slugs(&mut ws_owner, "bf-own").await;
        let ali_slugs = collect_req_30078_slugs(&mut ws_alice, "bf-ali").await;
        let bob_slugs = collect_req_30078_slugs(&mut ws_bob, "bf-bob").await;
        let chr_slugs = collect_req_30078_slugs(&mut ws_charlie, "bf-chr").await;
        let tur_slugs = collect_req_30078_slugs(&mut ws_tourist, "bf-tur").await;

        assert!(own_slugs.contains(&secret_slug) && own_slugs.contains(&open_slug));
        assert!(ali_slugs.contains(&secret_slug) && ali_slugs.contains(&open_slug));
        assert!(bob_slugs.contains(&secret_slug) && bob_slugs.contains(&open_slug));
        assert!(chr_slugs.contains(&open_slug));
        assert!(
            !chr_slugs.contains(&secret_slug),
            "non-invited Neighbor MUST NOT see invite_only kind:30078 metadata in REQ backfill"
        );
        assert!(
            tur_slugs.is_empty(),
            "Tourist MUST NEVER see any kijiji/group kind:30078 metadata in REQ backfill: {tur_slugs:?}"
        );

        // --- SEC-D-02D: Relay-side per-member 3/24h creation rate limit ---
        // Alice has already created 2 groups (open1, sec2). Group #3 succeeds:
        let third_slug = format!("group-thr3-{alice_tag}");
        let ev_third = alice
            .sign_nostr_event(
                now + 3,
                30078,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), format!("kijiji/group/{third_slug}/{alice_pk}")],
                ],
                serde_json::json!({
                    "slug": third_slug,
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-thr3",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", ev_third]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_alice).await[2], true);

        // Updating existing group #1 does NOT consume new-group creation quota:
        let ev_update_open = alice
            .sign_nostr_event(
                now + 4,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), open_d.clone()]],
                serde_json::json!({
                    "slug": open_slug,
                    "name": "Updated Open 1",
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-upd1",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", ev_update_open]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_alice).await[2], true);

        // Group #4 within 24h MUST be rejected with RELAY_RATE_LIMITED!
        let fourth_slug = format!("group-fth4-{alice_tag}");
        let fourth_d = format!("kijiji/group/{fourth_slug}/{alice_pk}");
        let ev_fourth_denied = alice
            .sign_nostr_event(
                now + 5,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), fourth_d.clone()]],
                serde_json::json!({
                    "slug": fourth_slug,
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-fth4-deny",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", ev_fourth_denied]).to_string().into(),
            ))
            .await
            .unwrap();
        let rl_res = next_json(&mut ws_alice).await;
        assert_eq!(rl_res[2], false, "4th group in 24h MUST be rate limited");
        assert!(rl_res[3].as_str().unwrap().contains("RELAY_RATE_LIMITED"));

        // Advancing ClockPort past 86_400s from the earliest creation (`now + 1`) allows Alice's 4th group!
        clock.advance_seconds(86_405);
        let now_next_day = clock.now_unix();
        let ev_fourth_ok = alice
            .sign_nostr_event(
                now_next_day,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), fourth_d]],
                serde_json::json!({
                    "slug": fourth_slug,
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-fth4-ok",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", ev_fourth_ok]).to_string().into(),
            ))
            .await
            .unwrap();
        let fourth_ok = next_json(&mut ws_alice).await;
        assert_eq!(fourth_ok[2], true, "4th group after 24h window MUST succeed: {fourth_ok:?}");

        // --- SEC-D-03: Durable Steward archival survives Steward demotion/ban & relay restart ---
        let mod_archive = mod_steward
            .sign_nostr_event(
                now_next_day + 1,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), open_d.clone()]],
                serde_json::json!({
                    "slug": open_slug,
                    "access_mode": "open_community",
                    "archived": true,
                })
                .to_string(),
                "t-mod-arch",
            )
            .unwrap();
        ws_mod
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", mod_archive]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_mod).await[2], true);

        // Verify durable `moderation_audit_log` entry exists!
        let audit_count = state
            .pool
            .fetch_scalar_i64(
                "SELECT COUNT(*) FROM moderation_audit_log \
                 WHERE action = 'GROUP_ARCHIVED_BY_STEWARD' AND target_ref = ?1 AND reason_code = 'STEWARD_GROUP_ARCHIVED'",
                &[BindParam::Text(&format!("group:{open_slug}"))],
            )
            .await
            .unwrap();
        assert_eq!(audit_count, 1);

        // Demote & ban the archiving Moderator, then refresh live ACLs!
        state
            .revoke_member_access_live(
                mod_steward.nostr_pubkey_hex64(),
                &[],
                &[],
                true,
                None,
                "t-ban-mod",
            )
            .await
            .unwrap();
        state
            .refresh_community_groups_and_member_acls("t-post-ban-refresh")
            .await
            .unwrap();

        // Creator Alice STILL cannot unarchive or post to `open_slug` after archiving Steward was banned!
        let post_demote_unarch = alice
            .sign_nostr_event(
                now_next_day + 10,
                30078,
                vec![vec!["-".to_string()], vec!["d".to_string(), open_d]],
                serde_json::json!({
                    "slug": open_slug,
                    "access_mode": "open_community",
                    "archived": false,
                })
                .to_string(),
                "t-post-demote-unarch",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", post_demote_unarch]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_alice).await[2], false);

        let post_demote_msg = alice
            .sign_nostr_event(
                now_next_day + 11,
                9,
                vec![
                    vec!["-".to_string()],
                    vec!["h".to_string(), open_slug.clone()],
                ],
                "still locked after steward ban".to_string(),
                "t-post-demote-msg",
            )
            .unwrap();
        ws_alice
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", post_demote_msg]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json(&mut ws_alice).await[2], false);

        // Full relay restart over the same DB MUST STILL keep `open_slug` permanently archived!
        let rebooted = RelayAppState::try_new(pool, cfg, clock, rng, "t-r-reboot")
            .await
            .unwrap();
        let (_, alice_pol_reboot) = rebooted
            .subscriptions
            .get_member_acl(alice_pk)
            .unwrap();
        assert!(
            !alice_pol_reboot.open_community_groups.contains(&open_slug),
            "Steward archival MUST survive Steward ban + full relay restart"
        );
        assert!(rebooted.is_community_group_archived(&open_slug));

        srv.abort();
    }

    #[tokio::test]
    async fn fa1_kind30023_classroom_lesson_acl_blocks_leaks_on_req_and_live_broadcast_and_revokes_on_course_update() {
        use core_custody::SeparatedKeyVault;
        use tokio_tungstenite::{connect_async, tungstenite::Message as TungsteniteMsg};

        let clock = Arc::new(VirtualClock::new(1_701_500_000));
        let rng = Arc::new(SeededDeterministicRng::new(77_101));
        let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-fa1-own").unwrap();
        let educator = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-fa1-ed").unwrap();
        let prog_member =
            SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-fa1-pm").unwrap();
        let neighbor = SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-fa1-nb").unwrap();
        let tourist = SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-fa1-tr").unwrap();

        let cfg = RelayServerConfig {
            community_slug: "fa1-classroom-acl".to_string(),
            boot: RelayBootConfig {
                require_relay_membership: true,
                nip42_enforce_read: true,
                nip42_enforce_write: true,
                reject_legacy_nip04: true,
                canonical_wss_url: "wss://relay.fa1acl.example".to_string(),
                rate_limiter_enabled: true,
                owner_pubkey_hex64: owner.nostr_pubkey_hex64().to_string(),
            },
            blossom_url: "https://media.fa1acl.example".to_string(),
            max_connections_per_pubkey: 5,
            events_per_minute_per_pubkey: 200,
            pre_auth_timeout_secs: 15,
            enforce_blossom_host_header: false,
            allow_shop_manager_in_merchants: true,
            directory_card: DirectoryCard7Fields {
                name: "FA1 Classroom Hub".to_string(),
                welcome_summary: "Classroom ACL verification.".to_string(),
                approx_member_count: 5,
                verified_merchant_count: 1,
                supported_languages: vec!["en".to_string()],
                local_currency: "KES".to_string(),
                public_classroom_preview_refs: vec![],
            },
            lnurl_profile: None,
            lnurl_min_sendable_msats: DEFAULT_LNURL_MIN_SENDABLE_MSATS,
            lnurl_max_sendable_msats: DEFAULT_LNURL_MAX_SENDABLE_MSATS,
            platform_lnurl_nostr_pubkey: None,
        };

        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let state = RelayAppState::try_new(
            pool.clone(),
            cfg.clone(),
            clock.clone(),
            rng.clone(),
            "t-fa1-boot",
        )
        .await
        .unwrap();

        for (vault, role) in [
            (&educator, CommunityRole::Educator),
            (&prog_member, CommunityRole::ProgramMember),
            (&neighbor, CommunityRole::Neighbor),
            (&tourist, CommunityRole::Tourist),
        ] {
            state
                .upsert_member(
                    vault.nostr_pubkey_hex64(),
                    &[role],
                    &[],
                    false,
                    "t-fa1-admit",
                )
                .await
                .unwrap();
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        type TestWs = tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >;

        async fn ws_auth(url: &str, vault: &SeparatedKeyVault, now_ts: i64) -> TestWs {
            let (mut ws, _) = connect_async(url).await.unwrap();
            let auth_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let parsed: Vec<Value> = serde_json::from_str(&auth_frame).unwrap();
            assert_eq!(parsed[0], "AUTH");
            let challenge = parsed[1].as_str().unwrap();
            let auth_ev = vault
                .sign_nostr_event(
                    now_ts,
                    22242,
                    vec![
                        vec!["relay".to_string(), "wss://relay.fa1acl.example".to_string()],
                        vec!["challenge".to_string(), challenge.to_string()],
                    ],
                    String::new(),
                    "t-fa1-auth",
                )
                .unwrap();
            ws.send(TungsteniteMsg::Text(
                serde_json::json!(["AUTH", auth_ev]).to_string().into(),
            ))
            .await
            .unwrap();
            let ok_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let ok_json: Vec<Value> = serde_json::from_str(&ok_frame).unwrap();
            assert_eq!(ok_json[0], "OK");
            assert_eq!(ok_json[2], true);
            ws
        }

        async fn next_json_frame(ws: &mut TestWs) -> Vec<Value> {
            let txt = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .expect("timed out waiting for WS frame")
                .unwrap()
                .unwrap()
                .into_text()
                .unwrap();
            serde_json::from_str(&txt).unwrap()
        }

        async fn collect_req_ids(ws: &mut TestWs, sub_id: &str) -> Vec<String> {
            ws.send(TungsteniteMsg::Text(
                serde_json::json!(["REQ", sub_id, { "kinds": [30023] }])
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
            let mut ids = Vec::new();
            loop {
                let frame = next_json_frame(ws).await;
                if frame[0] == "EOSE" && frame[1] == sub_id {
                    break;
                }
                if frame[0] == "EVENT" && frame[1] == sub_id {
                    ids.push(frame[2]["id"].as_str().unwrap().to_string());
                }
            }
            ws.send(TungsteniteMsg::Text(
                serde_json::json!(["CLOSE", sub_id]).to_string().into(),
            ))
            .await
            .unwrap();
            ids
        }

        let ws_url = format!("ws://{addr}/ws");
        let now = clock.now_unix();
        let mut ws_ed = ws_auth(&ws_url, &educator, now).await;
        let mut ws_pm = ws_auth(&ws_url, &prog_member, now).await;
        let mut ws_nb = ws_auth(&ws_url, &neighbor, now).await;
        let mut ws_tr = ws_auth(&ws_url, &tourist, now).await;

        let ed_pk = educator.nostr_pubkey_hex64();

        // 1. Publish two courses via WS:
        //    - `mothers-cohort`: strictly `program_member` only
        //    - `visitors-tour`: Visitors Welcome (`tourist` + `neighbor`)
        let course_mothers = educator
            .sign_nostr_event(
                now,
                30004,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "mothers-cohort".to_string()],
                    vec!["role".to_string(), "program_member".to_string()],
                    vec!["a".to_string(), format!("30023:{ed_pk}:mothers-l1")],
                ],
                "Mothers Cohort Syllabus".to_string(),
                "t-fa1-c-mom",
            )
            .unwrap();
        let course_tour = educator
            .sign_nostr_event(
                now,
                30004,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "visitors-tour".to_string()],
                    vec!["role".to_string(), "tourist".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                    vec!["a".to_string(), format!("30023:{ed_pk}:tour-l1")],
                ],
                "Visitors Tour Syllabus".to_string(),
                "t-fa1-c-tour",
            )
            .unwrap();
        for ev in [&course_mothers, &course_tour] {
            ws_ed
                .send(TungsteniteMsg::Text(
                    serde_json::json!(["EVENT", ev]).to_string().into(),
                ))
                .await
                .unwrap();
            let ok = next_json_frame(&mut ws_ed).await;
            assert_eq!(ok[2], true, "course publish must succeed: {ok:?}");
        }

        // Open persistent live subscriptions for `kind:30023` on all 4 peers before publishing lessons
        for ws in [&mut ws_ed, &mut ws_pm, &mut ws_nb, &mut ws_tr] {
            ws.send(TungsteniteMsg::Text(
                serde_json::json!(["REQ", "live-30023", { "kinds": [30023] }])
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
            let eose = next_json_frame(ws).await;
            assert_eq!(eose[0], "EOSE");
        }

        // 2. Publish `program_member`-only lesson (`mothers-l1`) -> ONLY Educator & ProgramMember receive it live!
        let lesson_mothers = educator
            .sign_nostr_event(
                now + 1,
                30023,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "mothers-l1".to_string()],
                    vec!["course".to_string(), "mothers-cohort".to_string()],
                    vec!["title".to_string(), "Cohort Private Lesson".to_string()],
                ],
                "Strictly for program_member cohort.".to_string(),
                "t-fa1-l-mom",
            )
            .unwrap();
        ws_ed
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", lesson_mothers]).to_string().into(),
            ))
            .await
            .unwrap();
        // Educator receives both OK and live EVENT
        let ed_f1 = next_json_frame(&mut ws_ed).await;
        let ed_f2 = next_json_frame(&mut ws_ed).await;
        let ed_got_ok = (ed_f1[0] == "OK" && ed_f1[2] == true)
            || (ed_f2[0] == "OK" && ed_f2[2] == true);
        let ed_got_ev = (ed_f1[0] == "EVENT" && ed_f1[2]["id"] == lesson_mothers.id)
            || (ed_f2[0] == "EVENT" && ed_f2[2]["id"] == lesson_mothers.id);
        assert!(ed_got_ok && ed_got_ev);

        // ProgramMember receives `lesson_mothers` live!
        let pm_live = next_json_frame(&mut ws_pm).await;
        assert_eq!(pm_live[0], "EVENT");
        assert_eq!(pm_live[2]["id"], lesson_mothers.id);

        // 3. Publish `visitors-tour` lesson (`tour-l1`) -> Tourist, Neighbor, Educator receive it live!
        //    (Crucially, Tourist & Neighbor MUST NOT have received `lesson_mothers` before `tour-l1`!)
        let lesson_tour_v1 = educator
            .sign_nostr_event(
                now + 2,
                30023,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "tour-l1".to_string()],
                    vec!["course".to_string(), "visitors-tour".to_string()],
                    vec!["title".to_string(), "Welcome Tour".to_string()],
                ],
                "Welcome visitors!".to_string(),
                "t-fa1-l-tour1",
            )
            .unwrap();
        ws_ed
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", lesson_tour_v1]).to_string().into(),
            ))
            .await
            .unwrap();
        let _ = next_json_frame(&mut ws_ed).await;
        let _ = next_json_frame(&mut ws_ed).await;

        let tr_live = next_json_frame(&mut ws_tr).await;
        assert_eq!(tr_live[0], "EVENT");
        assert_eq!(
            tr_live[2]["id"], lesson_tour_v1.id,
            "Tourist must receive ONLY tour-l1 (NEVER mothers-l1!)"
        );

        let nb_live = next_json_frame(&mut ws_nb).await;
        assert_eq!(nb_live[0], "EVENT");
        assert_eq!(
            nb_live[2]["id"], lesson_tour_v1.id,
            "Neighbor must receive ONLY tour-l1 (NEVER mothers-l1!)"
        );

        // 4. Verify raw WS `REQ {"kinds":[30023]}` backfill isolation across all 4 roles
        assert_eq!(
            collect_req_ids(&mut ws_tr, "bf-tr-1").await,
            vec![lesson_tour_v1.id.clone()]
        );
        assert_eq!(
            collect_req_ids(&mut ws_nb, "bf-nb-1").await,
            vec![lesson_tour_v1.id.clone()]
        );
        assert_eq!(
            collect_req_ids(&mut ws_pm, "bf-pm-1").await,
            vec![lesson_mothers.id.clone()]
        );
        let ed_ids = collect_req_ids(&mut ws_ed, "bf-ed-1").await;
        assert_eq!(ed_ids.len(), 2);
        assert!(ed_ids.contains(&lesson_mothers.id));
        assert!(ed_ids.contains(&lesson_tour_v1.id));

        // 5. Update `visitors-tour` course to REMOVE `tourist` (now `neighbor` only, listing both `tour-l1` and `tour-l2`) ->
        //    Tourist access MUST be revoked immediately on BOTH backfill AND live broadcast!
        let course_tour_v2 = educator
            .sign_nostr_event(
                now + 10,
                30004,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "visitors-tour".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                    vec!["a".to_string(), format!("30023:{ed_pk}:tour-l1")],
                    vec!["a".to_string(), format!("30023:{ed_pk}:tour-l2")],
                ],
                "Neighbors-only Tour Syllabus".to_string(),
                "t-fa1-c-tour-v2",
            )
            .unwrap();
        ws_ed
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", course_tour_v2]).to_string().into(),
            ))
            .await
            .unwrap();
        let ok_v2 = next_json_frame(&mut ws_ed).await;
        assert_eq!(ok_v2[2], true);

        // Backfill after course update: Tourist sees 0 lessons; Neighbor still sees tour-l1!
        assert!(
            collect_req_ids(&mut ws_tr, "bf-tr-2").await.is_empty(),
            "Tourist MUST be immediately revoked from tour-l1 once removed from course"
        );
        assert_eq!(
            collect_req_ids(&mut ws_nb, "bf-nb-2").await,
            vec![lesson_tour_v1.id.clone()]
        );

        // Live broadcast after course update: publish updated tour-l2 -> Neighbor receives live, Tourist does NOT!
        let lesson_tour_v2 = educator
            .sign_nostr_event(
                now + 11,
                30023,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "tour-l2".to_string()],
                    vec!["course".to_string(), "visitors-tour".to_string()],
                    vec!["title".to_string(), "Neighbors-only follow-up".to_string()],
                ],
                "Neighbors only now.".to_string(),
                "t-fa1-l-tour2",
            )
            .unwrap();
        ws_ed
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", lesson_tour_v2]).to_string().into(),
            ))
            .await
            .unwrap();
        let _ = next_json_frame(&mut ws_ed).await;
        let _ = next_json_frame(&mut ws_ed).await;

        let nb_live_v2 = next_json_frame(&mut ws_nb).await;
        assert_eq!(nb_live_v2[0], "EVENT");
        assert_eq!(nb_live_v2[2]["id"], lesson_tour_v2.id);

        // Tourist's open `"live-30023"` MUST receive ZERO live broadcast frames for `lesson_tour_v2`!
        let tr_no_leak = tokio::time::timeout(Duration::from_millis(120), ws_tr.next()).await;
        assert!(
            tr_no_leak.is_err(),
            "Tourist must NOT receive live broadcast for revoked course lesson, got: {tr_no_leak:?}"
        );

        // 6. Full relay reboot over same SQLite DB MUST re-hydrate `ClassroomLessonAclIndex` accurately
        let rebooted = RelayAppState::try_new(pool, cfg, clock, rng, "t-fa1-reboot")
            .await
            .unwrap();
        assert_eq!(
            rebooted.resolve_classroom_lesson_allowed_roles(&lesson_mothers),
            Some(vec![CommunityRole::ProgramMember])
        );
        assert_eq!(
            rebooted.resolve_classroom_lesson_allowed_roles(&lesson_tour_v1),
            Some(vec![CommunityRole::Neighbor])
        );

        srv.abort();
    }

    #[tokio::test]
    async fn fa1_orphan_blob_gc_prunes_unreferenced_old_b1_and_quarantined_while_preserving_referenced_and_class_a_b2() {
        use core_custody::SeparatedKeyVault;

        let clock = Arc::new(VirtualClock::new(1_750_000_000));
        let rng = Arc::new(SeededDeterministicRng::new(88_202));
        let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-gc-own").unwrap();
        let cfg = RelayServerConfig {
            community_slug: "fa1-orphan-gc".to_string(),
            boot: RelayBootConfig {
                require_relay_membership: true,
                nip42_enforce_read: true,
                nip42_enforce_write: true,
                reject_legacy_nip04: true,
                canonical_wss_url: "wss://relay.fa1gc.example".to_string(),
                rate_limiter_enabled: true,
                owner_pubkey_hex64: owner.nostr_pubkey_hex64().to_string(),
            },
            blossom_url: "https://media.fa1gc.example".to_string(),
            max_connections_per_pubkey: 5,
            events_per_minute_per_pubkey: 100,
            pre_auth_timeout_secs: 15,
            enforce_blossom_host_header: false,
            allow_shop_manager_in_merchants: true,
            directory_card: DirectoryCard7Fields {
                name: "FA1 GC Hub".to_string(),
                welcome_summary: "Blossom GC test.".to_string(),
                approx_member_count: 1,
                verified_merchant_count: 0,
                supported_languages: vec!["en".to_string()],
                local_currency: "KES".to_string(),
                public_classroom_preview_refs: vec![],
            },
            lnurl_profile: None,
            lnurl_min_sendable_msats: DEFAULT_LNURL_MIN_SENDABLE_MSATS,
            lnurl_max_sendable_msats: DEFAULT_LNURL_MAX_SENDABLE_MSATS,
            platform_lnurl_nostr_pubkey: None,
        };

        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let state = RelayAppState::try_new(pool, cfg, clock.clone(), rng, "t-gc-boot")
            .await
            .unwrap();
        let now = clock.now_unix();
        let owner_pk = owner.nostr_pubkey_hex64();

        let sha_b1_orphan_old = "a".repeat(64);
        let sha_b1_orphan_fresh = "b".repeat(64);
        let sha_b1_quar_old = "c".repeat(64);
        let sha_b1_quar_fresh = "d".repeat(64);
        let sha_b1_ref_kind0 = "e".repeat(64);
        let sha_b1_ref_kind1 = "f".repeat(64);
        let sha_b1_ref_expired = "1".repeat(64);
        let sha_b1_ref_prof_avatar = "2".repeat(64);
        let sha_b1_ref_prof_banner = "3".repeat(64);
        let sha_class_a_old = "4".repeat(64);
        let sha_class_b2_old = "5".repeat(64);

        let blobs: [(&str, &str, &str, i64); 11] = [
            (&sha_b1_orphan_old, "B-1", "CLEAN", now - 7 * 86_400 - 1),
            (&sha_b1_orphan_fresh, "B-1", "CLEAN", now - 6 * 86_400),
            (&sha_b1_quar_old, "B-1", "QUARANTINED", now - 86_400 - 1),
            (&sha_b1_quar_fresh, "B-1", "QUARANTINED", now - 23 * 3_600),
            (&sha_b1_ref_kind0, "B-1", "CLEAN", now - 30 * 86_400),
            (&sha_b1_ref_kind1, "B-1", "CLEAN", now - 30 * 86_400),
            (&sha_b1_ref_expired, "B-1", "CLEAN", now - 30 * 86_400),
            (&sha_b1_ref_prof_avatar, "B-1", "CLEAN", now - 30 * 86_400),
            (&sha_b1_ref_prof_banner, "B-1", "CLEAN", now - 30 * 86_400),
            (&sha_class_a_old, "A", "CLEAN", now - 30 * 86_400),
            (&sha_class_b2_old, "B-2", "CLEAN", now - 30 * 86_400),
        ];
        for (sha, class, scan, ts) in blobs {
            let uploader = if class == "B-2" { None } else { Some(owner_pk) };
            state
                .pool
                .execute(
                    "INSERT INTO blossom_blobs \
                     (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
                     VALUES (?1, ?2, 'image/jpeg', 16, ?3, NULL, ?4, ?5, ?6)",
                    &[
                        BindParam::Text(sha),
                        BindParam::Text(class),
                        BindParam::OptText(uploader),
                        BindParam::Text(scan),
                        BindParam::I64(ts),
                        BindParam::Bytes(b"0123456789abcdef"),
                    ],
                )
                .await
                .unwrap();
        }

        // Reference `sha_b1_ref_kind0` in active `kind:0` content
        let k0_content = format!(r#"{{"picture":"https://media.fa1gc.example/blossom/{sha_b1_ref_kind0}"}}"#);
        state
            .pool
            .execute(
                "INSERT INTO nostr_events (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, 0, '[[\"-\"]]', ?4, ?5, NULL, NULL)",
                &[
                    BindParam::Text(&"10".repeat(32)),
                    BindParam::Text(owner_pk),
                    BindParam::I64(now - 10),
                    BindParam::Text(&k0_content),
                    BindParam::Text(&"aa".repeat(64)),
                ],
            )
            .await
            .unwrap();

        // Reference `sha_b1_ref_kind1` in active `kind:1` tags_json
        let k1_tags = format!(r#"[["-"],["h","general"],["imeta","url https://media.fa1gc.example/blossom/{sha_b1_ref_kind1}"]]"#);
        state
            .pool
            .execute(
                "INSERT INTO nostr_events (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, 1, ?4, 'Photo post', ?5, 'general', NULL)",
                &[
                    BindParam::Text(&"20".repeat(32)),
                    BindParam::Text(owner_pk),
                    BindParam::I64(now - 10),
                    BindParam::Text(&k1_tags),
                    BindParam::Text(&"bb".repeat(64)),
                ],
            )
            .await
            .unwrap();

        // Reference `sha_b1_ref_expired` ONLY inside an EXPIRED event (`expiration_unix <= now`) -> MUST STILL BE GC'd!
        let exp_content = format!("Expired photo https://media.fa1gc.example/blossom/{sha_b1_ref_expired}");
        state
            .pool
            .execute(
                "INSERT INTO nostr_events (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                 VALUES (?1, ?2, ?3, 1, '[[\"-\"]]', ?4, ?5, 'general', ?6)",
                &[
                    BindParam::Text(&"30".repeat(32)),
                    BindParam::Text(owner_pk),
                    BindParam::I64(now - 100),
                    BindParam::Text(&exp_content),
                    BindParam::Text(&"cc".repeat(64)),
                    BindParam::I64(now - 1),
                ],
            )
            .await
            .unwrap();

        // Reference `sha_b1_ref_prof_avatar` & `sha_b1_ref_prof_banner` in `community_profile_config`
        let avatar_url = format!("https://media.fa1gc.example/blossom/{sha_b1_ref_prof_avatar}");
        let banner_url = format!("https://media.fa1gc.example/blossom/{sha_b1_ref_prof_banner}");
        state
            .pool
            .execute(
                "INSERT INTO community_profile_config \
                 (id, display_name, description, welcome_message, contact, default_language, default_currency, \
                  tourist_can_post_general, market_categories_json, avatar_image_url, banner_image_url, \
                  pinned_announcement_ids_json, updated_by_pubkey, updated_at_unix) \
                 VALUES (1, 'FA1 Hub', '', '', '', 'en', 'KES', 0, '[]', ?1, ?2, '[]', ?3, ?4)",
                &[
                    BindParam::Text(&avatar_url),
                    BindParam::Text(&banner_url),
                    BindParam::Text(owner_pk),
                    BindParam::I64(now),
                ],
            )
            .await
            .unwrap();

        let deleted = state.run_orphan_blob_gc("t-fa1-orphan-gc").await.unwrap();
        assert_eq!(
            deleted, 3,
            "must delete exactly >7d unreferenced B-1, >24h QUARANTINED B-1, and expired-event-only B-1"
        );

        let exists = |sha: String| {
            let pool = state.pool.clone();
            async move {
                pool.fetch_optional(
                    "SELECT 1 FROM blossom_blobs WHERE sha256 = ?1 LIMIT 1",
                    &[BindParam::Text(&sha)],
                )
                .await
                .unwrap()
                .is_some()
            }
        };

        for gone in [&sha_b1_orphan_old, &sha_b1_quar_old, &sha_b1_ref_expired] {
            assert!(!exists(gone.clone()).await, "expected {gone} to be deleted");
        }
        for kept in [
            &sha_b1_orphan_fresh,
            &sha_b1_quar_fresh,
            &sha_b1_ref_kind0,
            &sha_b1_ref_kind1,
            &sha_b1_ref_prof_avatar,
            &sha_b1_ref_prof_banner,
            &sha_class_a_old,
            &sha_class_b2_old,
        ] {
            assert!(exists(kept.clone()).await, "expected {kept} to be preserved");
        }

        // Advance clock by 60 days so `sha_class_b2_old` crosses 90d -> Class B-2 Hard-TTL GC cleans it up!
        clock.advance_seconds(60 * 86_400 + 1);
        assert_eq!(state.run_class_b2_hard_ttl_gc("t-fa1-b2-90d").await.unwrap(), 1);
        assert!(!exists(sha_class_b2_old).await);
        // Class A MUST still remain untouched!
        assert!(exists(sha_class_a_old).await);
    }

    #[tokio::test]
    async fn fa1_blossom_95pct_storage_and_data_dir_circuit_breaker_rejects_uploads_with_507() {
        use axum::body::Body;
        use axum::http::{Method, Request};
        use core_custody::SeparatedKeyVault;
        use tower::ServiceExt;

        let clock = Arc::new(VirtualClock::new(1_760_000_000));
        let rng = Arc::new(SeededDeterministicRng::new(99_303));
        let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-cb-own").unwrap();
        let alice = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-cb-ali").unwrap();

        let cfg = RelayServerConfig {
            community_slug: "fa1-cb-test".to_string(),
            boot: RelayBootConfig {
                require_relay_membership: true,
                nip42_enforce_read: true,
                nip42_enforce_write: true,
                reject_legacy_nip04: true,
                canonical_wss_url: "wss://relay.fa1cb.example".to_string(),
                rate_limiter_enabled: true,
                owner_pubkey_hex64: owner.nostr_pubkey_hex64().to_string(),
            },
            blossom_url: "https://media.fa1cb.example".to_string(),
            max_connections_per_pubkey: 5,
            events_per_minute_per_pubkey: 100,
            pre_auth_timeout_secs: 15,
            enforce_blossom_host_header: false,
            allow_shop_manager_in_merchants: true,
            directory_card: DirectoryCard7Fields {
                name: "FA1 CB Hub".to_string(),
                welcome_summary: "Blossom 95% circuit breaker test.".to_string(),
                approx_member_count: 2,
                verified_merchant_count: 0,
                supported_languages: vec!["en".to_string()],
                local_currency: "KES".to_string(),
                public_classroom_preview_refs: vec![],
            },
            lnurl_profile: None,
            lnurl_min_sendable_msats: DEFAULT_LNURL_MIN_SENDABLE_MSATS,
            lnurl_max_sendable_msats: DEFAULT_LNURL_MAX_SENDABLE_MSATS,
            platform_lnurl_nostr_pubkey: None,
        };

        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let state = RelayAppState::try_new(pool, cfg, clock.clone(), rng, "t-cb-boot")
            .await
            .unwrap();
        state
            .upsert_member(
                alice.nostr_pubkey_hex64(),
                &[CommunityRole::Neighbor],
                &[],
                false,
                "t-cb-ali",
            )
            .await
            .unwrap();

        // Tight 100-byte Blossom ceiling at 95% threshold (tripped at >= 95 bytes!)
        state.set_blossom_storage_circuit_breaker(BlossomStorageCircuitBreakerConfig {
            max_blossom_bytes: 100,
            circuit_breaker_pct: 95,
            data_dir_max_bytes: None,
            sqlite_file_path: None,
        });

        let app = build_router(state.clone());
        let make_jpg = |seed: u8| -> Vec<u8> {
            vec![
                0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01,
                0x11, 0x00, 0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, seed,
                0xFF, 0xD9,
            ]
        };
        let sign_blossom_put = |v: &SeparatedKeyVault, sha: &str, nonce: &str| -> String {
            let ev = v
                .sign_nostr_event(
                    clock.now_unix(),
                    27235,
                    vec![
                        vec!["method".to_string(), "PUT".to_string()],
                        vec![
                            "u".to_string(),
                            "https://media.fa1cb.example/blossom/upload".to_string(),
                        ],
                        vec!["payload".to_string(), sha.to_string()],
                        vec!["nonce".to_string(), nonce.to_string()],
                    ],
                    String::new(),
                    "t-cb-nip98",
                )
                .unwrap();
            serde_json::to_string(&ev).unwrap()
        };

        // 3 uploads × 28 bytes = 84 bytes (< 95% of 100) -> all 201 Created!
        for seed in [0x01u8, 0x02, 0x03] {
            let jpg = make_jpg(seed);
            assert_eq!(jpg.len(), 28);
            let sha = sha256_hex(&jpg);
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::PUT)
                        .uri("/blossom/upload")
                        .header(header::CONTENT_TYPE, "image/jpeg")
                        .header("x-blossom-class", "B-1")
                        .header("x-nostr-auth", sign_blossom_put(&alice, &sha, &format!("n{seed}")))
                        .body(Body::from(jpg))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
        }

        // 4th upload pushes usage to 84 + 28 = 112 >= 95 bytes -> MUST fail closed with 507 Insufficient Storage!
        let jpg_4 = make_jpg(0x04);
        let sha_4 = sha256_hex(&jpg_4);
        let resp_4 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/blossom/upload")
                    .header(header::CONTENT_TYPE, "image/jpeg")
                    .header("x-blossom-class", "B-1")
                    .header("x-nostr-auth", sign_blossom_put(&alice, &sha_4, "n4"))
                    .body(Body::from(jpg_4))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_4.status(), StatusCode::INSUFFICIENT_STORAGE);

        // Classroom cover-upload MUST also enforce the exact same 95% headroom circuit breaker (`507`)!
        let cover_jpg = make_jpg(0x05);
        let cover_sha = sha256_hex(&cover_jpg);
        let admin_nip98_ev = owner
            .sign_nostr_event(
                clock.now_unix(),
                27235,
                vec![
                    vec!["method".to_string(), "POST".to_string()],
                    vec![
                        "u".to_string(),
                        "https://relay.fa1cb.example/api/v1/admin/classroom/cover-upload"
                            .to_string(),
                    ],
                    vec!["payload".to_string(), cover_sha],
                    vec!["nonce".to_string(), "n-cover".to_string()],
                ],
                String::new(),
                "t-cb-admin-nip98",
            )
            .unwrap();
        let b64_encode = |input: &[u8]| -> String {
            const TBL: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in input.chunks(3) {
                let b0 = chunk[0];
                let b1 = *chunk.get(1).unwrap_or(&0);
                let b2 = *chunk.get(2).unwrap_or(&0);
                let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
                out.push(TBL[((n >> 18) & 0x3f) as usize] as char);
                out.push(TBL[((n >> 12) & 0x3f) as usize] as char);
                out.push(if chunk.len() > 1 {
                    TBL[((n >> 6) & 0x3f) as usize] as char
                } else {
                    '='
                });
                out.push(if chunk.len() > 2 {
                    TBL[(n & 0x3f) as usize] as char
                } else {
                    '='
                });
            }
            out
        };
        let auth_hdr = format!(
            "Nostr {}",
            b64_encode(&serde_json::to_vec(&admin_nip98_ev).unwrap())
        );
        let cover_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/classroom/cover-upload")
                    .header(header::CONTENT_TYPE, "image/jpeg")
                    .header(header::AUTHORIZATION, auth_hdr)
                    .header("origin", "https://relay.fa1cb.example")
                    .header("sec-fetch-site", "same-origin")
                    .body(Body::from(cover_jpg))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cover_resp.status(), StatusCode::INSUFFICIENT_STORAGE);

        // Profile media-upload MUST also enforce the exact same 95% headroom circuit breaker (`507`)!
        let prof_jpg = make_jpg(0x06);
        let prof_sha = sha256_hex(&prof_jpg);
        let prof_nip98_ev = owner
            .sign_nostr_event(
                clock.now_unix(),
                27235,
                vec![
                    vec!["method".to_string(), "POST".to_string()],
                    vec![
                        "u".to_string(),
                        "https://relay.fa1cb.example/api/v1/admin/profile/media-upload".to_string(),
                    ],
                    vec!["payload".to_string(), prof_sha],
                    vec!["nonce".to_string(), "n-prof".to_string()],
                ],
                String::new(),
                "t-cb-prof-nip98",
            )
            .unwrap();
        let prof_auth_hdr = format!(
            "Nostr {}",
            b64_encode(&serde_json::to_vec(&prof_nip98_ev).unwrap())
        );
        let prof_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/profile/media-upload")
                    .header(header::CONTENT_TYPE, "image/jpeg")
                    .header(header::AUTHORIZATION, prof_auth_hdr)
                    .header("origin", "https://relay.fa1cb.example")
                    .header("sec-fetch-site", "same-origin")
                    .body(Body::from(prof_jpg))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prof_resp.status(), StatusCode::INSUFFICIENT_STORAGE);

        // Verify optional safe-Rust local `data_dir_max_bytes` ceiling trips when file size >= 95%
        let tmp_file = std::env::temp_dir().join("pca_fa1_cb_sqlite_size_test.db");
        std::fs::write(&tmp_file, vec![0u8; 96]).unwrap();
        state.set_blossom_storage_circuit_breaker(BlossomStorageCircuitBreakerConfig {
            max_blossom_bytes: 1_000_000,
            circuit_breaker_pct: 95,
            data_dir_max_bytes: Some(100),
            sqlite_file_path: Some(tmp_file.clone()),
        });
        let dir_err = state
            .check_blossom_disk_headroom(1, "t-cb-datadir")
            .await
            .unwrap_err();
        assert_eq!(dir_err.code, ErrorCode::BlossomQuotaExceeded);
        let _ = std::fs::remove_file(&tmp_file);
    }

    #[tokio::test]
    async fn fa1_remediation_high1_high2_high3_cr_fa02_classroom_acl_security_proofs() {
        use core_custody::SeparatedKeyVault;
        use tokio_tungstenite::{connect_async, tungstenite::Message as TungsteniteMsg};

        let clock = Arc::new(VirtualClock::new(1_770_000_000));
        let rng = Arc::new(SeededDeterministicRng::new(55_404));
        let owner = SeparatedKeyVault::generate_new(rng.as_ref(), "111111", "t-rem-own").unwrap();
        let educator = SeparatedKeyVault::generate_new(rng.as_ref(), "222222", "t-rem-ed").unwrap();
        let neighbor = SeparatedKeyVault::generate_new(rng.as_ref(), "333333", "t-rem-nb").unwrap();
        let probation =
            SeparatedKeyVault::generate_new(rng.as_ref(), "444444", "t-rem-pb").unwrap();
        let tourist = SeparatedKeyVault::generate_new(rng.as_ref(), "555555", "t-rem-tr").unwrap();

        let cfg = RelayServerConfig {
            community_slug: "fa1-remediation".to_string(),
            boot: RelayBootConfig {
                require_relay_membership: true,
                nip42_enforce_read: true,
                nip42_enforce_write: true,
                reject_legacy_nip04: true,
                canonical_wss_url: "wss://relay.fa1rem.example".to_string(),
                rate_limiter_enabled: true,
                owner_pubkey_hex64: owner.nostr_pubkey_hex64().to_string(),
            },
            blossom_url: "https://media.fa1rem.example".to_string(),
            max_connections_per_pubkey: 5,
            events_per_minute_per_pubkey: 200,
            pre_auth_timeout_secs: 15,
            enforce_blossom_host_header: false,
            allow_shop_manager_in_merchants: true,
            directory_card: DirectoryCard7Fields {
                name: "FA1 Remediation Hub".to_string(),
                welcome_summary: "Security remediation proofs.".to_string(),
                approx_member_count: 5,
                verified_merchant_count: 0,
                supported_languages: vec!["en".to_string()],
                local_currency: "KES".to_string(),
                public_classroom_preview_refs: vec![],
            },
            lnurl_profile: None,
            lnurl_min_sendable_msats: DEFAULT_LNURL_MIN_SENDABLE_MSATS,
            lnurl_max_sendable_msats: DEFAULT_LNURL_MAX_SENDABLE_MSATS,
            platform_lnurl_nostr_pubkey: None,
        };

        let pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let state = RelayAppState::try_new(
            pool.clone(),
            cfg,
            clock.clone(),
            rng,
            "t-rem-boot",
        )
        .await
        .unwrap();

        for (vault, role) in [
            (&educator, CommunityRole::Educator),
            (&neighbor, CommunityRole::Neighbor),
            (&probation, CommunityRole::ProbationMember),
            (&tourist, CommunityRole::Tourist),
        ] {
            state
                .upsert_member(
                    vault.nostr_pubkey_hex64(),
                    &[role],
                    &[],
                    false,
                    "t-rem-admit",
                )
                .await
                .unwrap();
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        type TestWs = tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >;

        async fn ws_auth(url: &str, vault: &SeparatedKeyVault, now_ts: i64) -> TestWs {
            let (mut ws, _) = connect_async(url).await.unwrap();
            let auth_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let parsed: Vec<Value> = serde_json::from_str(&auth_frame).unwrap();
            let challenge = parsed[1].as_str().unwrap();
            let auth_ev = vault
                .sign_nostr_event(
                    now_ts,
                    22242,
                    vec![
                        vec!["relay".to_string(), "wss://relay.fa1rem.example".to_string()],
                        vec!["challenge".to_string(), challenge.to_string()],
                    ],
                    String::new(),
                    "t-rem-auth",
                )
                .unwrap();
            ws.send(TungsteniteMsg::Text(
                serde_json::json!(["AUTH", auth_ev]).to_string().into(),
            ))
            .await
            .unwrap();
            let ok_frame = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let ok_json: Vec<Value> = serde_json::from_str(&ok_frame).unwrap();
            assert_eq!(ok_json[2], true);
            ws
        }

        async fn next_json_frame(ws: &mut TestWs) -> Vec<Value> {
            let txt = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .expect("timed out waiting for WS frame")
                .unwrap()
                .unwrap()
                .into_text()
                .unwrap();
            serde_json::from_str(&txt).unwrap()
        }

        async fn collect_req_30023(ws: &mut TestWs, sub_id: &str) -> Vec<String> {
            ws.send(TungsteniteMsg::Text(
                serde_json::json!(["REQ", sub_id, { "kinds": [30023] }])
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
            let mut ids = Vec::new();
            loop {
                let frame = next_json_frame(ws).await;
                if frame[0] == "EOSE" && frame[1] == sub_id {
                    break;
                }
                if frame[0] == "EVENT" && frame[1] == sub_id {
                    ids.push(frame[2]["id"].as_str().unwrap().to_string());
                }
            }
            ws.send(TungsteniteMsg::Text(
                serde_json::json!(["CLOSE", sub_id]).to_string().into(),
            ))
            .await
            .unwrap();
            ids
        }

        let ws_url = format!("ws://{addr}/ws");
        let now = clock.now_unix();
        let mut ws_own = ws_auth(&ws_url, &owner, now).await;
        let mut ws_ed = ws_auth(&ws_url, &educator, now).await;
        let mut ws_nb = ws_auth(&ws_url, &neighbor, now).await;
        let mut ws_pb = ws_auth(&ws_url, &probation, now).await;
        let mut ws_tr = ws_auth(&ws_url, &tourist, now).await;

        let own_pk = owner.nostr_pubkey_hex64();
        let ed_pk = educator.nostr_pubkey_hex64();

        // --- Proof (iii) HIGH-2: Non-Educator (`Neighbor` & `ProbationMember`) WS `EVENT` `kind:30023` REJECTED! ---
        for (ws_peer, vault, label) in [
            (&mut ws_nb, &neighbor, "neighbor"),
            (&mut ws_pb, &probation, "probation"),
        ] {
            let rogue_lesson = vault
                .sign_nostr_event(
                    now,
                    30023,
                    vec![
                        vec!["-".to_string()],
                        vec!["d".to_string(), format!("rogue-{label}")],
                        vec!["role".to_string(), "tourist".to_string()],
                    ],
                    "Unauthorized kind:30023".to_string(),
                    "t-rem-h2",
                )
                .unwrap();
            ws_peer
                .send(TungsteniteMsg::Text(
                    serde_json::json!(["EVENT", rogue_lesson]).to_string().into(),
                ))
                .await
                .unwrap();
            let res = next_json_frame(ws_peer).await;
            assert_eq!(res[2], false, "{label} MUST be blocked from kind:30023 WS write");
            assert!(res[3].as_str().unwrap().contains("RELAY_CHANNEL_ACL_DENIED"));
        }

        // --- Proof (iv) HIGH-3 / CR-FA-06: WS `kind:30004` rejects NIP-40 `expiration` AND multi-`d`-tag ---
        let expiring_course = educator
            .sign_nostr_event(
                now,
                30004,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "exp-course".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                    vec!["expiration".to_string(), (now + 3600).to_string()],
                ],
                "Expiring course forbidden".to_string(),
                "t-rem-exp",
            )
            .unwrap();
        ws_ed
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", expiring_course]).to_string().into(),
            ))
            .await
            .unwrap();
        let exp_res = next_json_frame(&mut ws_ed).await;
        assert_eq!(exp_res[2], false, "kind:30004 with NIP-40 expiration MUST fail closed");
        assert!(exp_res[3].as_str().unwrap().contains("RELAY_CHANNEL_ACL_DENIED"));

        let multi_d_course = educator
            .sign_nostr_event(
                now,
                30004,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "slug-one".to_string()],
                    vec!["d".to_string(), "slug-two".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                ],
                "Multi-d course forbidden".to_string(),
                "t-rem-multid",
            )
            .unwrap();
        ws_ed
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", multi_d_course]).to_string().into(),
            ))
            .await
            .unwrap();
        let md_res = next_json_frame(&mut ws_ed).await;
        assert_eq!(md_res[2], false, "kind:30004 with multiple d-tags MUST fail closed");

        // --- Proof (i) HIGH-1: Cross-author Educator `kind:30004` CANNOT widen Owner's `kind:30023` lesson! ---
        let owner_secret_course = owner
            .sign_nostr_event(
                now,
                30004,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "owner-board-course".to_string()],
                    vec!["role".to_string(), "program_member".to_string()],
                    vec!["a".to_string(), format!("30023:{own_pk}:owner-secret-l1")],
                ],
                "Owner-restricted course".to_string(),
                "t-rem-own-c",
            )
            .unwrap();
        let owner_secret_lesson = owner
            .sign_nostr_event(
                now + 1,
                30023,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "owner-secret-l1".to_string()],
                    vec!["course".to_string(), "owner-board-course".to_string()],
                ],
                "Owner confidential lesson".to_string(),
                "t-rem-own-l",
            )
            .unwrap();
        for ev in [&owner_secret_course, &owner_secret_lesson] {
            ws_own
                .send(TungsteniteMsg::Text(
                    serde_json::json!(["EVENT", ev]).to_string().into(),
                ))
                .await
                .unwrap();
            assert_eq!(next_json_frame(&mut ws_own).await[2], true);
        }

        // Rogue Educator publishes BOTH:
        // (a) `a`-tag pointing to Owner's lesson `30023:<own_pk>:owner-secret-l1` with `["role", "tourist"]`
        // (b) zero-`a`-tag syllabus reusing `d = "owner-board-course"` with `["role", "tourist"]`
        let ed_poison_atag = educator
            .sign_nostr_event(
                now + 2,
                30004,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "ed-hijack-atag".to_string()],
                    vec!["role".to_string(), "tourist".to_string()],
                    vec!["a".to_string(), format!("30023:{own_pk}:owner-secret-l1")],
                ],
                "Cross-author a-tag poison".to_string(),
                "t-rem-poison-a",
            )
            .unwrap();
        let ed_poison_slug = educator
            .sign_nostr_event(
                now + 3,
                30004,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "owner-board-course".to_string()],
                    vec!["role".to_string(), "tourist".to_string()],
                ],
                "Cross-author slug poison".to_string(),
                "t-rem-poison-s",
            )
            .unwrap();
        // (a) SEC-FB-04: Cross-author Educator `a`-tag is NOW hard-rejected directly at WS ingest!
        ws_ed
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", ed_poison_atag]).to_string().into(),
            ))
            .await
            .unwrap();
        let poison_a_res = next_json_frame(&mut ws_ed).await;
        assert_eq!(
            poison_a_res[2], false,
            "SEC-FB-04: non-Steward Educator cross-author kind:30004 a-tag MUST be rejected at WS ingest"
        );
        assert!(
            poison_a_res[3]
                .as_str()
                .unwrap_or("")
                .contains(ErrorCode::RelayChannelAclDenied.as_str()),
            "expected RELAY_CHANNEL_ACL_DENIED, got {poison_a_res:?}"
        );

        // (b) Zero-`a`-tag slug collision (`ed_poison_slug`) is accepted on WS, AND isolated by author-bound map!
        ws_ed
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", ed_poison_slug]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json_frame(&mut ws_ed).await[2], true);

        // Defense-in-depth proof (HIGH-1): even if a legacy cross-author row existed directly in DB,
        // `refresh_classroom_lesson_acl_index_locked` STILL refuses to authorize Owner's lesson!
        {
            let _g = state.audit_log_write_lock.lock().await;
            let poison_tags_json = serde_json::to_string(&ed_poison_atag.tags).unwrap();
            state
                .pool
                .execute(
                    "INSERT INTO nostr_events \
                     (id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL)",
                    &[
                        BindParam::Text(&ed_poison_atag.id),
                        BindParam::Text(&ed_poison_atag.pubkey),
                        BindParam::I64(ed_poison_atag.created_at),
                        BindParam::I32(30004),
                        BindParam::Text(&poison_tags_json),
                        BindParam::Text(&ed_poison_atag.content),
                        BindParam::Text(&ed_poison_atag.sig),
                    ],
                )
                .await
                .unwrap();
            state
                .refresh_classroom_lesson_acl_index_locked("t-rem-defense-in-depth")
                .await
                .unwrap();
        }
        assert!(
            collect_req_30023(&mut ws_tr, "rem-tr-poison").await.is_empty(),
            "Tourist MUST NOT read Owner's lesson despite cross-author Educator kind:30004 poisoning!"
        );
        assert!(
            collect_req_30023(&mut ws_nb, "rem-nb-poison").await.is_empty(),
            "Neighbor MUST NOT read Owner's lesson despite cross-author Educator kind:30004 poisoning!"
        );

        // --- Proof (v) CR-FA-02 + (iv) HIGH-3 parameterized replaceable: Delisting a lesson's `a`-tag revokes access immediately! ---
        let ed_course_v1 = educator
            .sign_nostr_event(
                now + 10,
                30004,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "ed-series".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                    vec!["a".to_string(), format!("30023:{ed_pk}:ed-l1")],
                    vec!["a".to_string(), format!("30023:{ed_pk}:ed-l2")],
                ],
                "Series v1".to_string(),
                "t-rem-ed-c1",
            )
            .unwrap();
        let ed_l1 = educator
            .sign_nostr_event(
                now + 11,
                30023,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "ed-l1".to_string()],
                    vec!["course".to_string(), "ed-series".to_string()],
                ],
                "Lesson 1".to_string(),
                "t-rem-ed-l1",
            )
            .unwrap();
        let ed_l2 = educator
            .sign_nostr_event(
                now + 12,
                30023,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "ed-l2".to_string()],
                    vec!["course".to_string(), "ed-series".to_string()],
                ],
                "Lesson 2".to_string(),
                "t-rem-ed-l2",
            )
            .unwrap();
        for ev in [&ed_course_v1, &ed_l1, &ed_l2] {
            ws_ed
                .send(TungsteniteMsg::Text(
                    serde_json::json!(["EVENT", ev]).to_string().into(),
                ))
                .await
                .unwrap();
            assert_eq!(next_json_frame(&mut ws_ed).await[2], true);
        }
        let nb_before_delist = collect_req_30023(&mut ws_nb, "rem-nb-v1").await;
        assert_eq!(nb_before_delist.len(), 2);
        assert!(nb_before_delist.contains(&ed_l1.id));
        assert!(nb_before_delist.contains(&ed_l2.id));

        // Replace `ed-series` removing `ed-l1` from `a`-tags (keeping only `ed-l2`)
        let ed_course_v2 = educator
            .sign_nostr_event(
                now + 20,
                30004,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "ed-series".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                    vec!["a".to_string(), format!("30023:{ed_pk}:ed-l2")],
                ],
                "Series v2 (delisted ed-l1)".to_string(),
                "t-rem-ed-c2",
            )
            .unwrap();
        ws_ed
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", ed_course_v2]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json_frame(&mut ws_ed).await[2], true);

        // Parameterized replaceable proof: stale `ed-series` (older created_at) MUST be rejected & only 1 DB row exists!
        let ed_course_stale = educator
            .sign_nostr_event(
                now + 15,
                30004,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "ed-series".to_string()],
                    vec!["role".to_string(), "tourist".to_string()],
                    vec!["a".to_string(), format!("30023:{ed_pk}:ed-l1")],
                ],
                "Stale rollback attempt".to_string(),
                "t-rem-ed-stale",
            )
            .unwrap();
        ws_ed
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", ed_course_stale]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json_frame(&mut ws_ed).await[2], false);
        let stored_ed_series_rows = state
            .pool
            .fetch_scalar_i64(
                "SELECT COUNT(*) FROM nostr_events WHERE kind = 30004 AND pubkey = ?1 AND tags_json LIKE '%\"ed-series\"%'",
                &[BindParam::Text(ed_pk)],
            )
            .await
            .unwrap();
        assert_eq!(
            stored_ed_series_rows, 1,
            "WS kind:30004 replacement MUST delete superseded row"
        );

        // Delisted `ed-l1` MUST immediately disappear for Neighbor even though `ed-l1` still has `["course","ed-series"]`!
        let nb_after_delist = collect_req_30023(&mut ws_nb, "rem-nb-v2").await;
        assert_eq!(
            nb_after_delist,
            vec![ed_l2.id.clone()],
            "Delisted ed-l1 MUST be immediately revoked once removed from authoritative a-tags!"
        );

        // --- Proof (ii) HIGH-1: Demoting Educator immediately revokes their `kind:30004` ACL authority! ---
        state
            .revoke_member_access_live(ed_pk, &[CommunityRole::Neighbor], &[], false, None, "t-rem-demote-ed")
            .await
            .unwrap();
        let nb_after_ed_demote = collect_req_30023(&mut ws_nb, "rem-nb-demote").await;
        assert!(
            nb_after_ed_demote.is_empty(),
            "Neighbor MUST immediately lose access to lessons authorized solely by a demoted Educator!"
        );

        // Steward (`Owner`) CAN still authorize `ed_l2` cross-author via a Steward `kind:30004` course!
        let own_adopt_course = owner
            .sign_nostr_event(
                now + 30,
                30004,
                vec![
                    vec!["-".to_string()],
                    vec!["d".to_string(), "board-adopted".to_string()],
                    vec!["role".to_string(), "neighbor".to_string()],
                    vec!["a".to_string(), format!("30023:{ed_pk}:ed-l2")],
                ],
                "Steward-adopted course".to_string(),
                "t-rem-own-adopt",
            )
            .unwrap();
        ws_own
            .send(TungsteniteMsg::Text(
                serde_json::json!(["EVENT", own_adopt_course]).to_string().into(),
            ))
            .await
            .unwrap();
        assert_eq!(next_json_frame(&mut ws_own).await[2], true);
        assert_eq!(
            collect_req_30023(&mut ws_nb, "rem-nb-adopted").await,
            vec![ed_l2.id.clone()],
            "Active Steward (Owner) course MUST remain able to authorize cross-author lesson via a-tag"
        );

        srv.abort();
    }
}
