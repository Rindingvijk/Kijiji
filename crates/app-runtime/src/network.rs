//! Tier-1 Live Relay/Blossom Transport Seam, Invite Code Redaction & Partitioned Media Cache
//! (`crates/app-runtime/src/network.rs`, `ARCH-M2S2-001` §1.2–§1.4, §2).
//!
//! Enforces:
//! - `RedactedInviteCode`: non-`Clone`, `Zeroize`, `ZeroizeOnDrop`, manual redacted `fmt::Debug`.
//! - `LiveNetworkTransport`: hexagonal async transport seam with cooperative `watch::Receiver<u64>`
//!   cancellation (`SEC-M22-SPEC-04`):
//!   - `DisabledLiveNetworkTransport` (default `default = []`, compiles `0` TLS crates).
//!   - `RustlsLiveNetworkTransport` (`#[cfg(feature = "live-network")]`, `ring` + `webpki-roots`).
//! - `StagingFileCleanupGuard` RAII + dedicated Tier-1 `0700`/`0600` symlink-verified staging/cache
//!   path validation (`validate_staged_file_path`, `read_bounded_staged_file`, `write_cached_media_atomic`).
//! - Partitioned `<root>/media_cache/b1/<sha256>` (private) and `<root>/media_cache/a/<sha256>` (public)
//!   with global LRU ceiling `<= 64 MiB` AND `<= 64` files, and unconditional `b1/` + `media_staging/` purge
//!   on `LockAndWipeSession`, community switch, `CLOSED` revocation, and cold start (`SEC-M22-SPEC-03`).

pub use adapter_relay_sync::http_client::{
    AdminQrApproveWireResponse, AdminQrResolveWireResponse, AdminRemoteInviteWireResponse,
    AppUpdateManifestWire, CompleteAdminSignRequestWireResponse,
    CompleteGovernanceSignRequestWireResponse, ExternalAvatarFetchResult, HandlePutWireResponse,
    HistoricalBtcUsdPoint, MapBoundingBoxWire, MapMerchantPinWire, MapMerchantSourceWire,
    MapMerchantsWireResponse, MemberSelfProfileWireResult, MerchantClaimMeWireResponse,
    MerchantClaimSubmitWireOutcome, MerchantClaimWithdrawWireResponse,
    MerchantVerificationClaimWire, PendingAdminSignRequestWire,
    PendingAdminSignRequestsWireResponse, PendingGovernanceSignRequestWire,
    PendingGovernanceSignRequestsWireResponse, PhysicalQrInviteWireResponse,
    PlatformNip05DeleteWireResponse, PlatformNip05PutWireResponse, PublicBtcFiatRateQuote,
    TownsquareReportSignalWireResponse,
};
use adapter_relay_sync::http_client::{
    AdmissionRedeemWireResult, BlossomFetchWireResult, BlossomUploadWireResult,
    Nip11FetchedDocument, PublicBlossomUploadWireResult,
};
use adapter_relay_sync::{CommunityRelayClient, PublicInternationalRelayClient};
#[cfg(feature = "live-network")]
use adapter_relay_sync::http_client::PinnedRelayHttpsClient;
use core_protocol_engine::handles_and_profiles::{has_forbidden_control_or_bidi, is_canonical_hex64};
use core_types::{
    CommunityLnurlMode, CommunityRole, DirectoryCard7Fields, DomainError, ErrorCode, MediaClass,
    NostrEventEnvelope, RelayScope, MEDIA_IMAGE_MAX_BYTES,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MODULE_BOUNDARY: &str = "app-runtime::network";

/// Canonical Nostr event kinds subscribed on private Community Relay sync (`C5`).
/// Includes profiles (`0`), Townsquare notes/replies (`1`), follow lists (`3`), deletions (`5`),
/// reposts (`6`), reactions (`7`), NIP-29 group chat (`9`), NIP-17/NIP-59 gift wraps (`1059`),
/// zaps (`9735`), Classroom/Workshop/Marketplace/Events (`30004`, `30023`, `30078`, `30402`, `31922`, `31923`, `31925`).
pub const COMMUNITY_SYNC_KINDS: &[u16] = &[
    0, 1, 3, 5, 6, 7, 9, 1059, 9735, 30004, 30023, 30078, 30402, 31922, 31923, 31925,
];

/// Non-gift-wrap community sync kinds queried with the exact `since` cursor.
pub const COMMUNITY_SYNC_NON_GIFTWRAP_KINDS: &[u16] = &[
    0, 1, 3, 5, 6, 7, 9, 9735, 30004, 30023, 30078, 30402, 31922, 31923, 31925,
];

/// Past-timestamp lookback window (`48 h + 600 s` = `173_400 s`) applied to `kind:1059` gift wrap
/// `REQ` filters so `NIP-59` randomized past timestamps are NEVER skipped by `sync_cursors_v1`.
pub const NIP59_GIFTWRAP_LOOKBACK_SECS: i64 = 173_400;

/// Builds `(primary_filter, giftwrap_filter)` for `sync_community_relay`:
/// - `primary_filter` pulls `COMMUNITY_SYNC_NON_GIFTWRAP_KINDS` with exact `since_unix`.
/// - `giftwrap_filter` pulls `{"kinds": [1059], "#p": [authed_pubkey], "since": since - 173_400, "limit": 100}`
///   so NIP-59 randomized past-jitter timestamps are never dropped during incremental syncs.
#[must_use]
pub fn build_community_sync_filters(
    since_unix: Option<i64>,
    authed_pubkey: Option<&str>,
) -> (serde_json::Value, serde_json::Value) {
    let mut primary = serde_json::Map::new();
    primary.insert(
        "kinds".to_string(),
        serde_json::json!(COMMUNITY_SYNC_NON_GIFTWRAP_KINDS),
    );
    primary.insert(
        "limit".to_string(),
        serde_json::json!(adapter_relay_sync::MAX_REQ_LIMIT),
    );
    if let Some(since) = since_unix {
        primary.insert("since".to_string(), serde_json::json!(since));
    }

    let mut gw = serde_json::Map::new();
    gw.insert("kinds".to_string(), serde_json::json!([1059]));
    if let Some(pk) = authed_pubkey.filter(|s| is_canonical_hex64(s)) {
        gw.insert("#p".to_string(), serde_json::json!([pk]));
    }
    if let Some(since) = since_unix {
        let lookback_since = since.saturating_sub(NIP59_GIFTWRAP_LOOKBACK_SECS).max(1);
        gw.insert("since".to_string(), serde_json::json!(lookback_since));
    }
    gw.insert("limit".to_string(), serde_json::json!(100));

    (
        serde_json::Value::Object(primary),
        serde_json::Value::Object(gw),
    )
}

/// Executes a two-stage authenticated `LocalCommunity` pull on a single open [`CommunityRelayClient`]:
/// 1. `sub-m22-sync`: non-gift-wrap community kinds (`COMMUNITY_SYNC_NON_GIFTWRAP_KINDS`) with exact `since_unix`.
/// 2. `sub-m22-giftwraps`: `kind:1059` addressed to `authed_pubkey` with `since - 173_400` past-jitter lookback.
pub async fn fetch_community_relay_two_stage(
    client: &mut CommunityRelayClient,
    since_unix: Option<i64>,
    authed_pubkey: Option<&str>,
    timeout: Duration,
    trace_id: &str,
) -> Result<Vec<NostrEventEnvelope>, DomainError> {
    let (events, _) = fetch_community_relay_with_classroom_eose(
        client,
        since_unix,
        authed_pubkey,
        timeout,
        trace_id,
    )
    .await?;
    Ok(events)
}

/// Builds the dedicated full (`since: None`) Classroom backfill filter (`ADR-0006` §17.2, `SEC-FB-05`).
#[must_use]
pub fn build_classroom_full_sync_filter() -> serde_json::Value {
    serde_json::json!({
        "kinds": [30004, 30023],
        "limit": adapter_relay_sync::MAX_REQ_LIMIT,
    })
}

/// Executes authenticated `LocalCommunity` pull on a single open [`CommunityRelayClient`]:
/// 1. `sub-m22-sync`: non-gift-wrap community kinds (`COMMUNITY_SYNC_NON_GIFTWRAP_KINDS`) with exact `since_unix`.
/// 2. `sub-m22-giftwraps`: `kind:1059` addressed to `authed_pubkey` with `since - 173_400` past-jitter lookback.
/// 3. `sub-m22-classroom-full`: dedicated `since: None` `REQ { kinds: [30004, 30023], limit: 200 }` returning
///    `classroom_full_eose_complete = true` STRICTLY when clean `EOSE` arrives with `< MAX_EVENTS_PER_SYNC`
///    events (`SEC-FB-05` — never prunes on incremental `since`-filtered or truncated `== 200` batches!).
pub async fn fetch_community_relay_with_classroom_eose(
    client: &mut CommunityRelayClient,
    since_unix: Option<i64>,
    authed_pubkey: Option<&str>,
    timeout: Duration,
    trace_id: &str,
) -> Result<(Vec<NostrEventEnvelope>, bool), DomainError> {
    let (primary_filter, giftwrap_filter) = build_community_sync_filters(since_unix, authed_pubkey);
    let mut events = client
        .fetch_events_until_eose("sub-m22-sync", primary_filter, timeout, trace_id)
        .await?;
    match client
        .fetch_events_until_eose("sub-m22-giftwraps", giftwrap_filter, timeout, trace_id)
        .await
    {
        Ok(giftwraps) => {
            for gw in giftwraps.into_iter().take(100) {
                if !events.iter().any(|existing| existing.id == gw.id) {
                    events.push(gw);
                }
            }
        }
        Err(err)
            if matches!(
                err.code,
                ErrorCode::RelayChannelAclDenied | ErrorCode::RelayMembershipDenied
            ) =>
        {
            return Err(err);
        }
        // If Stage 1 already saturated the `MAX_EVENTS_PER_SYNC` DoS pull ceiling and a minimal
        // or flooding relay closed the connection after the first REQ, keep Stage 1's bounded batch.
        Err(_) if events.len() >= adapter_relay_sync::MAX_EVENTS_PER_SYNC => {
            return Ok((events, false));
        }
        Err(err) => return Err(err),
    }

    // Stage 3 (`SEC-FB-05`): Dedicated full (`since: None`) Classroom backfill for safe EOSE pruning.
    let classroom_filter = build_classroom_full_sync_filter();
    let classroom_full_eose_complete = match client
        .fetch_events_with_eose_flag("sub-m22-classroom-full", classroom_filter, timeout, trace_id)
        .await
    {
        Ok((classroom_events, reached_clean_eose)) => {
            for ev in classroom_events {
                if matches!(ev.kind, 30004 | 30023)
                    && !events.iter().any(|existing| existing.id == ev.id)
                {
                    events.push(ev);
                }
            }
            reached_clean_eose
        }
        Err(err)
            if matches!(
                err.code,
                ErrorCode::RelayChannelAclDenied | ErrorCode::RelayMembershipDenied
            ) =>
        {
            return Err(err);
        }
        // Minimal relay or disconnect after Stage 2: preserve Stage 1+2 events and NEVER prune!
        Err(_) => false,
    };

    Ok((events, classroom_full_eose_complete))
}

/// Staging subdirectory directly beneath canonicalized `storage_root_dir`.
pub const MEDIA_STAGING_DIR_NAME: &str = "media_staging";
/// Partitioned media cache root directly beneath canonicalized `storage_root_dir`.
pub const MEDIA_CACHE_DIR_NAME: &str = "media_cache";
/// Class B-1 (auth-gated private community media) cache partition — purged on lock/switch/CLOSED/startup!
pub const MEDIA_CACHE_B1_SUBDIR: &str = "b1";
/// Class A (verified joined-community public classroom media) cache partition.
pub const MEDIA_CACHE_A_SUBDIR: &str = "a";

/// Hard global byte ceiling across `media_cache/b1` + `media_cache/a` (`64 MiB`, `SEC-M22-SPEC-03`).
pub const MEDIA_CACHE_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Hard global file count ceiling across `media_cache/b1` + `media_cache/a` (`64` files, `SEC-M22-SPEC-03`).
pub const MEDIA_CACHE_MAX_FILES: usize = 64;

const MAX_STAGED_FILENAME_LEN: usize = 128;
const FORBIDDEN_ROOT_PREFIXES: &[&str] = &[
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/private/var/tmp",
    "/sdcard",
    "/storage/emulated",
    "/data/local/tmp",
];

#[cfg(feature = "live-network")]
const LIVE_WS_SYNC_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(feature = "live-network")]
const LIVE_WS_META_SYNC_TIMEOUT: Duration = Duration::from_secs(8);
#[cfg(feature = "live-network")]
const LIVE_WS_PUBLISH_TIMEOUT: Duration = Duration::from_secs(10);

const PUBLIC_SYNC_NOTES_LIMIT: usize = 80;
const PUBLIC_SYNC_MAX_META_AUTHORS: usize = 60;
/// Maximum followed authors requested in a single `PublicInternational` `Following` `REQ` (`ADR-0006` §14.3).
pub const PUBLIC_FOLLOWING_MAX_AUTHORS: usize = 200;
/// Maximum readable `kind:1` notes ranked by lazy 48h `Trending` (`ADR-0006` §14.3 & §17.6).
pub const PUBLIC_TRENDING_MAX_NOTES: usize = 60;
/// Maximum unique BIP-340-verified `kind:7` reactions collected across chunked `#e` `REQ`s for 48h `Trending` (`ADR-0006` §17.6, `SEC-FB-07`).
pub const PUBLIC_TRENDING_REACTIONS_LIMIT: usize = 1_000;
/// Maximum public relays dialed per `Trending 48h` batch (`ADR-0006` §17.6, `SEC-FB-07`).
pub const PUBLIC_TRENDING_MAX_RELAYS: usize = 5;
/// Maximum note IDs per `#e` `kind:7` chunk (`<= 4` chunks for `60` notes, each `REQ` `limit: 200`, `SEC-FB-07`).
pub const PUBLIC_TRENDING_REACTION_CHUNK_SIZE: usize = 15;
/// Shared single end-to-end deadline across Pass 1 + Pass 2 + `kind:0` hydration (`8 s`, `SEC-FB-07`).
pub const PUBLIC_TRENDING_OVERALL_TIMEOUT: Duration = Duration::from_secs(8);
/// Maximum allowed future timestamp skew (`+600 s`) before dropping future-dated notes prior to sorting (`SEC-FB-07`).
pub const PUBLIC_TRENDING_FUTURE_SKEW_SECS: i64 = 600;
/// Canonical 48-hour lookback window in seconds (`172_800 s`).
pub const PUBLIC_TRENDING_WINDOW_SECS: i64 = 48 * 3600;
/// Maximum NIP-50 `kind:0` search results returned (`ADR-0006` §14.3).
pub const NIP50_SEARCH_MAX_RESULTS: usize = 20;

/// Fallback public profile indexer relay appended to targeted `kind:0`/`kind:3` hydration queries
/// (`A1`, `ADR-0006` §14.3).
pub const PURPLEPAGES_FALLBACK_RELAY_URL: &str = "wss://purplepag.es";
/// SSRF/TLS-pinned public NIP-50 search relays for International plain-text profile search (`ADR-0006` §14.3).
pub const PINNED_NIP50_SEARCH_RELAYS: &[&str] = &[
    "wss://relay.nostr.band",
    "wss://search.nos.today",
];
const MAX_PROFILE_HYDRATION_RELAYS: usize = 8;

fn extract_private_hosts_lower(known_private_origins: &[String]) -> Vec<String> {
    known_private_origins
        .iter()
        .filter_map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            let after_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
            let authority = after_scheme.split(['/', '?', '#']).next()?;
            let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
            let host = if host_port.starts_with('[') {
                host_port
            } else {
                host_port.split_once(':').map_or(host_port, |(h, _)| h)
            };
            let lower = host.trim_end_matches('.').to_ascii_lowercase();
            (!lower.is_empty()).then_some(lower)
        })
        .collect()
}

/// Builds a strictly bounded (`<= 8`), deduplicated list of validated public `wss://` relays for
/// targeted `kind:0` / `kind:3` hydration, always appending `wss://purplepag.es` as fallback while
/// strictly excluding any host colliding with `known_private_origins` (`NEG-01`).
#[must_use]
pub fn build_profile_hydration_relay_list(
    configured_relays: &[String],
    known_private_origins: &[String],
    trace_id: &str,
) -> Vec<String> {
    let private_hosts = extract_private_hosts_lower(known_private_origins);

    let mut out = Vec::with_capacity(
        configured_relays
            .len()
            .saturating_add(1)
            .min(MAX_PROFILE_HYDRATION_RELAYS),
    );
    for raw in configured_relays
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(PURPLEPAGES_FALLBACK_RELAY_URL))
    {
        if out.len() >= MAX_PROFILE_HYDRATION_RELAYS {
            break;
        }
        let Ok((canonical, host, _port)) = adapter_relay_sync::validate_public_wss_url(raw, trace_id)
        else {
            continue;
        };
        if private_hosts.iter().any(|ph| ph == &host) {
            continue;
        }
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&canonical))
        {
            out.push(canonical);
        }
    }
    out
}

/// Builds the strictly pinned, SSRF/TLS-validated NIP-50 public search relay list (`ADR-0006` §14.3),
/// unconditionally excluding any host colliding with `known_private_origins` (`NEG-01`).
#[must_use]
pub fn build_nip50_search_relay_list(
    known_private_origins: &[String],
    trace_id: &str,
) -> Vec<String> {
    let private_hosts = extract_private_hosts_lower(known_private_origins);
    let mut out = Vec::with_capacity(PINNED_NIP50_SEARCH_RELAYS.len());
    for raw in PINNED_NIP50_SEARCH_RELAYS {
        let Ok((canonical, host, _port)) =
            adapter_relay_sync::validate_public_wss_url(raw, trace_id)
        else {
            continue;
        };
        if private_hosts.iter().any(|ph| ph == &host) {
            continue;
        }
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&canonical))
        {
            out.push(canonical);
        }
    }
    out
}

/// Executes a clean two-stage `PublicInternational` pull over a single already-open
/// [`PublicInternationalRelayClient`] WebSocket connection:
/// - **Stage 1 (`sub-m22-pub-notes`):** fetches `{"kinds": [1], "limit": 80}` (+ optional `since`).
/// - Collects up to `60` unique canonical 64-hex `ev.pubkey` authors from fetched `kind:1` notes
///   passing [`crate::outbox::is_readable_public_international_note`].
/// - **Stage 2 (`sub-m22-pub-meta`):** best-effort fetches `{"kinds": [0], "authors": ..., "limit": ...}`
///   on the same open socket with bounded `meta_timeout`. If Stage 2 times out or fails, Stage 1
///   notes are still returned cleanly.
/// - Returns `meta_events` FIRST followed by `note_events` so author metadata is ingested before notes.
pub async fn fetch_public_relay_two_stage(
    client: &mut PublicInternationalRelayClient,
    since_unix: Option<i64>,
    notes_timeout: Duration,
    meta_timeout: Duration,
    trace_id: &str,
) -> Result<Vec<NostrEventEnvelope>, DomainError> {
    let mut notes_filter = serde_json::Map::new();
    notes_filter.insert("kinds".to_string(), serde_json::json!([1]));
    notes_filter.insert("limit".to_string(), serde_json::json!(PUBLIC_SYNC_NOTES_LIMIT));
    if let Some(since) = since_unix {
        notes_filter.insert("since".to_string(), serde_json::json!(since));
    }
    let note_events = client
        .fetch_events_until_eose(
            "sub-m22-pub-notes",
            serde_json::Value::Object(notes_filter),
            notes_timeout,
            trace_id,
        )
        .await?;

    let mut unique_authors: Vec<String> = Vec::new();
    for ev in &note_events {
        if ev.kind == 1
            && crate::outbox::is_readable_public_international_note(ev)
            && is_canonical_hex64(&ev.pubkey)
            && !unique_authors.iter().any(|pk| pk == &ev.pubkey)
        {
            unique_authors.push(ev.pubkey.clone());
            if unique_authors.len() >= PUBLIC_SYNC_MAX_META_AUTHORS {
                break;
            }
        }
    }

    let mut meta_events = Vec::new();
    if !unique_authors.is_empty() {
        let mut meta_filter = serde_json::Map::new();
        meta_filter.insert("kinds".to_string(), serde_json::json!([0]));
        meta_filter.insert("authors".to_string(), serde_json::json!(unique_authors));
        meta_filter.insert("limit".to_string(), serde_json::json!(unique_authors.len()));
        if let Ok(fetched_meta) = client
            .fetch_events_until_eose(
                "sub-m22-pub-meta",
                serde_json::Value::Object(meta_filter),
                meta_timeout,
                trace_id,
            )
            .await
        {
            meta_events = fetched_meta;
        }
    }

    let mut combined = Vec::with_capacity(meta_events.len().saturating_add(note_events.len()));
    combined.extend(meta_events);
    combined.extend(note_events);
    Ok(combined)
}

/// Executes a bounded two-stage `PublicInternational` `Following` pull over a single already-open
/// [`PublicInternationalRelayClient`] WebSocket connection (`ADR-0006` §14.3):
/// - **Stage 1 (`sub-m22-pub-follow`):** fetches `{"kinds": [1], "authors": [...<=200], "limit": 80}` (+ optional `since`).
/// - **Stage 2 (`sub-m22-pub-follow-meta`):** best-effort fetches `kind:0` author profiles on the same open socket.
pub async fn fetch_public_following_two_stage(
    client: &mut PublicInternationalRelayClient,
    followed_authors: &[String],
    since_unix: Option<i64>,
    notes_timeout: Duration,
    meta_timeout: Duration,
    trace_id: &str,
) -> Result<Vec<NostrEventEnvelope>, DomainError> {
    let mut clean_authors: Vec<String> = Vec::new();
    for raw in followed_authors {
        let norm = raw.trim().to_ascii_lowercase();
        if is_canonical_hex64(&norm) && !clean_authors.contains(&norm) {
            clean_authors.push(norm);
            if clean_authors.len() >= PUBLIC_FOLLOWING_MAX_AUTHORS {
                break;
            }
        }
    }
    if clean_authors.is_empty() {
        return Ok(Vec::new());
    }

    let mut notes_filter = serde_json::Map::new();
    notes_filter.insert("kinds".to_string(), serde_json::json!([1]));
    notes_filter.insert("authors".to_string(), serde_json::json!(clean_authors));
    notes_filter.insert("limit".to_string(), serde_json::json!(PUBLIC_SYNC_NOTES_LIMIT));
    if let Some(since) = since_unix {
        notes_filter.insert("since".to_string(), serde_json::json!(since));
    }
    let note_events = client
        .fetch_events_until_eose(
            "sub-m22-pub-follow",
            serde_json::Value::Object(notes_filter),
            notes_timeout,
            trace_id,
        )
        .await?;

    let mut unique_authors: Vec<String> = Vec::new();
    for ev in &note_events {
        if ev.kind == 1
            && crate::outbox::is_readable_public_international_note(ev)
            && is_canonical_hex64(&ev.pubkey)
            && !unique_authors.iter().any(|pk| pk == &ev.pubkey)
        {
            unique_authors.push(ev.pubkey.clone());
            if unique_authors.len() >= PUBLIC_SYNC_MAX_META_AUTHORS {
                break;
            }
        }
    }

    let mut meta_events = Vec::new();
    if !unique_authors.is_empty() {
        let mut meta_filter = serde_json::Map::new();
        meta_filter.insert("kinds".to_string(), serde_json::json!([0]));
        meta_filter.insert("authors".to_string(), serde_json::json!(unique_authors));
        meta_filter.insert("limit".to_string(), serde_json::json!(unique_authors.len()));
        if let Ok(fetched_meta) = client
            .fetch_events_until_eose(
                "sub-m22-pub-follow-meta",
                serde_json::Value::Object(meta_filter),
                meta_timeout,
                trace_id,
            )
            .await
        {
            meta_events = fetched_meta;
        }
    }

    let mut combined = Vec::with_capacity(meta_events.len().saturating_add(note_events.len()));
    combined.extend(meta_events);
    combined.extend(note_events);
    Ok(combined)
}

/// Pure deterministic Pass-1 candidate selector for `Trending 48h` (`ADR-0006` §17.6 #1, `SEC-FB-07`):
/// - Drops future-dated notes (`ev.created_at > now_unix + 600`) BEFORE sorting!
/// - Deduplicates by lowercase 64-hex `ev.id`, sorts `created_at DESC, id ASC`, and caps at `60`
///   unique target note IDs (prioritizing fresh sorted notes, then filling remaining slots from
///   `cached_candidate_ids` so cached IDs never starve fresh relay notes!).
#[must_use]
pub fn select_trending_candidate_note_ids(
    fresh_notes: &[NostrEventEnvelope],
    cached_candidate_ids: &[String],
    since_unix: i64,
    now_unix: i64,
) -> (Vec<NostrEventEnvelope>, Vec<String>) {
    let max_created_at = now_unix.saturating_add(PUBLIC_TRENDING_FUTURE_SKEW_SECS);
    let mut deduped: std::collections::BTreeMap<String, NostrEventEnvelope> =
        std::collections::BTreeMap::new();
    for ev in fresh_notes {
        if ev.kind == 1
            && ev.created_at >= since_unix
            && ev.created_at <= max_created_at
            && !ev.has_nip70_protected_tag()
            && crate::outbox::is_readable_public_international_note(ev)
            && is_canonical_hex64(&ev.id)
            && is_canonical_hex64(&ev.pubkey)
        {
            deduped.entry(ev.id.clone()).or_insert_with(|| ev.clone());
        }
    }
    let mut sorted_notes: Vec<NostrEventEnvelope> = deduped.into_values().collect();
    sorted_notes.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| a.id.cmp(&b.id)));
    sorted_notes.truncate(PUBLIC_TRENDING_MAX_NOTES);

    let mut target_ids: Vec<String> = Vec::with_capacity(PUBLIC_TRENDING_MAX_NOTES);
    for ev in &sorted_notes {
        if !target_ids.contains(&ev.id) {
            target_ids.push(ev.id.clone());
        }
    }
    for raw_id in cached_candidate_ids {
        if target_ids.len() >= PUBLIC_TRENDING_MAX_NOTES {
            break;
        }
        let clean = raw_id.trim().to_ascii_lowercase();
        if is_canonical_hex64(&clean) && !target_ids.contains(&clean) {
            target_ids.push(clean);
        }
    }
    (sorted_notes, target_ids)
}

/// Partitions up to `60` target note IDs into bounded `<= 15`-ID `#e` chunks (`<= 4` chunks, `SEC-FB-07`).
#[must_use]
pub fn chunk_trending_note_ids(note_ids: &[String]) -> Vec<Vec<String>> {
    note_ids
        .iter()
        .take(PUBLIC_TRENDING_MAX_NOTES)
        .cloned()
        .collect::<Vec<String>>()
        .chunks(PUBLIC_TRENDING_REACTION_CHUNK_SIZE)
        .map(|slice| slice.to_vec())
        .collect()
}

/// Internal testable async peer abstraction for bounded two-pass `Trending 48h` fetches (`SEC-FB-07`).
#[cfg(any(feature = "live-network", test))]
trait TrendingRelayPeer: Send {
    fn fetch_events_until<'a>(
        &'a mut self,
        sub_id: &'a str,
        filter: serde_json::Value,
        deadline: tokio::time::Instant,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Vec<NostrEventEnvelope>>;

    fn close_peer<'a>(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

#[cfg(feature = "live-network")]
impl TrendingRelayPeer for PublicInternationalRelayClient {
    fn fetch_events_until<'a>(
        &'a mut self,
        sub_id: &'a str,
        filter: serde_json::Value,
        deadline: tokio::time::Instant,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
        Box::pin(async move {
            self.fetch_events_until_eose_until(sub_id, filter, deadline, trace_id)
                .await
        })
    }

    fn close_peer<'a>(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            (*self).close().await;
        })
    }
}

/// Bounded two-pass `Trending 48h` execution engine (`ADR-0006` §17.6 #1, `SEC-FB-07`):
/// - Enforces ONE shared `overall_deadline` (`8 s` in production) via `tokio::time::timeout_at` across
///   connect + Pass 1 + Pass 2 + `kind:0` hydration.
/// - Caps fanout to `<= 5` relays and reuses `1` open WebSocket per relay across Pass 1, Pass 2, and `kind:0`.
/// - Drops future-dated notes (`> now_unix + 600`) BEFORE sorting and candidate selection.
/// - Queries `kind:7` reactions in `<= 15`-ID `#e` chunks with `limit: 200` (`<= MAX_REQ_LIMIT`),
///   deduplicating verified reactions across relays and early-stopping immediately at `1_000`.
#[cfg(any(feature = "live-network", test))]
#[allow(clippy::too_many_arguments)]
async fn execute_trending_48h_two_pass<F, Fut>(
    relay_urls: &[String],
    since_unix: i64,
    now_unix: i64,
    candidate_note_ids: &[String],
    overall_timeout: Duration,
    trace_id: &str,
    mut connect_fn: F,
) -> PublicTrendingWireBatch
where
    F: FnMut(String, tokio::time::Instant, String) -> Fut,
    Fut: Future<Output = Result<Box<dyn TrendingRelayPeer>, DomainError>> + Send,
{
    let overall_deadline = tokio::time::Instant::now() + overall_timeout;
    let mut batch = PublicTrendingWireBatch::default();
    let max_created_at = now_unix.saturating_add(PUBLIC_TRENDING_FUTURE_SKEW_SECS);
    let mut open_clients: Vec<Box<dyn TrendingRelayPeer>> = Vec::new();
    let mut raw_fresh_notes: Vec<NostrEventEnvelope> = Vec::new();

    // Pass 1: Connect <= 5 relays (1 WS per relay) and pull fresh 48h readable kind:1 notes under shared deadline.
    for relay_url in relay_urls.iter().take(PUBLIC_TRENDING_MAX_RELAYS) {
        if tokio::time::Instant::now() >= overall_deadline {
            break;
        }
        let connect_res = tokio::time::timeout_at(
            overall_deadline,
            connect_fn(relay_url.clone(), overall_deadline, trace_id.to_string()),
        )
        .await;
        let Ok(Ok(mut client)) = connect_res else {
            continue;
        };

        if tokio::time::Instant::now() < overall_deadline {
            let notes_filter = serde_json::json!({
                "kinds": [1],
                "since": since_unix.max(1),
                "limit": PUBLIC_TRENDING_MAX_NOTES,
            });
            if let Ok(Ok(notes)) = tokio::time::timeout_at(
                overall_deadline,
                client.fetch_events_until("sub-trend-notes", notes_filter, overall_deadline, trace_id),
            )
            .await
            {
                for ev in notes {
                    if ev.kind == 1
                        && ev.created_at >= since_unix
                        && ev.created_at <= max_created_at
                        && !ev.has_nip70_protected_tag()
                        && crate::outbox::is_readable_public_international_note(&ev)
                        && is_canonical_hex64(&ev.id)
                        && is_canonical_hex64(&ev.pubkey)
                    {
                        raw_fresh_notes.push(ev);
                    }
                }
            }
        }
        open_clients.push(client);
    }

    let (selected_notes, target_note_ids) =
        select_trending_candidate_note_ids(&raw_fresh_notes, candidate_note_ids, since_unix, now_unix);
    batch.notes = selected_notes;

    // Pass 2: Partition target IDs into <= 15-ID `#e` chunks (`limit: 200` each) across the SAME open sockets,
    // deduplicating verified kind:7 reactions and early-stopping at `PUBLIC_TRENDING_REACTIONS_LIMIT` (1_000)!
    let chunks = chunk_trending_note_ids(&target_note_ids);
    let mut seen_reaction_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

    if !chunks.is_empty() {
        'pass2: for client in &mut open_clients {
            if batch.reactions.len() >= PUBLIC_TRENDING_REACTIONS_LIMIT
                || tokio::time::Instant::now() >= overall_deadline
            {
                break;
            }
            for (chunk_idx, chunk) in chunks.iter().enumerate() {
                if batch.reactions.len() >= PUBLIC_TRENDING_REACTIONS_LIMIT
                    || tokio::time::Instant::now() >= overall_deadline
                {
                    break 'pass2;
                }
                let sub_id = format!("sub-trend-r-{chunk_idx}");
                let react_filter = serde_json::json!({
                    "kinds": [7],
                    "#e": chunk,
                    "since": since_unix.max(1),
                    "limit": adapter_relay_sync::MAX_REQ_LIMIT,
                });
                let Ok(Ok(reacts)) = tokio::time::timeout_at(
                    overall_deadline,
                    client.fetch_events_until(&sub_id, react_filter, overall_deadline, trace_id),
                )
                .await
                else {
                    // On error or peer close, move to next relay without reconnecting.
                    break;
                };
                for ev in reacts {
                    if ev.kind == 7
                        && !ev.has_nip70_protected_tag()
                        && is_canonical_hex64(&ev.id)
                        && seen_reaction_ids.insert(ev.id.clone())
                    {
                        batch.reactions.push(ev);
                        if batch.reactions.len() >= PUBLIC_TRENDING_REACTIONS_LIMIT {
                            break 'pass2;
                        }
                    }
                }
            }
        }
    }

    // Pass 3: Best-effort author `kind:0` hydration for top-ranked notes under the SAME `overall_deadline`.
    let mut missing_authors: Vec<String> = Vec::new();
    for note in &batch.notes {
        if !missing_authors.contains(&note.pubkey) && missing_authors.len() < PUBLIC_TRENDING_MAX_NOTES {
            missing_authors.push(note.pubkey.clone());
        }
    }
    let mut seen_profile_authors: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    for client in &mut open_clients {
        if missing_authors.is_empty() || tokio::time::Instant::now() >= overall_deadline {
            break;
        }
        let meta_filter = serde_json::json!({
            "kinds": [0],
            "authors": missing_authors,
            "limit": missing_authors.len().min(adapter_relay_sync::MAX_REQ_LIMIT),
        });
        if let Ok(Ok(metas)) = tokio::time::timeout_at(
            overall_deadline,
            client.fetch_events_until("sub-trend-meta", meta_filter, overall_deadline, trace_id),
        )
        .await
        {
            for ev in metas {
                if ev.kind == 0 && !ev.has_nip70_protected_tag() && is_canonical_hex64(&ev.pubkey) {
                    seen_profile_authors.insert(ev.pubkey.clone());
                    batch.profiles.push(ev);
                }
            }
            missing_authors.retain(|pk| !seen_profile_authors.contains(pk));
        }
    }

    for client in open_clients {
        let _ = tokio::time::timeout(Duration::from_millis(250), client.close_peer()).await;
    }

    batch
}

/// Bounded wire batch returned by [`LiveNetworkTransport::fetch_public_trending_48h_batch`] (`ADR-0006` §14.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicTrendingWireBatch {
    pub notes: Vec<NostrEventEnvelope>,
    pub reactions: Vec<NostrEventEnvelope>,
    pub profiles: Vec<NostrEventEnvelope>,
}

/// Zeroizing, NON-`Clone` admission invite code wrapper (`SEC-M22-03`).
/// Never persisted to SQLite, never echoed in errors or `Debug` output.
#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RedactedInviteCode(Zeroizing<String>);

impl RedactedInviteCode {
    #[must_use]
    pub fn new(code: impl Into<String>) -> Self {
        Self(Zeroizing::new(code.into()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<String> for RedactedInviteCode {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl From<&str> for RedactedInviteCode {
    fn from(value: &str) -> Self {
        Self(Zeroizing::new(value.to_string()))
    }
}

impl fmt::Debug for RedactedInviteCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED_INVITE_CODE>")
    }
}

impl Serialize for RedactedInviteCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for RedactedInviteCode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self(Zeroizing::new(raw)))
    }
}

// =========================================================================
// Locked Cross-Agent M2.2 Wire Response DTOs (`ARCH-M2S2-001` §2 L76-84)
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nip11PreviewResponseDto {
    pub canonical_wss_url: String,
    pub blossom_url: String,
    pub supported_nips: Vec<u16>,
    pub auth_required: bool,
    pub restricted_writes: bool,
    pub pubkey: Option<String>,
    pub lnurl_domain: String,
    pub address_rail_mode: CommunityLnurlMode,
    pub directory_card: DirectoryCard7Fields,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinCommunityLiveResponseDto {
    pub community_id: String,
    pub community_name: String,
    pub relay_url: String,
    pub blossom_url: String,
    pub admitted_live: bool,
    pub synced_event_count: u32,
    pub role: CommunityRole,
    pub directory_card: DirectoryCard7Fields,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncConnectivity {
    Online,
    Syncing,
    Offline,
    Disconnected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncStatusDto {
    pub connectivity: SyncConnectivity,
    pub active_relay_url: String,
    pub active_blossom_url: String,
    pub last_sync_unix: Option<i64>,
    pub pending_outbox_count: u32,
    #[serde(default)]
    pub pending_local_outbox_count: u32,
    #[serde(default)]
    pub pending_public_outbox_count: u32,
    #[serde(default)]
    pub local_outbox_pending_count: u32,
    #[serde(default)]
    pub public_outbox_pending_count: u32,
    pub revoked_or_closed: bool,
    pub last_error_code: Option<String>,
    pub is_live_network_enabled: bool,
}

/// Hard caps for Sprint J batched Townsquare engagement & quoted-note hydration (`SEC-SJ-06`).
pub const TOWNSQUARE_ENGAGEMENT_MAX_EVENT_IDS: usize = 40;
pub const TOWNSQUARE_ENGAGEMENT_MAX_QUOTED_IDS: usize = 20;
pub const TOWNSQUARE_ENGAGEMENT_MAX_RELAYS: usize = 5;
pub const TOWNSQUARE_ENGAGEMENT_MAX_EVENTS: usize = 1_000;
pub const TOWNSQUARE_ENGAGEMENT_OVERALL_TIMEOUT: Duration = Duration::from_secs(8);

/// Raw wire batch returned by [`LiveNetworkTransport::fetch_townsquare_engagement_batch`] (`SEC-SJ-06`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TownsquareEngagementWireBatch {
    pub engagement_events: Vec<NostrEventEnvelope>,
    pub quoted_notes: Vec<NostrEventEnvelope>,
    pub quoted_author_profiles: Vec<NostrEventEnvelope>,
}

/// Bounded batched engagement & quoted-note hydration across `<= 5` public relays under ONE
/// shared `overall_timeout` (`8 s`), enforcing `<= 1_000` global engagement events (`SEC-SJ-06`).
#[cfg(any(feature = "live-network", test))]
#[allow(clippy::too_many_arguments)]
async fn execute_public_engagement_and_quotes_batch<F, Fut>(
    relay_urls: &[String],
    event_ids: &[String],
    quoted_event_ids: &[String],
    overall_timeout: Duration,
    trace_id: &str,
    mut connect_fn: F,
) -> TownsquareEngagementWireBatch
where
    F: FnMut(String, tokio::time::Instant, String) -> Fut,
    Fut: Future<Output = Result<Box<dyn TrendingRelayPeer>, DomainError>> + Send,
{
    let overall_deadline = tokio::time::Instant::now() + overall_timeout;
    let mut batch = TownsquareEngagementWireBatch::default();
    let mut open_clients: Vec<Box<dyn TrendingRelayPeer>> = Vec::new();
    let mut seen_engagement_ids: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut seen_quoted_ids: std::collections::HashSet<String> =
        std::collections::HashSet::new();

    for relay_url in relay_urls.iter().take(TOWNSQUARE_ENGAGEMENT_MAX_RELAYS) {
        if tokio::time::Instant::now() >= overall_deadline {
            break;
        }
        let Ok(Ok(mut client)) = tokio::time::timeout_at(
            overall_deadline,
            connect_fn(relay_url.clone(), overall_deadline, trace_id.to_string()),
        )
        .await
        else {
            continue;
        };

        // 1. Batched `#e` REQ for `kinds: [1, 6, 7, 9735]` (capped at `<= 1_000` globally)
        if !event_ids.is_empty()
            && batch.engagement_events.len() < TOWNSQUARE_ENGAGEMENT_MAX_EVENTS
            && tokio::time::Instant::now() < overall_deadline
        {
            let filter = serde_json::json!({
                "kinds": [1, 6, 7, 9735],
                "#e": event_ids,
                "limit": adapter_relay_sync::MAX_REQ_LIMIT,
            });
            if let Ok(Ok(evs)) = tokio::time::timeout_at(
                overall_deadline,
                client.fetch_events_until("sub-eng-e", filter, overall_deadline, trace_id),
            )
            .await
            {
                for ev in evs {
                    if matches!(ev.kind, 1 | 6 | 7 | 9735)
                        && !ev.has_nip70_protected_tag()
                        && is_canonical_hex64(&ev.id)
                        && seen_engagement_ids.insert(ev.id.clone())
                    {
                        batch.engagement_events.push(ev);
                        if batch.engagement_events.len() >= TOWNSQUARE_ENGAGEMENT_MAX_EVENTS {
                            break;
                        }
                    }
                }
            }
        }

        // 2. Batched `ids` REQ for missing `kind:1` quoted notes (`<= 20`)
        let missing_quotes: Vec<&String> = quoted_event_ids
            .iter()
            .filter(|id| !seen_quoted_ids.contains(id.as_str()))
            .collect();
        if !missing_quotes.is_empty() && tokio::time::Instant::now() < overall_deadline {
            let filter = serde_json::json!({
                "kinds": [1],
                "ids": missing_quotes,
                "limit": TOWNSQUARE_ENGAGEMENT_MAX_QUOTED_IDS,
            });
            if let Ok(Ok(evs)) = tokio::time::timeout_at(
                overall_deadline,
                client.fetch_events_until("sub-eng-q", filter, overall_deadline, trace_id),
            )
            .await
            {
                for ev in evs {
                    if ev.kind == 1
                        && !ev.has_nip70_protected_tag()
                        && is_canonical_hex64(&ev.id)
                        && is_canonical_hex64(&ev.pubkey)
                        && seen_quoted_ids.insert(ev.id.clone())
                    {
                        batch.quoted_notes.push(ev);
                    }
                }
            }
        }

        open_clients.push(client);
    }

    // 3. Best-effort batched `kind:0` hydration for up to `<= 20` unique quoted authors under SAME deadline
    let mut quoted_authors: Vec<String> = Vec::new();
    for q in &batch.quoted_notes {
        if !quoted_authors.contains(&q.pubkey)
            && quoted_authors.len() < TOWNSQUARE_ENGAGEMENT_MAX_QUOTED_IDS
        {
            quoted_authors.push(q.pubkey.clone());
        }
    }
    let mut seen_meta_authors: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    for client in &mut open_clients {
        if quoted_authors.is_empty() || tokio::time::Instant::now() >= overall_deadline {
            break;
        }
        let filter = serde_json::json!({
            "kinds": [0],
            "authors": quoted_authors,
            "limit": quoted_authors.len(),
        });
        if let Ok(Ok(metas)) = tokio::time::timeout_at(
            overall_deadline,
            client.fetch_events_until("sub-eng-k0", filter, overall_deadline, trace_id),
        )
        .await
        {
            for ev in metas {
                if ev.kind == 0
                    && !ev.has_nip70_protected_tag()
                    && is_canonical_hex64(&ev.pubkey)
                    && seen_meta_authors.insert(ev.pubkey.clone())
                {
                    batch.quoted_author_profiles.push(ev);
                }
            }
        }
    }

    for client in open_clients {
        client.close_peer().await;
    }

    batch
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncActiveCommunityResponseDto {
    pub status: SyncStatusDto,
    pub pulled_community_events: u32,
    pub pulled_public_events: u32,
    pub flushed_outbox_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlushOutboxResponseDto {
    pub flushed_count: u32,
    pub remaining_count: u32,
    pub dropped_rejected_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadBlossomImageResponseDto {
    pub sha256: String,
    pub blossom_url: String,
    pub full_url: String,
    pub mime: String,
    pub size_bytes: u64,
    pub storage_class: MediaClass,
    pub scan_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchBlossomImageResponseDto {
    pub sha256: String,
    pub cached_file_path: String,
    pub mime: String,
    pub size_bytes: u64,
    pub storage_class: MediaClass,
}

// =========================================================================
// Hexagonal Live Network Transport Seam (`SEC-M22-SPEC-04`)
// =========================================================================

pub type Nip42SignerFn =
    Box<dyn Fn(&str, &str, &str) -> Result<NostrEventEnvelope, DomainError> + Send + Sync>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelaySyncBatchResult {
    pub events: Vec<NostrEventEnvelope>,
    pub revoked_or_closed: bool,
}

/// Extended authenticated Community Relay sync outcome carrying clean-`EOSE` Classroom backfill
/// status (`SEC-FB-05`) and optional verified relay server timestamp for `DripClockFloor`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommunityRelaySyncOutcome {
    pub events: Vec<NostrEventEnvelope>,
    pub revoked_or_closed: bool,
    /// `true` STRICTLY when a dedicated `since: None` `REQ { kinds: [30004, 30023], limit: 200 }`
    /// reached clean `EOSE` with `< MAX_EVENTS_PER_SYNC` events (`SEC-FB-05`).
    pub classroom_full_eose_complete: bool,
    /// Optional verified relay server timestamp observed on an authenticated Community Relay sync
    /// for monotonic `DripClockFloor` advancement (`SEC-FB-05`).
    pub verified_relay_time_unix: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPublishResult {
    pub accepted: bool,
    pub message: String,
    pub revoked_or_closed: bool,
}

/// Boxed `Send` future alias used across [`LiveNetworkTransport`] trait methods.
pub type TransportFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, DomainError>> + Send + 'a>>;

/// Async transport port for live `https://` NIP-11 / admission / Blossom and `wss://` relay sync.
pub trait LiveNetworkTransport: Send + Sync {
    fn is_live_enabled(&self) -> bool;

    fn fetch_nip11<'a>(
        &'a self,
        relay_url: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Nip11FetchedDocument>;

    fn redeem_admission_invite<'a>(
        &'a self,
        relay_url: &'a str,
        invite_code: &'a str,
        x_nostr_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, AdmissionRedeemWireResult>;

    fn sync_community_relay<'a>(
        &'a self,
        canonical_relay_url: &'a str,
        since_unix: Option<i64>,
        sign_nip42: Nip42SignerFn,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, RelaySyncBatchResult>;

    /// Extended Community Relay sync returning clean-`EOSE` Classroom backfill authority (`SEC-FB-05`).
    /// Defaults to fail-closed (`classroom_full_eose_complete = false`) over [`Self::sync_community_relay`].
    fn sync_community_relay_extended<'a>(
        &'a self,
        canonical_relay_url: &'a str,
        since_unix: Option<i64>,
        sign_nip42: Nip42SignerFn,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, CommunityRelaySyncOutcome> {
        let fut = self.sync_community_relay(
            canonical_relay_url,
            since_unix,
            sign_nip42,
            cancel_rx,
            trace_id,
        );
        Box::pin(async move {
            let base = fut.await?;
            Ok(CommunityRelaySyncOutcome {
                events: base.events,
                revoked_or_closed: base.revoked_or_closed,
                classroom_full_eose_complete: false,
                verified_relay_time_unix: None,
            })
        })
    }

    fn publish_community_event<'a>(
        &'a self,
        canonical_relay_url: &'a str,
        event: &'a NostrEventEnvelope,
        sign_nip42: Nip42SignerFn,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, RelayPublishResult>;

    fn sync_public_relay<'a>(
        &'a self,
        public_relay_url: &'a str,
        since_unix: Option<i64>,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Vec<NostrEventEnvelope>>;

    fn publish_public_event<'a>(
        &'a self,
        public_relay_url: &'a str,
        event: &'a NostrEventEnvelope,
        known_private_origins: &'a [String],
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, (bool, String)>;

    #[allow(clippy::too_many_arguments)]
    fn upload_blossom<'a>(
        &'a self,
        blossom_origin: &'a str,
        storage_class: MediaClass,
        mime: &'a str,
        stripped_bytes: &'a [u8],
        expected_sha256: &'a str,
        x_nostr_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, BlossomUploadWireResult>;

    fn fetch_blossom<'a>(
        &'a self,
        blossom_origin: &'a str,
        sha256: &'a str,
        storage_class: MediaClass,
        x_nostr_auth_json: Option<&'a str>,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, BlossomFetchWireResult>;

    /// Uploads EXIF-stripped `<= 2 MiB` image bytes to a public `BUD-02` Blossom server (`PUT /upload`)
    /// with `Authorization: Nostr <base64(kind:24242)>` (`ADR-0006` §10.6 #5).
    /// Defaults to fail-closed `RelayUnreachable` after strict origin validation when live network is disabled.
    #[allow(clippy::too_many_arguments)]
    fn upload_public_blossom<'a>(
        &'a self,
        blossom_origin: &'a str,
        mime: &'a str,
        stripped_bytes: &'a [u8],
        expected_sha256: &'a str,
        authorization_header: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, PublicBlossomUploadWireResult> {
        let _ = (mime, stripped_bytes, expected_sha256, authorization_header, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_blossom_origin_for_https(
                blossom_origin,
                ErrorCode::BlossomSsrfBlocked,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Fetches an external `https://` avatar image (`<= 2 MiB`, `<= 10 s`, `max_redirects = 2`,
    /// per-hop SSRF + DNS IP pinning + magic-byte check, `ADR-0006` §16.3).
    /// Defaults to fail-closed `RelayUnreachable` after strict URL & blocked-host validation.
    fn fetch_external_avatar_image<'a>(
        &'a self,
        url: &'a str,
        blocked_hosts: &'a [String],
        timeout_secs: u64,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, ExternalAvatarFetchResult> {
        let _ = (timeout_secs, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_external_avatar_https_url(
                url,
                blocked_hosts,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Fetches community map bounding box and merchant pins (`GET https://<relay_host>/api/v1/map/merchants`,
    /// `ADR-0007` §§4.2–4.4, `SEC-ADR07-01`) with NIP-98 `X-Nostr-Auth` (`kind:27235`).
    /// Defaults to fail-closed `RelayUnreachable` after strict relay origin validation when live network is disabled.
    fn fetch_map_merchants<'a>(
        &'a self,
        relay_wss_url: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, MapMerchantsWireResponse> {
        let _ = (nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Registers or updates a community handle (`PUT https://<relay_host>/api/v1/handles/{slot}`)
    /// with NIP-98 `X-Nostr-Auth` (`kind:27235` bound to `PUT`, URL, and `payload` SHA-256).
    /// Defaults to fail-closed `RelayUnreachable` after strict relay origin validation when live network is disabled.
    #[allow(clippy::too_many_arguments)]
    fn put_community_handle<'a>(
        &'a self,
        relay_wss_url: &'a str,
        slot: &'a str,
        handle: &'a str,
        status: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, HandlePutWireResponse> {
        let _ = (slot, handle, status, nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Fetches privacy-safe zero-auth public BTC fiat exchange rates (`H1`).
    /// Defaults to fail-closed `RelayUnreachable` when live network is disabled.
    fn fetch_public_btc_fiat_rates<'a>(
        &'a self,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Vec<PublicBtcFiatRateQuote>> {
        let _ = cancel_rx;
        Box::pin(async move {
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Fetches the authenticated member's authoritative roles & standing via
    /// `GET https://<relay_host>/api/v1/member/me` with NIP-98 `Authorization: Nostr <base64>`.
    /// Defaults to fail-closed `RelayUnreachable` after strict relay origin validation.
    fn fetch_member_self_profile<'a>(
        &'a self,
        relay_wss_url: &'a str,
        x_nostr_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, MemberSelfProfileWireResult> {
        let _ = (x_nostr_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Fetches the caller's newest BIP-340-verified `kind:0` profile event across public relays
    /// (`REQ ["sub-k0-hydrate", {"authors": [pubkey_hex64], "kinds": [0], "limit": 1}]`).
    /// Defaults to fail-closed `RelayUnreachable` when live network is disabled.
    fn fetch_public_profile_kind0<'a>(
        &'a self,
        relay_urls: &'a [String],
        known_private_origins: &'a [String],
        pubkey_hex64: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Option<NostrEventEnvelope>> {
        let _ = (relay_urls, known_private_origins, pubkey_hex64, cancel_rx);
        Box::pin(async move {
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Resolves a compact 8-character admin login pairing code via
    /// `POST https://<relay_host>/api/v1/admin/auth/qr-resolve` with NIP-98 auth (`ADR-0006` §12).
    /// Defaults to fail-closed `RelayUnreachable` after strict relay origin validation.
    fn resolve_admin_qr_login<'a>(
        &'a self,
        relay_wss_url: &'a str,
        code: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, AdminQrResolveWireResponse> {
        let _ = (code, nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Approves an admin dashboard QR login challenge via
    /// `POST https://<relay_host>/api/v1/admin/auth/qr-approve` with fresh NIP-98 auth (`ADR-0006` §12).
    /// Defaults to fail-closed `RelayUnreachable` after strict relay origin validation.
    #[allow(clippy::too_many_arguments)]
    fn approve_admin_qr_login<'a>(
        &'a self,
        relay_wss_url: &'a str,
        challenge_id: &'a str,
        sas_code: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, AdminQrApproveWireResponse> {
        let _ = (challenge_id, sas_code, nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Submits a member shop verification claim via `POST https://<relay_host>/api/v1/merchants/claims`
    /// with fresh NIP-98 auth (`ADR-0007` §10.3).
    fn submit_merchant_claim<'a>(
        &'a self,
        relay_wss_url: &'a str,
        request_json: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, MerchantClaimSubmitWireOutcome> {
        let _ = (request_json, nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Fetches the authenticated member's active or most recent shop verification claim via
    /// `GET https://<relay_host>/api/v1/merchants/claims/me` (`ADR-0007` §10.3).
    fn fetch_my_merchant_claim<'a>(
        &'a self,
        relay_wss_url: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, MerchantClaimMeWireResponse> {
        let _ = (nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Withdraws the authenticated member's active pending shop verification claim via
    /// `DELETE https://<relay_host>/api/v1/merchants/claims/me` (`ADR-0007` §10.3).
    fn withdraw_my_merchant_claim<'a>(
        &'a self,
        relay_wss_url: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, MerchantClaimWithdrawWireResponse> {
        let _ = (nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Fetches pending Classroom phone signing requests belonging strictly to the caller via
    /// `GET https://<relay_host>/api/v1/admin/classroom/sign-requests/pending` (`ADR-0006` §13.3).
    fn fetch_pending_admin_sign_requests<'a>(
        &'a self,
        relay_wss_url: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, PendingAdminSignRequestsWireResponse> {
        let _ = (nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Submits a locally BIP-340-signed Classroom event to complete a pending phone signing request via
    /// `POST https://<relay_host>/api/v1/admin/classroom/sign-requests/{req_id}/complete` (`ADR-0006` §13.3).
    #[allow(clippy::too_many_arguments)]
    fn complete_admin_sign_request<'a>(
        &'a self,
        relay_wss_url: &'a str,
        req_id: &'a str,
        signed_event_json: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, CompleteAdminSignRequestWireResponse> {
        let _ = (req_id, signed_event_json, nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Submits a privacy-first anonymous Townsquare report signal to
    /// `POST https://<relay_host>/api/v1/townsquare/report-signal` (`ADR-0006` §15.3 #1).
    #[allow(clippy::too_many_arguments)]
    fn submit_townsquare_report_signal<'a>(
        &'a self,
        relay_wss_url: &'a str,
        target_event_id: &'a str,
        category: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, TownsquareReportSignalWireResponse> {
        let _ = (target_event_id, category, nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Fetches pending Governance phone signing requests belonging strictly to the caller via
    /// `GET https://<relay_host>/api/v1/admin/governance/sign-requests/pending` (`ADR-0006` §15.4 #6).
    fn fetch_pending_governance_sign_requests<'a>(
        &'a self,
        relay_wss_url: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, PendingGovernanceSignRequestsWireResponse> {
        let _ = (nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Submits a locally BIP-340-signed Governance event (`kind:1` announcement or `kind:30078`
    /// official group) to complete a pending phone signing request via
    /// `POST https://<relay_host>/api/v1/admin/governance/sign-requests/{req_id}/complete`
    /// (`ADR-0006` §15.4 #6).
    #[allow(clippy::too_many_arguments)]
    fn complete_governance_sign_request<'a>(
        &'a self,
        relay_wss_url: &'a str,
        req_id: &'a str,
        signed_event_json: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, CompleteGovernanceSignRequestWireResponse> {
        let _ = (req_id, signed_event_json, nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Fetches the caller's newest BIP-340-verified public `kind:3` contact list across configured
    /// public relays + `wss://purplepag.es` (`ADR-0006` §14.3; strictly zero private relays).
    fn fetch_public_follow_list_kind3<'a>(
        &'a self,
        relay_urls: &'a [String],
        known_private_origins: &'a [String],
        pubkey_hex64: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Option<NostrEventEnvelope>> {
        let _ = (relay_urls, known_private_origins, pubkey_hex64, cancel_rx, trace_id);
        Box::pin(async move { Ok(None) })
    }

    /// Fetches recent `kind:1` notes (plus best-effort `kind:0` author metadata) filtered by up to
    /// `200` followed public Nostr pubkeys on a validated public `wss://` relay (`ADR-0006` §14.3).
    fn fetch_public_following_notes<'a>(
        &'a self,
        public_relay_url: &'a str,
        followed_authors: &'a [String],
        since_unix: Option<i64>,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
        let _ = (followed_authors, since_unix, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::validate_public_wss_url(public_relay_url, trace_id)?;
            Ok(Vec::new())
        })
    }

    /// Lazily fetches up to `60` readable 48h `kind:1` notes + ONE bounded batch `kind:7` reactions
    /// `REQ` + missing author `kind:0` profiles strictly across configured public relays (`ADR-0006` §14.3).
    fn fetch_public_trending_48h_batch<'a>(
        &'a self,
        relay_urls: &'a [String],
        since_unix: i64,
        candidate_note_ids: &'a [String],
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, PublicTrendingWireBatch> {
        let _ = (relay_urls, since_unix, candidate_note_ids, cancel_rx, trace_id);
        Box::pin(async move { Ok(PublicTrendingWireBatch::default()) })
    }

    /// Executes a bounded NIP-50 `kind:0` plain-text search (`limit <= 20`) strictly against
    /// SSRF/TLS-pinned public search relays (`ADR-0006` §14.3; zero community metadata).
    fn search_public_profiles_nip50<'a>(
        &'a self,
        search_relay_urls: &'a [String],
        query: &'a str,
        limit: usize,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
        let _ = (search_relay_urls, query, limit, cancel_rx, trace_id);
        Box::pin(async move { Ok(Vec::new()) })
    }

    /// Registers or toggles opt-in public neutral platform `NIP-05` exposure via
    /// `PUT https://<platform_domain>/api/v1/platform/nip05/{slot}` (`ADR-0006` §18.3, `SEC-FC-11`).
    #[allow(clippy::too_many_arguments)]
    fn put_platform_nip05<'a>(
        &'a self,
        platform_domain: &'a str,
        slot: &'a str,
        handle: &'a str,
        expose_public_nip05: bool,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, PlatformNip05PutWireResponse> {
        let _ = (slot, handle, expose_public_nip05, nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_platform_nip05_domain(
                platform_domain,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Releases a caller-owned neutral platform `NIP-05` binding via
    /// `DELETE https://<platform_domain>/api/v1/platform/nip05/{slot}` (`ADR-0006` §18.3, `SEC-FC-11`).
    fn delete_platform_nip05<'a>(
        &'a self,
        platform_domain: &'a str,
        slot: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, PlatformNip05DeleteWireResponse> {
        let _ = (slot, nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_platform_nip05_domain(
                platform_domain,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Issues a server-hardcoded `90 s` single-use physical QR invite via
    /// `POST https://<relay_host>/api/v1/admission/physical-qr-invite` (`ADR-0006` §19.1 #1, `SEC-SJ-04`).
    fn issue_physical_qr_invite<'a>(
        &'a self,
        relay_wss_url: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, PhysicalQrInviteWireResponse> {
        let _ = (nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Issues a Steward remote invite via `POST https://<relay_host>/api/v1/admission/invites`
    /// (`ADR-0006` §19.1 #2).
    #[allow(clippy::too_many_arguments)]
    fn issue_admin_remote_invite<'a>(
        &'a self,
        relay_wss_url: &'a str,
        target_role_db_str: &'a str,
        ttl_seconds: u64,
        max_uses: u32,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, AdminRemoteInviteWireResponse> {
        let _ = (target_role_db_str, ttl_seconds, max_uses, nip98_auth_json, cancel_rx);
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_relay_origin_for_https(
                relay_wss_url,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Fetches privacy-preserving update manifest `GET https://<platform_domain>/download/latest.json`
    /// (`ADR-0006` §19.2 #1, `SEC-SJ-07`).
    fn fetch_app_update_manifest<'a>(
        &'a self,
        platform_domain: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, AppUpdateManifestWire> {
        let _ = (platform_domain, cancel_rx);
        Box::pin(async move {
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Fetches on-demand historical BTC/USD rate samples (`1w` | `1m` | `1y`) (`ADR-0006` §19.3 #2, `SEC-SJ-08`).
    fn fetch_btc_usd_rate_history<'a>(
        &'a self,
        timeframe: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Vec<HistoricalBtcUsdPoint>> {
        let _ = (timeframe, cancel_rx);
        Box::pin(async move {
            Err(
                DomainError::new(ErrorCode::ExchangeRateUnavailable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    /// Batched bounded Townsquare engagement (`kinds: [1, 6, 7, 9735]`) & quoted-note (`kind: 1` + `kind: 0`)
    /// hydration (`ADR-0006` §19.3 #1, `SEC-SJ-06`).
    #[allow(clippy::too_many_arguments)]
    fn fetch_townsquare_engagement_batch<'a>(
        &'a self,
        scope: RelayScope,
        relay_urls: &'a [String],
        known_private_origins: &'a [String],
        event_ids: &'a [String],
        quoted_event_ids: &'a [String],
        sign_nip42: Option<Nip42SignerFn>,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, TownsquareEngagementWireBatch> {
        let _ = (
            scope,
            relay_urls,
            known_private_origins,
            event_ids,
            quoted_event_ids,
            sign_nip42,
            cancel_rx,
            trace_id,
        );
        Box::pin(async move { Ok(TownsquareEngagementWireBatch::default()) })
    }
}

/// Fail-closed default transport active whenever `live-network` is NOT compiled (`0` TLS crates!).
#[derive(Debug, Default, Clone, Copy)]
pub struct DisabledLiveNetworkTransport;

impl LiveNetworkTransport for DisabledLiveNetworkTransport {
    fn is_live_enabled(&self) -> bool {
        false
    }

    fn fetch_nip11<'a>(
        &'a self,
        relay_url: &'a str,
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Nip11FetchedDocument> {
        Box::pin(async move {
            let _ =
                adapter_relay_sync::http_client::validate_relay_origin_for_https(relay_url, trace_id)?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    fn redeem_admission_invite<'a>(
        &'a self,
        relay_url: &'a str,
        _invite_code: &'a str,
        _x_nostr_auth_json: &'a str,
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, AdmissionRedeemWireResult> {
        Box::pin(async move {
            let _ =
                adapter_relay_sync::http_client::validate_relay_origin_for_https(relay_url, trace_id)?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    fn sync_community_relay<'a>(
        &'a self,
        canonical_relay_url: &'a str,
        _since_unix: Option<i64>,
        _sign_nip42: Nip42SignerFn,
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, RelaySyncBatchResult> {
        Box::pin(async move {
            let _ = adapter_relay_sync::validate_raw_wss_relay_url(canonical_relay_url, trace_id)?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    fn publish_community_event<'a>(
        &'a self,
        canonical_relay_url: &'a str,
        _event: &'a NostrEventEnvelope,
        _sign_nip42: Nip42SignerFn,
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, RelayPublishResult> {
        Box::pin(async move {
            let _ = adapter_relay_sync::validate_raw_wss_relay_url(canonical_relay_url, trace_id)?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    fn sync_public_relay<'a>(
        &'a self,
        public_relay_url: &'a str,
        _since_unix: Option<i64>,
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
        Box::pin(async move {
            let _ = adapter_relay_sync::validate_public_wss_url(public_relay_url, trace_id)?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    fn publish_public_event<'a>(
        &'a self,
        public_relay_url: &'a str,
        _event: &'a NostrEventEnvelope,
        _known_private_origins: &'a [String],
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, (bool, String)> {
        Box::pin(async move {
            let _ = adapter_relay_sync::validate_public_wss_url(public_relay_url, trace_id)?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    fn upload_blossom<'a>(
        &'a self,
        blossom_origin: &'a str,
        _storage_class: MediaClass,
        _mime: &'a str,
        _stripped_bytes: &'a [u8],
        _expected_sha256: &'a str,
        _x_nostr_auth_json: &'a str,
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, BlossomUploadWireResult> {
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_blossom_origin_for_https(
                blossom_origin,
                ErrorCode::BlossomSsrfBlocked,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }

    fn fetch_blossom<'a>(
        &'a self,
        blossom_origin: &'a str,
        _sha256: &'a str,
        _storage_class: MediaClass,
        _x_nostr_auth_json: Option<&'a str>,
        _cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, BlossomFetchWireResult> {
        Box::pin(async move {
            let _ = adapter_relay_sync::http_client::validate_blossom_origin_for_https(
                blossom_origin,
                ErrorCode::BlossomSsrfBlocked,
                trace_id,
            )?;
            Err(
                DomainError::new(ErrorCode::RelayUnreachable, MODULE_BOUNDARY, trace_id)
                    .with_detail("live-network feature not enabled"),
            )
        })
    }
}

#[cfg(feature = "live-network")]
async fn race_with_cancel<F, T>(
    mut cancel_rx: tokio::sync::watch::Receiver<u64>,
    trace_id: &str,
    fut: F,
) -> Result<T, DomainError>
where
    F: Future<Output = Result<T, DomainError>>,
{
    let mut fut = std::pin::pin!(fut);
    let mut cancel_fut = std::pin::pin!(cancel_rx.changed());
    std::future::poll_fn(|cx| {
        if cancel_fut.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("live network operation aborted due to session lock/wipe")));
        }
        fut.as_mut().poll(cx)
    })
    .await
}

/// Opt-in live pure-Rust `rustls` (`ring` + `webpki-roots`) transport (`--features live-network`).
#[cfg(feature = "live-network")]
#[derive(Debug, Clone)]
pub struct RustlsLiveNetworkTransport {
    https: PinnedRelayHttpsClient,
}

#[cfg(feature = "live-network")]
impl RustlsLiveNetworkTransport {
    pub fn new() -> Result<Self, DomainError> {
        Ok(Self {
            https: PinnedRelayHttpsClient::new()?,
        })
    }
}

#[cfg(feature = "live-network")]
impl LiveNetworkTransport for RustlsLiveNetworkTransport {
    fn is_live_enabled(&self) -> bool {
        true
    }

    fn fetch_nip11<'a>(
        &'a self,
        relay_url: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Nip11FetchedDocument> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.fetch_nip11_preview(relay_url, trace_id),
            )
            .await
        })
    }

    fn redeem_admission_invite<'a>(
        &'a self,
        relay_url: &'a str,
        invite_code: &'a str,
        x_nostr_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, AdmissionRedeemWireResult> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https
                    .redeem_admission_invite(relay_url, invite_code, x_nostr_auth_json, trace_id),
            )
            .await
        })
    }

    fn sync_community_relay<'a>(
        &'a self,
        canonical_relay_url: &'a str,
        since_unix: Option<i64>,
        sign_nip42: Nip42SignerFn,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, RelaySyncBatchResult> {
        let fut = self.sync_community_relay_extended(
            canonical_relay_url,
            since_unix,
            sign_nip42,
            cancel_rx,
            trace_id,
        );
        Box::pin(async move {
            let ext = fut.await?;
            Ok(RelaySyncBatchResult {
                events: ext.events,
                revoked_or_closed: ext.revoked_or_closed,
            })
        })
    }

    fn sync_community_relay_extended<'a>(
        &'a self,
        canonical_relay_url: &'a str,
        since_unix: Option<i64>,
        sign_nip42: Nip42SignerFn,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, CommunityRelaySyncOutcome> {
        Box::pin(async move {
            race_with_cancel(cancel_rx, trace_id, async {
                let authed_pk_slot: std::sync::Arc<std::sync::Mutex<Option<String>>> =
                    std::sync::Arc::new(std::sync::Mutex::new(None));
                let authed_pk_capture = std::sync::Arc::clone(&authed_pk_slot);
                let mut client = CommunityRelayClient::connect_and_authenticate_with_signer(
                    canonical_relay_url,
                    move |conn, decl, chal| {
                        let ev = sign_nip42(conn, decl, chal)?;
                        if let Ok(mut guard) = authed_pk_capture.lock() {
                            *guard = Some(ev.pubkey.clone());
                        }
                        Ok(ev)
                    },
                    LIVE_WS_SYNC_TIMEOUT,
                    trace_id,
                )
                .await?;
                let authed_pk = authed_pk_slot.lock().ok().and_then(|g| g.clone());
                let res = fetch_community_relay_with_classroom_eose(
                    &mut client,
                    since_unix,
                    authed_pk.as_deref(),
                    LIVE_WS_SYNC_TIMEOUT,
                    trace_id,
                )
                .await;
                client.close().await;
                match res {
                    Ok((events, classroom_full_eose_complete)) => Ok(CommunityRelaySyncOutcome {
                        events,
                        revoked_or_closed: false,
                        classroom_full_eose_complete,
                        verified_relay_time_unix: None,
                    }),
                    Err(err)
                        if matches!(
                            err.code,
                            ErrorCode::RelayChannelAclDenied | ErrorCode::RelayMembershipDenied
                        ) =>
                    {
                        Ok(CommunityRelaySyncOutcome {
                            events: Vec::new(),
                            revoked_or_closed: true,
                            classroom_full_eose_complete: false,
                            verified_relay_time_unix: None,
                        })
                    }
                    Err(err) => Err(err),
                }
            })
            .await
        })
    }

    fn publish_community_event<'a>(
        &'a self,
        canonical_relay_url: &'a str,
        event: &'a NostrEventEnvelope,
        sign_nip42: Nip42SignerFn,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, RelayPublishResult> {
        Box::pin(async move {
            race_with_cancel(cancel_rx, trace_id, async {
                let mut client = CommunityRelayClient::connect_and_authenticate_with_signer(
                    canonical_relay_url,
                    move |conn, decl, chal| sign_nip42(conn, decl, chal),
                    LIVE_WS_PUBLISH_TIMEOUT,
                    trace_id,
                )
                .await?;
                let res = client
                    .publish_local_event(event, LIVE_WS_PUBLISH_TIMEOUT, trace_id)
                    .await;
                client.close().await;
                match res {
                    Ok((accepted, message)) => {
                        // #7B: Only true membership revocation (`RELAY_MEMBERSHIP_DENIED`) latches
                        // `revoked_or_closed`. Per-event channel ACL rejections (`RELAY_CHANNEL_ACL_DENIED`)
                        // drop ONLY that single outbox entry without wiping caches!
                        let revoked = !accepted
                            && message.contains(ErrorCode::RelayMembershipDenied.as_str());
                        Ok(RelayPublishResult {
                            accepted,
                            message,
                            revoked_or_closed: revoked,
                        })
                    }
                    Err(err) => Err(err),
                }
            })
            .await
        })
    }

    fn sync_public_relay<'a>(
        &'a self,
        public_relay_url: &'a str,
        since_unix: Option<i64>,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
        Box::pin(async move {
            race_with_cancel(cancel_rx, trace_id, async {
                let mut client = PublicInternationalRelayClient::connect(
                    public_relay_url,
                    LIVE_WS_SYNC_TIMEOUT,
                    trace_id,
                )
                .await?;
                let res = fetch_public_relay_two_stage(
                    &mut client,
                    since_unix,
                    LIVE_WS_SYNC_TIMEOUT,
                    LIVE_WS_META_SYNC_TIMEOUT,
                    trace_id,
                )
                .await;
                client.close().await;
                res
            })
            .await
        })
    }

    fn publish_public_event<'a>(
        &'a self,
        public_relay_url: &'a str,
        event: &'a NostrEventEnvelope,
        known_private_origins: &'a [String],
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, (bool, String)> {
        Box::pin(async move {
            race_with_cancel(cancel_rx, trace_id, async {
                let refs: Vec<&str> = known_private_origins.iter().map(String::as_str).collect();
                let mut client = PublicInternationalRelayClient::connect(
                    public_relay_url,
                    LIVE_WS_PUBLISH_TIMEOUT,
                    trace_id,
                )
                .await?;
                let res = client
                    .publish_public_event(
                        event,
                        core_types::RelayScope::PublicInternational,
                        &refs,
                        LIVE_WS_PUBLISH_TIMEOUT,
                        trace_id,
                    )
                    .await;
                client.close().await;
                res
            })
            .await
        })
    }

    fn upload_blossom<'a>(
        &'a self,
        blossom_origin: &'a str,
        storage_class: MediaClass,
        mime: &'a str,
        stripped_bytes: &'a [u8],
        expected_sha256: &'a str,
        x_nostr_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, BlossomUploadWireResult> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.upload_blossom_bytes(
                    blossom_origin,
                    storage_class,
                    mime,
                    stripped_bytes,
                    expected_sha256,
                    x_nostr_auth_json,
                    trace_id,
                ),
            )
            .await
        })
    }

    fn fetch_blossom<'a>(
        &'a self,
        blossom_origin: &'a str,
        sha256: &'a str,
        storage_class: MediaClass,
        x_nostr_auth_json: Option<&'a str>,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, BlossomFetchWireResult> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.fetch_blossom_bytes(
                    blossom_origin,
                    sha256,
                    storage_class,
                    x_nostr_auth_json,
                    trace_id,
                ),
            )
            .await
        })
    }

    fn upload_public_blossom<'a>(
        &'a self,
        blossom_origin: &'a str,
        mime: &'a str,
        stripped_bytes: &'a [u8],
        expected_sha256: &'a str,
        authorization_header: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, PublicBlossomUploadWireResult> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.upload_public_blossom_bytes(
                    blossom_origin,
                    mime,
                    stripped_bytes,
                    expected_sha256,
                    authorization_header,
                    trace_id,
                ),
            )
            .await
        })
    }

    fn fetch_external_avatar_image<'a>(
        &'a self,
        url: &'a str,
        blocked_hosts: &'a [String],
        timeout_secs: u64,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, ExternalAvatarFetchResult> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.fetch_external_avatar_image_bytes_excluding_hosts(
                    url,
                    blocked_hosts,
                    timeout_secs,
                    trace_id,
                ),
            )
            .await
        })
    }

    fn fetch_map_merchants<'a>(
        &'a self,
        relay_wss_url: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, MapMerchantsWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https
                    .fetch_map_merchants(relay_wss_url, nip98_auth_json, trace_id),
            )
            .await
        })
    }

    fn put_community_handle<'a>(
        &'a self,
        relay_wss_url: &'a str,
        slot: &'a str,
        handle: &'a str,
        status: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, HandlePutWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.put_community_handle(
                    relay_wss_url,
                    slot,
                    handle,
                    status,
                    nip98_auth_json,
                    trace_id,
                ),
            )
            .await
        })
    }

    fn put_platform_nip05<'a>(
        &'a self,
        platform_domain: &'a str,
        slot: &'a str,
        handle: &'a str,
        expose_public_nip05: bool,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, PlatformNip05PutWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.put_platform_nip05(
                    platform_domain,
                    slot,
                    handle,
                    expose_public_nip05,
                    nip98_auth_json,
                    trace_id,
                ),
            )
            .await
        })
    }

    fn delete_platform_nip05<'a>(
        &'a self,
        platform_domain: &'a str,
        slot: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, PlatformNip05DeleteWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https
                    .delete_platform_nip05(platform_domain, slot, nip98_auth_json, trace_id),
            )
            .await
        })
    }

    fn fetch_public_btc_fiat_rates<'a>(
        &'a self,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Vec<PublicBtcFiatRateQuote>> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.fetch_public_btc_fiat_rates(trace_id),
            )
            .await
        })
    }

    fn fetch_member_self_profile<'a>(
        &'a self,
        relay_wss_url: &'a str,
        x_nostr_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, MemberSelfProfileWireResult> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https
                    .fetch_member_self_profile(relay_wss_url, x_nostr_auth_json, trace_id),
            )
            .await
        })
    }

    fn fetch_public_profile_kind0<'a>(
        &'a self,
        relay_urls: &'a [String],
        known_private_origins: &'a [String],
        pubkey_hex64: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Option<NostrEventEnvelope>> {
        Box::pin(async move {
            let clean_pk = pubkey_hex64.trim().to_ascii_lowercase();
            if !is_canonical_hex64(&clean_pk) {
                return Err(DomainError::new(
                    ErrorCode::ProfileMetadataInvalid,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("pubkey must be canonical 64-char lowercase hex"));
            }
            let targets =
                build_profile_hydration_relay_list(relay_urls, known_private_origins, trace_id);
            race_with_cancel(cancel_rx, trace_id, async move {
                let mut newest: Option<NostrEventEnvelope> = None;
                for relay_url in targets {
                    let Ok(mut client) = PublicInternationalRelayClient::connect(
                        &relay_url,
                        LIVE_WS_META_SYNC_TIMEOUT,
                        trace_id,
                    )
                    .await
                    else {
                        continue;
                    };
                    let fetched = client
                        .fetch_author_kind0_until_eose(
                            &clean_pk,
                            LIVE_WS_META_SYNC_TIMEOUT,
                            trace_id,
                        )
                        .await;
                    client.close().await;
                    if let Ok(Some(ev)) = fetched {
                        if ev.kind == 0
                            && ev.pubkey == clean_pk
                            && core_custody::verify_nostr_event_signature(&ev, trace_id).is_ok()
                        {
                            let replace = match &newest {
                                None => true,
                                Some(prev) => {
                                    ev.created_at > prev.created_at
                                        || (ev.created_at == prev.created_at && ev.id < prev.id)
                                }
                            };
                            if replace {
                                newest = Some(ev);
                            }
                        }
                    }
                }
                Ok(newest)
            })
            .await
        })
    }

    fn resolve_admin_qr_login<'a>(
        &'a self,
        relay_wss_url: &'a str,
        code: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, AdminQrResolveWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https
                    .resolve_admin_qr_login(relay_wss_url, code, nip98_auth_json, trace_id),
            )
            .await
        })
    }

    fn approve_admin_qr_login<'a>(
        &'a self,
        relay_wss_url: &'a str,
        challenge_id: &'a str,
        sas_code: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, AdminQrApproveWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.approve_admin_qr_login(
                    relay_wss_url,
                    challenge_id,
                    sas_code,
                    nip98_auth_json,
                    trace_id,
                ),
            )
            .await
        })
    }

    fn submit_merchant_claim<'a>(
        &'a self,
        relay_wss_url: &'a str,
        request_json: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, MerchantClaimSubmitWireOutcome> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.submit_merchant_claim(
                    relay_wss_url,
                    request_json,
                    nip98_auth_json,
                    trace_id,
                ),
            )
            .await
        })
    }

    fn fetch_my_merchant_claim<'a>(
        &'a self,
        relay_wss_url: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, MerchantClaimMeWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https
                    .fetch_my_merchant_claim(relay_wss_url, nip98_auth_json, trace_id),
            )
            .await
        })
    }

    fn withdraw_my_merchant_claim<'a>(
        &'a self,
        relay_wss_url: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, MerchantClaimWithdrawWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https
                    .withdraw_my_merchant_claim(relay_wss_url, nip98_auth_json, trace_id),
            )
            .await
        })
    }

    fn fetch_pending_admin_sign_requests<'a>(
        &'a self,
        relay_wss_url: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, PendingAdminSignRequestsWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.fetch_pending_admin_sign_requests(
                    relay_wss_url,
                    nip98_auth_json,
                    trace_id,
                ),
            )
            .await
        })
    }

    fn complete_admin_sign_request<'a>(
        &'a self,
        relay_wss_url: &'a str,
        req_id: &'a str,
        signed_event_json: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, CompleteAdminSignRequestWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.complete_admin_sign_request(
                    relay_wss_url,
                    req_id,
                    signed_event_json,
                    nip98_auth_json,
                    trace_id,
                ),
            )
            .await
        })
    }

    fn submit_townsquare_report_signal<'a>(
        &'a self,
        relay_wss_url: &'a str,
        target_event_id: &'a str,
        category: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, TownsquareReportSignalWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.submit_townsquare_report_signal(
                    relay_wss_url,
                    target_event_id,
                    category,
                    nip98_auth_json,
                    trace_id,
                ),
            )
            .await
        })
    }

    fn fetch_pending_governance_sign_requests<'a>(
        &'a self,
        relay_wss_url: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, PendingGovernanceSignRequestsWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.fetch_pending_governance_sign_requests(
                    relay_wss_url,
                    nip98_auth_json,
                    trace_id,
                ),
            )
            .await
        })
    }

    fn complete_governance_sign_request<'a>(
        &'a self,
        relay_wss_url: &'a str,
        req_id: &'a str,
        signed_event_json: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, CompleteGovernanceSignRequestWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.complete_governance_sign_request(
                    relay_wss_url,
                    req_id,
                    signed_event_json,
                    nip98_auth_json,
                    trace_id,
                ),
            )
            .await
        })
    }

    fn fetch_public_follow_list_kind3<'a>(
        &'a self,
        relay_urls: &'a [String],
        known_private_origins: &'a [String],
        pubkey_hex64: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Option<NostrEventEnvelope>> {
        Box::pin(async move {
            let clean_pk = pubkey_hex64.trim().to_ascii_lowercase();
            if !is_canonical_hex64(&clean_pk) {
                return Err(DomainError::new(
                    ErrorCode::ProfileMetadataInvalid,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("pubkey must be canonical 64-char lowercase hex"));
            }
            let targets =
                build_profile_hydration_relay_list(relay_urls, known_private_origins, trace_id);
            race_with_cancel(cancel_rx, trace_id, async move {
                let mut newest: Option<NostrEventEnvelope> = None;
                for relay_url in targets {
                    let Ok(mut client) = PublicInternationalRelayClient::connect(
                        &relay_url,
                        LIVE_WS_META_SYNC_TIMEOUT,
                        trace_id,
                    )
                    .await
                    else {
                        continue;
                    };
                    let filter = serde_json::json!({
                        "authors": [clean_pk],
                        "kinds": [3],
                        "limit": 1,
                    });
                    let fetched = client
                        .fetch_events_until_eose(
                            "sub-k3-hydrate",
                            filter,
                            LIVE_WS_META_SYNC_TIMEOUT,
                            trace_id,
                        )
                        .await;
                    client.close().await;
                    if let Ok(events) = fetched {
                        for ev in events {
                            if ev.kind == 3
                                && ev.pubkey == clean_pk
                                && !ev.has_nip70_protected_tag()
                                && core_custody::verify_nostr_event_signature(&ev, trace_id).is_ok()
                            {
                                let replace = match &newest {
                                    None => true,
                                    Some(prev) => {
                                        ev.created_at > prev.created_at
                                            || (ev.created_at == prev.created_at && ev.id < prev.id)
                                    }
                                };
                                if replace {
                                    newest = Some(ev);
                                }
                            }
                        }
                    }
                }
                Ok(newest)
            })
            .await
        })
    }

    fn fetch_public_following_notes<'a>(
        &'a self,
        public_relay_url: &'a str,
        followed_authors: &'a [String],
        since_unix: Option<i64>,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
        Box::pin(async move {
            race_with_cancel(cancel_rx, trace_id, async {
                let mut client = PublicInternationalRelayClient::connect(
                    public_relay_url,
                    LIVE_WS_SYNC_TIMEOUT,
                    trace_id,
                )
                .await?;
                let res = fetch_public_following_two_stage(
                    &mut client,
                    followed_authors,
                    since_unix,
                    LIVE_WS_SYNC_TIMEOUT,
                    LIVE_WS_META_SYNC_TIMEOUT,
                    trace_id,
                )
                .await;
                client.close().await;
                res
            })
            .await
        })
    }

    fn fetch_public_trending_48h_batch<'a>(
        &'a self,
        relay_urls: &'a [String],
        since_unix: i64,
        candidate_note_ids: &'a [String],
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, PublicTrendingWireBatch> {
        Box::pin(async move {
            race_with_cancel(cancel_rx, trace_id, async move {
                // `since_unix` is `now_unix - 48h` (`172_800 s`), so `since_unix + 48h` reconstructs
                // authoritative `now_unix` for pre-sort future-note dropping (`SEC-FB-07`).
                let inferred_now_unix = since_unix.saturating_add(PUBLIC_TRENDING_WINDOW_SECS);
                let batch = execute_trending_48h_two_pass(
                    relay_urls,
                    since_unix,
                    inferred_now_unix,
                    candidate_note_ids,
                    PUBLIC_TRENDING_OVERALL_TIMEOUT,
                    trace_id,
                    |url, deadline, tid| async move {
                        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                        if rem.is_zero() {
                            return Err(DomainError::new(
                                ErrorCode::RelayUnreachable,
                                MODULE_BOUNDARY,
                                &tid,
                            ));
                        }
                        let client =
                            PublicInternationalRelayClient::connect(&url, rem, &tid).await?;
                        Ok(Box::new(client) as Box<dyn TrendingRelayPeer>)
                    },
                )
                .await;
                Ok(batch)
            })
            .await
        })
    }

    fn search_public_profiles_nip50<'a>(
        &'a self,
        search_relay_urls: &'a [String],
        query: &'a str,
        limit: usize,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
        Box::pin(async move {
            let capped_limit = limit.clamp(1, NIP50_SEARCH_MAX_RESULTS);
            race_with_cancel(cancel_rx, trace_id, async move {
                let mut found: Vec<NostrEventEnvelope> = Vec::new();
                for relay_url in search_relay_urls {
                    let Ok(mut client) = PublicInternationalRelayClient::connect(
                        relay_url,
                        LIVE_WS_META_SYNC_TIMEOUT,
                        trace_id,
                    )
                    .await
                    else {
                        continue;
                    };
                    let filter = serde_json::json!({
                        "kinds": [0],
                        "search": query,
                        "limit": capped_limit,
                    });
                    let fetched = client
                        .fetch_events_until_eose(
                            "sub-nip50-search",
                            filter,
                            LIVE_WS_META_SYNC_TIMEOUT,
                            trace_id,
                        )
                        .await;
                    client.close().await;
                    if let Ok(events) = fetched {
                        for ev in events {
                            if ev.kind == 0
                                && !ev.has_nip70_protected_tag()
                                && is_canonical_hex64(&ev.pubkey)
                            {
                                found.push(ev);
                            }
                        }
                    }
                }
                Ok(found)
            })
            .await
        })
    }

    fn issue_physical_qr_invite<'a>(
        &'a self,
        relay_wss_url: &'a str,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, PhysicalQrInviteWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https
                    .issue_physical_qr_invite(relay_wss_url, nip98_auth_json, trace_id),
            )
            .await
        })
    }

    fn issue_admin_remote_invite<'a>(
        &'a self,
        relay_wss_url: &'a str,
        target_role_db_str: &'a str,
        ttl_seconds: u64,
        max_uses: u32,
        nip98_auth_json: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, AdminRemoteInviteWireResponse> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.issue_admin_remote_invite(
                    relay_wss_url,
                    target_role_db_str,
                    ttl_seconds,
                    max_uses,
                    nip98_auth_json,
                    trace_id,
                ),
            )
            .await
        })
    }

    fn fetch_app_update_manifest<'a>(
        &'a self,
        platform_domain: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, AppUpdateManifestWire> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https
                    .fetch_app_update_manifest(platform_domain, trace_id),
            )
            .await
        })
    }

    fn fetch_btc_usd_rate_history<'a>(
        &'a self,
        timeframe: &'a str,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, Vec<HistoricalBtcUsdPoint>> {
        Box::pin(async move {
            race_with_cancel(
                cancel_rx,
                trace_id,
                self.https.fetch_btc_usd_rate_history(timeframe, trace_id),
            )
            .await
        })
    }

    fn fetch_townsquare_engagement_batch<'a>(
        &'a self,
        scope: RelayScope,
        relay_urls: &'a [String],
        known_private_origins: &'a [String],
        event_ids: &'a [String],
        quoted_event_ids: &'a [String],
        sign_nip42: Option<Nip42SignerFn>,
        cancel_rx: tokio::sync::watch::Receiver<u64>,
        trace_id: &'a str,
    ) -> TransportFuture<'a, TownsquareEngagementWireBatch> {
        Box::pin(async move {
            race_with_cancel(cancel_rx, trace_id, async move {
                match scope {
                    RelayScope::PublicInternational => {
                        let priv_hosts: Vec<String> = known_private_origins
                            .iter()
                            .filter_map(|o| {
                                adapter_relay_sync::extract_canonical_wss_host_port(o, trace_id)
                                    .ok()
                                    .map(|(h, _)| h)
                            })
                            .collect();
                        let clean_relays: Vec<String> = relay_urls
                            .iter()
                            .filter(|u| {
                                adapter_relay_sync::validate_public_wss_url(u, trace_id)
                                    .ok()
                                    .is_some_and(|_| {
                                        adapter_relay_sync::extract_canonical_wss_host_port(
                                            u, trace_id,
                                        )
                                        .ok()
                                        .is_some_and(|(h, _)| !priv_hosts.contains(&h))
                                    })
                            })
                            .take(TOWNSQUARE_ENGAGEMENT_MAX_RELAYS)
                            .cloned()
                            .collect();
                        let batch = execute_public_engagement_and_quotes_batch(
                            &clean_relays,
                            event_ids,
                            quoted_event_ids,
                            TOWNSQUARE_ENGAGEMENT_OVERALL_TIMEOUT,
                            trace_id,
                            |url, deadline, tid| async move {
                                let rem = deadline
                                    .saturating_duration_since(tokio::time::Instant::now());
                                if rem.is_zero() {
                                    return Err(DomainError::new(
                                        ErrorCode::RelayUnreachable,
                                        MODULE_BOUNDARY,
                                        &tid,
                                    ));
                                }
                                let client =
                                    PublicInternationalRelayClient::connect(&url, rem, &tid)
                                        .await?;
                                Ok(Box::new(client) as Box<dyn TrendingRelayPeer>)
                            },
                        )
                        .await;
                        Ok(batch)
                    }
                    RelayScope::LocalCommunity => {
                        let Some(relay_url) = relay_urls.first() else {
                            return Ok(TownsquareEngagementWireBatch::default());
                        };
                        let Some(signer) = sign_nip42 else {
                            return Err(DomainError::new(
                                ErrorCode::RelayAuthChallengeFailed,
                                MODULE_BOUNDARY,
                                trace_id,
                            ));
                        };
                        let overall_deadline =
                            tokio::time::Instant::now() + TOWNSQUARE_ENGAGEMENT_OVERALL_TIMEOUT;
                        let mut batch = TownsquareEngagementWireBatch::default();
                        let mut client = CommunityRelayClient::connect_and_authenticate_with_signer(
                            relay_url,
                            signer,
                            TOWNSQUARE_ENGAGEMENT_OVERALL_TIMEOUT,
                            trace_id,
                        )
                        .await?;
                        if !event_ids.is_empty()
                            && tokio::time::Instant::now() < overall_deadline
                        {
                            let filter = serde_json::json!({
                                "kinds": [1, 6, 7, 9735],
                                "#e": event_ids,
                                "limit": adapter_relay_sync::MAX_REQ_LIMIT,
                            });
                            let rem = overall_deadline
                                .saturating_duration_since(tokio::time::Instant::now());
                            if let Ok(evs) = client
                                .fetch_events_until_eose("sub-loc-eng-e", filter, rem, trace_id)
                                .await
                            {
                                for ev in evs
                                    .into_iter()
                                    .take(TOWNSQUARE_ENGAGEMENT_MAX_EVENTS)
                                {
                                    batch.engagement_events.push(ev);
                                }
                            }
                        }
                        if !quoted_event_ids.is_empty()
                            && tokio::time::Instant::now() < overall_deadline
                        {
                            let filter = serde_json::json!({
                                "kinds": [1],
                                "ids": quoted_event_ids,
                                "limit": TOWNSQUARE_ENGAGEMENT_MAX_QUOTED_IDS,
                            });
                            let rem = overall_deadline
                                .saturating_duration_since(tokio::time::Instant::now());
                            if let Ok(evs) = client
                                .fetch_events_until_eose("sub-loc-eng-q", filter, rem, trace_id)
                                .await
                            {
                                batch.quoted_notes = evs;
                            }
                        }
                        let mut authors: Vec<String> = Vec::new();
                        for q in &batch.quoted_notes {
                            if !authors.contains(&q.pubkey)
                                && authors.len() < TOWNSQUARE_ENGAGEMENT_MAX_QUOTED_IDS
                            {
                                authors.push(q.pubkey.clone());
                            }
                        }
                        if !authors.is_empty() && tokio::time::Instant::now() < overall_deadline {
                            let filter = serde_json::json!({
                                "kinds": [0],
                                "authors": authors,
                                "limit": authors.len(),
                            });
                            let rem = overall_deadline
                                .saturating_duration_since(tokio::time::Instant::now());
                            if let Ok(evs) = client
                                .fetch_events_until_eose("sub-loc-eng-k0", filter, rem, trace_id)
                                .await
                            {
                                batch.quoted_author_profiles = evs;
                            }
                        }
                        client.close().await;
                        Ok(batch)
                    }
                }
            })
            .await
        })
    }
}

// =========================================================================
// Tier-1 Staging & Partitioned Media Cache File Security (`SEC-M22-04`, `SEC-M22-SPEC-03`)
// =========================================================================

fn has_parent_dir_traversal(raw: &str) -> bool {
    if Path::new(raw)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return true;
    }
    raw.split(['/', '\\']).any(|seg| seg == "..")
}

fn has_forbidden_root_prefix(raw: &str) -> bool {
    let slash_norm = raw.replace('\\', "/");
    let stripped = slash_norm
        .strip_prefix("//?/")
        .or_else(|| slash_norm.strip_prefix("//./"))
        .unwrap_or(&slash_norm);
    let lower = stripped.to_ascii_lowercase();
    FORBIDDEN_ROOT_PREFIXES.iter().any(|&prefix| {
        lower == prefix
            || lower
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn normalize_canonical_dir_for_eq(p: &Path) -> String {
    let raw = p.to_string_lossy();
    #[cfg(windows)]
    {
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        stripped
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        let trimmed = raw.trim_end_matches('/');
        if trimmed.is_empty() && raw.starts_with('/') {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    }
}

fn strip_windows_verbatim_prefix(p: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = p.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                if !stripped.starts_with("UNC\\") && stripped.len() < 240 {
                    return PathBuf::from(stripped);
                }
            }
        }
    }
    p
}

#[cfg(unix)]
fn set_unix_dir_mode_0700(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn set_unix_dir_mode_0700(_path: &Path) {}

#[cfg(unix)]
fn set_unix_file_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_unix_file_mode_0600(_path: &Path) {}

fn assert_dir_not_symlink(dir: &Path, err_code: ErrorCode, trace_id: &str) -> Result<(), DomainError> {
    let meta = std::fs::symlink_metadata(dir).map_err(|_| {
        DomainError::new(err_code, MODULE_BOUNDARY, trace_id)
            .with_detail("required storage directory does not exist or cannot be stat'd")
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(DomainError::new(err_code, MODULE_BOUNDARY, trace_id)
            .with_detail("storage directory must be a non-symlink directory"));
    }
    Ok(())
}

/// RAII cleanup guard unconditionally unlinking a validated staged upload file on BOTH `Ok` and `Err`
/// (`SEC-M22-04`, `NEG-M22-04`).
pub struct StagingFileCleanupGuard {
    path: Option<PathBuf>,
}

impl StagingFileCleanupGuard {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

impl Drop for StagingFileCleanupGuard {
    #[allow(clippy::disallowed_methods)]
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Dedicated Tier-1 staging path validator (`SEC-M22-04`, `NEG-M22-04`):
/// - Rejects empty, NUL/control/BiDi, `..`, forbidden shared prefixes, symlinks on `<root>`,
///   `<root>/media_staging`, OR the target file itself, and nested subpaths.
/// - NEVER echoes any filesystem path in `DomainError.safe_detail`.
pub fn validate_staged_file_path(
    storage_root_dir: &Path,
    staged_file_path: &str,
    trace_id: &str,
) -> Result<PathBuf, DomainError> {
    if staged_file_path.is_empty()
        || staged_file_path != staged_file_path.trim()
        || has_forbidden_control_or_bidi(staged_file_path, false)
        || has_parent_dir_traversal(staged_file_path)
        || has_forbidden_root_prefix(staged_file_path)
    {
        return Err(
            DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("staged media file path failed path hygiene checks"),
        );
    }

    assert_dir_not_symlink(storage_root_dir, ErrorCode::BlossomSsrfBlocked, trace_id)?;
    let canon_root = std::fs::canonicalize(storage_root_dir).map_err(|_| {
        DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
            .with_detail("failed to canonicalize storage root directory")
    })?;
    if has_forbidden_root_prefix(&canon_root.to_string_lossy()) {
        return Err(
            DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("storage root resolves inside forbidden shared directory"),
        );
    }

    let staging_dir = canon_root.join(MEDIA_STAGING_DIR_NAME);
    assert_dir_not_symlink(&staging_dir, ErrorCode::BlossomSsrfBlocked, trace_id)?;
    set_unix_dir_mode_0700(&staging_dir);
    let canon_staging = std::fs::canonicalize(&staging_dir).map_err(|_| {
        DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
            .with_detail("failed to canonicalize media_staging directory")
    })?;

    let raw_path = Path::new(staged_file_path);
    let Some(file_name_os) = raw_path.file_name() else {
        return Err(
            DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("staged media path missing flat filename"),
        );
    };
    let Some(file_name) = file_name_os.to_str() else {
        return Err(
            DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("staged media filename must be valid UTF-8"),
        );
    };
    if file_name.is_empty()
        || file_name.len() > MAX_STAGED_FILENAME_LEN
        || file_name == "."
        || file_name == ".."
        || file_name.contains('/')
        || file_name.contains('\\')
        || !file_name.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return Err(
            DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("staged media filename failed flat printable-ASCII check"),
        );
    }

    let Some(parent) = raw_path.parent() else {
        return Err(
            DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("staged media path missing parent directory"),
        );
    };
    assert_dir_not_symlink(parent, ErrorCode::BlossomSsrfBlocked, trace_id)?;
    let canon_parent = std::fs::canonicalize(parent).map_err(|_| {
        DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
            .with_detail("failed to canonicalize staged file parent directory")
    })?;
    if normalize_canonical_dir_for_eq(&canon_parent) != normalize_canonical_dir_for_eq(&canon_staging)
    {
        return Err(
            DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("staged media file must reside directly inside media_staging"),
        );
    }

    let candidate = canon_staging.join(file_name);
    let file_meta = std::fs::symlink_metadata(&candidate).map_err(|_| {
        DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
            .with_detail("staged media file does not exist")
    })?;
    if file_meta.file_type().is_symlink() || !file_meta.file_type().is_file() {
        return Err(
            DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                .with_detail("staged media target must be a regular non-symlink file"),
        );
    }

    Ok(strip_windows_verbatim_prefix(candidate))
}

/// Reads a validated staged upload file using strict `file.take(MEDIA_IMAGE_MAX_BYTES + 1)` bound (`SEC-M22-04`).
#[allow(clippy::disallowed_methods)]
pub fn read_bounded_staged_file(path: &Path, trace_id: &str) -> Result<Vec<u8>, DomainError> {
    let file = std::fs::File::open(path).map_err(|_| {
        DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
            .with_detail("failed opening validated staged media file")
    })?;
    let mut limited = file.take(MEDIA_IMAGE_MAX_BYTES + 1);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf).map_err(|_| {
        DomainError::new(ErrorCode::BlossomExifStripFailed, MODULE_BOUNDARY, trace_id)
            .with_detail("failed reading staged media file")
    })?;
    if buf.is_empty() || (buf.len() as u64) > MEDIA_IMAGE_MAX_BYTES {
        return Err(
            DomainError::new(ErrorCode::BlossomQuotaExceeded, MODULE_BOUNDARY, trace_id)
                .with_detail("staged media file empty or exceeded 5 MiB limit"),
        );
    }
    Ok(buf)
}

fn ensure_non_symlink_subdir(parent: &Path, child: &str, trace_id: &str) -> Result<PathBuf, DomainError> {
    assert_dir_not_symlink(parent, ErrorCode::BlossomSsrfBlocked, trace_id)?;
    let target = parent.join(child);
    match std::fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(DomainError::new(
                    ErrorCode::BlossomSsrfBlocked,
                    MODULE_BOUNDARY,
                    trace_id,
                )
                .with_detail("media cache subdirectory is a symlink or non-directory"));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            std::fs::create_dir(&target).map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed creating media cache subdirectory")
            })?;
        }
        Err(_) => {
            return Err(DomainError::new(
                ErrorCode::KeystoreUnavailable,
                MODULE_BOUNDARY,
                trace_id,
            )
            .with_detail("failed inspecting media cache subdirectory"));
        }
    }
    set_unix_dir_mode_0700(&target);
    Ok(target)
}

/// Unconditionally purges `<root>/media_staging/` and `<root>/media_cache/b1/` without following symlinks
/// (`SEC-M22-SPEC-03`: invoked on cold startup, `LockAndWipeSession`, community switch, and `CLOSED` revocation).
#[allow(clippy::disallowed_methods)]
pub fn purge_private_media_b1_and_staging(storage_root_dir: &Path) {
    let Ok(root_meta) = std::fs::symlink_metadata(storage_root_dir) else {
        return;
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return;
    }

    // 1. Sweep `<root>/media_staging/`
    purge_regular_files_in_dir(&storage_root_dir.join(MEDIA_STAGING_DIR_NAME));

    // 2. Sweep `<root>/media_cache/b1/` (strictly leaving `media_cache/a/` intact on switch/lock)
    let cache_root = storage_root_dir.join(MEDIA_CACHE_DIR_NAME);
    if let Ok(cache_meta) = std::fs::symlink_metadata(&cache_root) {
        if !cache_meta.file_type().is_symlink() && cache_meta.file_type().is_dir() {
            purge_regular_files_in_dir(&cache_root.join(MEDIA_CACHE_B1_SUBDIR));
        }
    }
}

/// Subdirectories directly beneath canonicalized `storage_root_dir` wiped recursively on
/// double-confirmed, Spend-PIN-verified `ResetDeviceToOnboarding` (`HIGH-04`).
pub const DEVICE_RESET_WIPE_SUBDIRS: &[&str] = &[
    "spark",
    MEDIA_CACHE_DIR_NAME,
    "map_tiles",
    MEDIA_STAGING_DIR_NAME,
];

const MAX_RESET_WIPE_DEPTH: usize = 16;

/// Recursively wipes `<root>/spark/`, `<root>/media_cache/` (including both `a/` & `b1/`),
/// `<root>/map_tiles/`, and `<root>/media_staging/` strictly verified inside `storage_root_dir`
/// with ZERO symlink traversal (`HIGH-04`).
#[allow(clippy::disallowed_methods)]
pub fn purge_device_reset_disk_subdirs(storage_root_dir: &Path) {
    let Ok(root_meta) = std::fs::symlink_metadata(storage_root_dir) else {
        return;
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return;
    }
    let Ok(canon_root) = std::fs::canonicalize(storage_root_dir) else {
        return;
    };
    let canon_root_norm = normalize_canonical_dir_for_eq(&canon_root);

    for subdir in DEVICE_RESET_WIPE_SUBDIRS {
        let target = canon_root.join(subdir);
        remove_dir_tree_no_symlink_follow(&canon_root_norm, &target, 0);
    }
}

#[allow(clippy::disallowed_methods)]
fn remove_dir_tree_no_symlink_follow(canon_root_norm: &str, path: &Path, depth: usize) {
    if depth > MAX_RESET_WIPE_DEPTH {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    // Strictly refuse to follow or traverse any symlink!
    if meta.file_type().is_symlink() {
        return;
    }
    // Confinement check: parent MUST resolve strictly within `canon_root`.
    let Some(parent) = path.parent() else {
        return;
    };
    let Ok(canon_parent) = std::fs::canonicalize(parent) else {
        return;
    };
    let parent_norm = normalize_canonical_dir_for_eq(&canon_parent);
    let inside_root = parent_norm == canon_root_norm
        || parent_norm
            .strip_prefix(canon_root_norm)
            .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('\\'));
    if !inside_root {
        return;
    }

    if meta.file_type().is_file() {
        let _ = std::fs::remove_file(path);
        return;
    }
    if meta.file_type().is_dir() {
        if let Ok(rd) = std::fs::read_dir(path) {
            for entry in rd.flatten() {
                remove_dir_tree_no_symlink_follow(canon_root_norm, &entry.path(), depth + 1);
            }
        }
        let _ = std::fs::remove_dir(path);
    }
}

#[allow(clippy::disallowed_methods)]
fn purge_regular_files_in_dir(dir: &Path) {
    let Ok(dir_meta) = std::fs::symlink_metadata(dir) else {
        return;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return;
    }
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let p = entry.path();
        if let Ok(m) = std::fs::symlink_metadata(&p) {
            if !m.file_type().is_symlink() && m.file_type().is_file() {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

/// Creates and validates an isolated `0700` symlink-free Spark SDK state directory at
/// `<storage_root_dir>/spark/{mainnet|regtest}/{personal|shop}` (`ADR-0006` §18.2 #2).
pub fn prepare_isolated_spark_slot_dir(
    storage_root_dir: &Path,
    network_dir: &str,
    slot_dir: &str,
    trace_id: &str,
) -> Result<PathBuf, DomainError> {
    if !matches!(network_dir, "mainnet" | "regtest")
        || !matches!(slot_dir, "personal" | "shop")
    {
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("invalid Spark isolated network or slot directory segment"),
        );
    }
    let spark_root = ensure_non_symlink_subdir(storage_root_dir, "spark", trace_id)?;
    let net_dir = ensure_non_symlink_subdir(&spark_root, network_dir, trace_id)?;
    let slot_path = ensure_non_symlink_subdir(&net_dir, slot_dir, trace_id)?;
    Ok(strip_windows_verbatim_prefix(slot_path))
}

/// Atomically writes verified Blossom image bytes (`0600`) into `<root>/media_cache/{b1|a}/{sha256}`
/// and enforces the global LRU cap (`<= 64 MiB` AND `<= 64` files across `b1` + `a`, `SEC-M22-SPEC-03`).
#[allow(clippy::disallowed_methods)]
pub fn write_cached_media_atomic(
    storage_root_dir: &Path,
    storage_class: MediaClass,
    sha256: &str,
    bytes: &[u8],
    trace_id: &str,
) -> Result<PathBuf, DomainError> {
    if !is_canonical_hex64(sha256) {
        return Err(
            DomainError::new(ErrorCode::BlossomHashMismatch, MODULE_BOUNDARY, trace_id)
                .with_detail("cache filename must be canonical 64-char lowercase hex SHA-256"),
        );
    }
    let partition_name = match storage_class {
        MediaClass::ClassB1 => MEDIA_CACHE_B1_SUBDIR,
        MediaClass::ClassA => MEDIA_CACHE_A_SUBDIR,
        MediaClass::ClassB2 => {
            return Err(
                DomainError::new(ErrorCode::BlossomMimeRejected, MODULE_BOUNDARY, trace_id)
                    .with_detail("Class B-2 is forbidden in plaintext media cache"),
            );
        }
    };

    let cache_root = ensure_non_symlink_subdir(storage_root_dir, MEDIA_CACHE_DIR_NAME, trace_id)?;
    let part_dir = ensure_non_symlink_subdir(&cache_root, partition_name, trace_id)?;
    let final_path = part_dir.join(sha256);
    if let Ok(meta) = std::fs::symlink_metadata(&final_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(
                DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                    .with_detail("refusing to overwrite symlink in media cache"),
            );
        }
    }

    let tmp_path = part_dir.join(format!("{sha256}.tmp"));
    if let Ok(meta) = std::fs::symlink_metadata(&tmp_path) {
        if meta.file_type().is_symlink() {
            return Err(
                DomainError::new(ErrorCode::BlossomSsrfBlocked, MODULE_BOUNDARY, trace_id)
                    .with_detail("refusing to write through symlink temp file in media cache"),
            );
        }
        let _ = std::fs::remove_file(&tmp_path);
    }

    {
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|_| {
                DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed creating temporary media cache file")
            })?;
        set_unix_file_mode_0600(&tmp_path);
        if f.write_all(bytes).is_err() || f.sync_all().is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(
                DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                    .with_detail("failed writing verified media bytes to cache"),
            );
        }
    }

    #[cfg(windows)]
    if final_path.exists() {
        let _ = std::fs::remove_file(&final_path);
    }

    if std::fs::rename(&tmp_path, &final_path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(
            DomainError::new(ErrorCode::KeystoreUnavailable, MODULE_BOUNDARY, trace_id)
                .with_detail("failed atomically moving verified media file into cache"),
        );
    }
    set_unix_file_mode_0600(&final_path);

    enforce_media_cache_lru_caps(&cache_root, &final_path);

    Ok(strip_windows_verbatim_prefix(final_path))
}

#[allow(clippy::disallowed_methods)]
fn enforce_media_cache_lru_caps(cache_root: &Path, protected_newest: &Path) {
    let mut entries: Vec<(PathBuf, u64, std::time::SystemTime)> = Vec::new();
    let mut total_bytes: u64 = 0;

    for sub in [MEDIA_CACHE_B1_SUBDIR, MEDIA_CACHE_A_SUBDIR] {
        let dir = cache_root.join(sub);
        let Ok(dir_meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for item in rd.flatten() {
            let p = item.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            let size = meta.len();
            let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            total_bytes = total_bytes.saturating_add(size);
            entries.push((p, size, mtime));
        }
    }

    if entries.len() <= MEDIA_CACHE_MAX_FILES && total_bytes <= MEDIA_CACHE_MAX_TOTAL_BYTES {
        return;
    }

    // Oldest modified first; tie-break deterministically by path string.
    entries.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));

    let mut file_count = entries.len();
    for (p, size, _) in entries {
        if file_count <= MEDIA_CACHE_MAX_FILES && total_bytes <= MEDIA_CACHE_MAX_TOTAL_BYTES {
            break;
        }
        if p == protected_newest {
            continue;
        }
        if std::fs::remove_file(&p).is_ok() {
            file_count = file_count.saturating_sub(1);
            total_bytes = total_bytes.saturating_sub(size);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod network_unit_tests {
    use super::*;

    #[test]
    fn build_profile_hydration_relay_list_strips_private_origins_and_appends_purplepages() {
        let configured = vec![
            "wss://relay.damus.io".to_string(),
            "wss://relay.private-hub.org".to_string(),
            "wss://relay.primal.net/".to_string(),
            "ws://insecure.example".to_string(),
        ];
        let private = vec![
            "wss://relay.private-hub.org".to_string(),
            "https://media.private-hub.org".to_string(),
        ];
        let list = build_profile_hydration_relay_list(&configured, &private, "t-hyd-list");
        assert_eq!(
            list,
            vec![
                "wss://relay.damus.io".to_string(),
                "wss://relay.primal.net".to_string(),
                PURPLEPAGES_FALLBACK_RELAY_URL.to_string(),
            ]
        );

        // Deduplicates purplepag.es if already configured
        let with_pp = vec![
            "wss://PURPLEPAG.ES/".to_string(),
            "wss://nos.lol".to_string(),
        ];
        let deduped = build_profile_hydration_relay_list(&with_pp, &private, "t-hyd-dedup");
        assert_eq!(
            deduped,
            vec![
                PURPLEPAGES_FALLBACK_RELAY_URL.to_string(),
                "wss://nos.lol".to_string(),
            ]
        );
    }

    #[test]
    fn fb3_trending_48h_two_pass_chunking_future_drop_cap5_early_stop_and_deadline() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let now_unix: i64 = 1_780_000_000;
        let since_unix: i64 = now_unix - PUBLIC_TRENDING_WINDOW_SECS;

        let mk_hex = |prefix: u8, idx: usize| -> String {
            format!("{prefix:02x}{idx:062x}")
        };
        let mk_note = |idx: usize, created_at: i64| -> NostrEventEnvelope {
            NostrEventEnvelope {
                id: mk_hex(0x10, idx),
                pubkey: mk_hex(0x20, idx % 10),
                created_at,
                kind: 1,
                tags: vec![],
                content: format!("Hello Bitcoin circular economy note #{idx}"),
                sig: "aa".repeat(64),
            }
        };
        let mk_react = |rid: usize, target_id: &str| -> NostrEventEnvelope {
            NostrEventEnvelope {
                id: mk_hex(0x30, rid),
                pubkey: mk_hex(0x40, rid),
                created_at: now_unix - 10,
                kind: 7,
                tags: vec![vec!["e".to_string(), target_id.to_string()]],
                content: "+".to_string(),
                sig: "bb".repeat(64),
            }
        };

        // 1. Future-dated notes (> now + 600) MUST be dropped BEFORE sorting/selection!
        let mut raw_notes = vec![
            mk_note(900, now_unix + 601),   // future -> MUST drop
            mk_note(901, now_unix + 99_999), // far future -> MUST drop
            mk_note(1, now_unix - 500),
            mk_note(2, now_unix + 600), // exact boundary -> allowed
        ];
        for i in 3..=70 {
            raw_notes.push(mk_note(i, now_unix - 1000 + (i as i64)));
        }
        let (selected, ids) =
            select_trending_candidate_note_ids(&raw_notes, &[], since_unix, now_unix);
        assert_eq!(selected.len(), PUBLIC_TRENDING_MAX_NOTES);
        assert_eq!(ids.len(), PUBLIC_TRENDING_MAX_NOTES);
        assert!(!ids.contains(&mk_hex(0x10, 900)));
        assert!(!ids.contains(&mk_hex(0x10, 901)));
        assert_eq!(ids[0], mk_hex(0x10, 2)); // newest valid note first!

        // 2. Chunking into <= 15-ID `#e` slices yields <= 4 chunks for 60 IDs
        let chunks = chunk_trending_note_ids(&ids);
        assert_eq!(chunks.len(), 4);
        assert!(chunks.iter().all(|c| c.len() <= PUBLIC_TRENDING_REACTION_CHUNK_SIZE));

        // 3. Full two-pass execution: 7 relays configured -> caps to <= 5, 1 WS/relay, <= 15-ID chunks,
        //    limit <= 200 per REQ, deduplicates across relays, early-stops at 1_000 reactions!
        struct FakeTrendingPeer {
            relay_idx: usize,
            now_unix: i64,
            notes: Vec<NostrEventEnvelope>,
            delay: Duration,
            req_log: std::sync::Arc<std::sync::Mutex<Vec<(usize, String, serde_json::Value)>>>,
            next_react_seed: usize,
        }
        impl TrendingRelayPeer for FakeTrendingPeer {
            fn fetch_events_until<'a>(
                &'a mut self,
                sub_id: &'a str,
                filter: serde_json::Value,
                _deadline: tokio::time::Instant,
                _trace_id: &'a str,
            ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
                let relay_idx = self.relay_idx;
                let peer_now_unix = self.now_unix;
                let delay = self.delay;
                let sub = sub_id.to_string();
                let filter_clone = filter.clone();
                let notes = self.notes.clone();
                let req_log = std::sync::Arc::clone(&self.req_log);
                let seed_base = self.next_react_seed;
                self.next_react_seed += 200;
                Box::pin(async move {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    req_log
                        .lock()
                        .unwrap()
                        .push((relay_idx, sub.clone(), filter_clone.clone()));
                    if sub == "sub-trend-notes" {
                        return Ok(notes);
                    }
                    if sub.starts_with("sub-trend-r-") {
                        let e_ids = filter_clone["#e"].as_array().unwrap();
                        assert!(
                            e_ids.len() <= PUBLIC_TRENDING_REACTION_CHUNK_SIZE,
                            "chunk exceeded 15 IDs"
                        );
                        assert!(
                            filter_clone["limit"].as_u64().unwrap()
                                <= adapter_relay_sync::MAX_REQ_LIMIT as u64,
                            "REQ limit exceeded 200"
                        );
                        let target = e_ids[0].as_str().unwrap();
                        // Emit 180 unique reactions per chunk (within <= 200 per-REQ cap)
                        let out: Vec<NostrEventEnvelope> = (0..180)
                            .map(|k| NostrEventEnvelope {
                                id: format!("{:02x}{:062x}", 0x50 + (relay_idx as u8), seed_base + k),
                                pubkey: format!("{:02x}{:062x}", 0x60 + (relay_idx as u8), seed_base + k),
                                created_at: peer_now_unix - 5,
                                kind: 7,
                                tags: vec![vec!["e".to_string(), target.to_string()]],
                                content: "+".to_string(),
                                sig: "cc".repeat(64),
                            })
                            .collect();
                        return Ok(out);
                    }
                    Ok(vec![])
                })
            }

            fn close_peer<'a>(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
                Box::pin(async {})
            }
        }

        rt.block_on(async {
            let relays: Vec<String> = (0..7)
                .map(|i| format!("wss://relay{i}.public.example"))
                .collect();
            let connect_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let req_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let batch_notes: Vec<NostrEventEnvelope> =
                (0..60).map(|i| mk_note(i + 10, now_unix - 100 - (i as i64))).collect();

            let cc = std::sync::Arc::clone(&connect_count);
            let rl = std::sync::Arc::clone(&req_log);
            let bn = batch_notes.clone();
            let batch = execute_trending_48h_two_pass(
                &relays,
                since_unix,
                now_unix,
                &[],
                Duration::from_secs(4),
                "t-trend-2pass",
                move |_url, _dl, _tid| {
                    let idx = cc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let relay_notes = if idx == 0 {
                        let mut v = bn.clone();
                        v.push(mk_note(999, now_unix + 5000)); // future note MUST be dropped
                        v
                    } else {
                        vec![]
                    };
                    let peer: Box<dyn TrendingRelayPeer> = Box::new(FakeTrendingPeer {
                        relay_idx: idx,
                        now_unix,
                        notes: relay_notes,
                        delay: Duration::ZERO,
                        req_log: std::sync::Arc::clone(&rl),
                        next_react_seed: 1,
                    });
                    async move { Ok(peer) }
                },
            )
            .await;

            // Strictly capped at <= 5 relays, 1 WS per relay!
            assert_eq!(connect_count.load(std::sync::atomic::Ordering::SeqCst), 5);
            // Future note dropped; exactly 60 valid notes kept
            assert_eq!(batch.notes.len(), 60);
            assert!(!batch.notes.iter().any(|n| n.id == mk_hex(0x10, 999)));
            // Early-stopped at EXACTLY 1_000 unique reactions!
            assert_eq!(batch.reactions.len(), PUBLIC_TRENDING_REACTIONS_LIMIT);

            // 4. Single shared overall_deadline bounds slow relays cleanly (never stalls)
            let started = tokio::time::Instant::now();
            let slow_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let _ = execute_trending_48h_two_pass(
                &relays[..3],
                since_unix,
                now_unix,
                &[mk_hex(0x10, 10)],
                Duration::from_millis(120),
                "t-trend-deadline",
                move |_url, _dl, _tid| {
                    let sl = std::sync::Arc::clone(&slow_log);
                    let peer: Box<dyn TrendingRelayPeer> = Box::new(FakeTrendingPeer {
                        relay_idx: 0,
                        now_unix,
                        notes: vec![mk_react(1, &mk_hex(0x10, 10))],
                        delay: Duration::from_secs(5),
                        req_log: sl,
                        next_react_seed: 1,
                    });
                    async move { Ok(peer) }
                },
            )
            .await;
            assert!(
                started.elapsed() < Duration::from_millis(700),
                "shared overall_deadline MUST bound slow relays cleanly"
            );
        });
    }

    #[test]
    fn sprint_j_sec_sj_06_public_engagement_batch_caps_relays_5_global_1000_and_shared_deadline() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let now_unix = 1_766_966_400i64;
        let mk_hex = |prefix: u8, n: u32| format!("{prefix:02x}{:062x}", n);

        struct FakeEngPeer {
            relay_idx: usize,
            now_unix: i64,
            delay: Duration,
        }
        impl TrendingRelayPeer for FakeEngPeer {
            fn fetch_events_until<'a>(
                &'a mut self,
                sub_id: &'a str,
                _filter: serde_json::Value,
                _deadline: tokio::time::Instant,
                _trace_id: &'a str,
            ) -> TransportFuture<'a, Vec<NostrEventEnvelope>> {
                let idx = self.relay_idx;
                let now = self.now_unix;
                let delay = self.delay;
                let sub = sub_id.to_string();
                Box::pin(async move {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    if sub == "sub-eng-e" {
                        let mut evs = Vec::with_capacity(260);
                        for i in 0..255u32 {
                            let id = format!("{:02x}{:062x}", (idx + 1) as u8, i + 1);
                            evs.push(NostrEventEnvelope {
                                id,
                                pubkey: format!("{:064x}", i + 10),
                                created_at: now - 10,
                                kind: 7,
                                tags: vec![vec!["e".into(), format!("{:064x}", 1)]],
                                content: "+".into(),
                                sig: "0".repeat(128),
                            });
                        }
                        // NIP-70 protected event MUST be dropped on public relays
                        evs.push(NostrEventEnvelope {
                            id: format!("ff{:062x}", idx + 1),
                            pubkey: format!("{:064x}", 99),
                            created_at: now - 10,
                            kind: 7,
                            tags: vec![vec!["-".into()], vec!["e".into(), format!("{:064x}", 1)]],
                            content: "+".into(),
                            sig: "0".repeat(128),
                        });
                        Ok(evs)
                    } else if sub == "sub-eng-q" && idx == 0 {
                        Ok(vec![NostrEventEnvelope {
                            id: format!("{:064x}", 42),
                            pubkey: format!("{:064x}", 77),
                            created_at: now - 20,
                            kind: 1,
                            tags: vec![],
                            content: "Quoted public note".into(),
                            sig: "0".repeat(128),
                        }])
                    } else if sub == "sub-eng-k0" && idx == 0 {
                        Ok(vec![NostrEventEnvelope {
                            id: format!("{:064x}", 88),
                            pubkey: format!("{:064x}", 77),
                            created_at: now - 30,
                            kind: 0,
                            tags: vec![],
                            content: r#"{"display_name":"Gigi"}"#.into(),
                            sig: "0".repeat(128),
                        }])
                    } else {
                        Ok(Vec::new())
                    }
                })
            }

            fn close_peer<'a>(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
                Box::pin(async {})
            }
        }

        rt.block_on(async move {
            let relays: Vec<String> = (0..7)
                .map(|i| format!("wss://relay-{i}.public-test.org"))
                .collect();
            let connects = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let cc = std::sync::Arc::clone(&connects);
            let batch = execute_public_engagement_and_quotes_batch(
                &relays,
                &[mk_hex(0, 1)],
                &[mk_hex(0, 42)],
                Duration::from_secs(4),
                "t-sj06-net",
                move |_url, _dl, _tid| {
                    let idx = cc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let peer: Box<dyn TrendingRelayPeer> = Box::new(FakeEngPeer {
                        relay_idx: idx,
                        now_unix,
                        delay: Duration::ZERO,
                    });
                    async move { Ok(peer) }
                },
            )
            .await;

            assert_eq!(connects.load(std::sync::atomic::Ordering::SeqCst), 5);
            assert_eq!(batch.engagement_events.len(), TOWNSQUARE_ENGAGEMENT_MAX_EVENTS);
            assert!(batch
                .engagement_events
                .iter()
                .all(|e| !e.has_nip70_protected_tag()));
            assert_eq!(batch.quoted_notes.len(), 1);
            assert_eq!(batch.quoted_author_profiles.len(), 1);

            // QA-SJ-03: Shared deadline (`TOWNSQUARE_ENGAGEMENT_OVERALL_TIMEOUT == 8s`) aborts
            // stalled `FakeEngPeer.delay > 8s` relays cleanly without dialing remaining relays!
            assert_eq!(TOWNSQUARE_ENGAGEMENT_OVERALL_TIMEOUT, Duration::from_secs(8));
            let slow_started = tokio::time::Instant::now();
            let slow_connects = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let scc = std::sync::Arc::clone(&slow_connects);
            let slow_batch = execute_public_engagement_and_quotes_batch(
                &relays[..5],
                &[mk_hex(0, 1)],
                &[mk_hex(0, 42)],
                Duration::from_millis(80),
                "t-sj06-slow-deadline",
                move |_url, _dl, _tid| {
                    let idx = scc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let peer: Box<dyn TrendingRelayPeer> = Box::new(FakeEngPeer {
                        relay_idx: idx,
                        now_unix,
                        delay: Duration::from_secs(10), // strictly > 8s shared deadline
                    });
                    async move { Ok(peer) }
                },
            )
            .await;
            assert!(
                slow_started.elapsed() < Duration::from_millis(600),
                "shared overall_deadline MUST abort stalled >8s FakeEngPeer cleanly"
            );
            assert_eq!(
                slow_connects.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "once shared deadline expires on stalled relay 0, relays 1..4 MUST NOT be dialed"
            );
            assert!(slow_batch.engagement_events.is_empty());
            assert!(slow_batch.quoted_notes.is_empty());

            // Mixed fast relay 0 + stalled (>8s) relay 1: preserves fast relay 0 results & aborts relay 1 cleanly!
            let mixed_started = tokio::time::Instant::now();
            let mixed_connects = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mcc = std::sync::Arc::clone(&mixed_connects);
            let mixed_batch = execute_public_engagement_and_quotes_batch(
                &relays[..5],
                &[mk_hex(0, 1)],
                &[mk_hex(0, 42)],
                Duration::from_millis(80),
                "t-sj06-mixed-deadline",
                move |_url, _dl, _tid| {
                    let idx = mcc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let peer: Box<dyn TrendingRelayPeer> = Box::new(FakeEngPeer {
                        relay_idx: idx,
                        now_unix,
                        delay: if idx == 0 {
                            Duration::ZERO
                        } else {
                            Duration::from_secs(10)
                        },
                    });
                    async move { Ok(peer) }
                },
            )
            .await;
            assert!(
                mixed_started.elapsed() < Duration::from_millis(600),
                "shared overall_deadline MUST bound mixed fast+stalled relays cleanly"
            );
            assert_eq!(mixed_connects.load(std::sync::atomic::Ordering::SeqCst), 2);
            assert_eq!(mixed_batch.engagement_events.len(), 255);
            assert_eq!(mixed_batch.quoted_notes.len(), 1);
        });
    }
}
