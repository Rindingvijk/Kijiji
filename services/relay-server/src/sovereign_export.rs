//! Tier-1 Sovereign Exit Export & Fresh-Node Round-Trip Verifier (`ADR-0004` §1, §7 #2, `ADR-0008`, `NEG-11`, `SEC-P4S1-10`, `CR-P4S1-06`).
//!
//! Provides 1-click cryptographically signed community backup, hardware-/VPS-migration, disaster
//! recovery, and full cross-engine data portability (`SQLite WAL <-> PostgreSQL 16+`) with zero
//! vendor lock-in.
//!
//! Zero silent `unwrap_or` fallbacks; verifies exact manifest `kind`/`d`-tag/`content`/single-hash-tag,
//! canonical lowercase hex, `size_bytes == raw_bytes.len()`, `NIP-04`/`NIP-70`/`Zero-GPS`/`NIP-40`
//! expiration, `uploader_pubkey == null` on Class B-2, `audit_log_chain`, and unions target + bundle
//! tombstones & denylists while purging any pre-existing target rows covered by imported tombstones!

use crate::{
    admin_api::{
        canonicalize_pinned_classroom_cover_url, validate_bcp47_language_tag,
        validate_currency_code, validate_profile_text_field,
    },
    db::{BindParam, RelayDbPoolRef},
    tombstone_ledger::{
        list_tombstones, record_tombstone_in_tx, TombstoneArtifactType, TombstoneEntry,
    },
};
use core_custody::{is_canonical_lower_hex, verify_nostr_event_signature, SeparatedKeyVault};
use core_protocol_engine::{
    channel_acl::extract_event_channel_scopes,
    commerce::validate_community_market_categories,
    directory_and_gps::{enforce_zero_gps_on_event, parse_and_validate_bare_https_origin},
    moderation_and_blossom::{sha256_hex, verify_audit_chain, AuditLogEntry},
    nip42::canonicalize_wss_relay_url,
    nip57::{parse_addressable_coord, KIND_ZAP_RECEIPT},
    scope_firewall::validate_outbound_scope,
};
use core_types::{
    CommunityRole, DomainError, ErrorCode, MediaClass, NostrEventEnvelope, RelayScope,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

const SOVEREIGN_MANIFEST_KIND: u16 = 30078;
const SOVEREIGN_MANIFEST_CONTENT: &str = "sovereign-exit-manifest-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedMemberRecord {
    pub pubkey_hex64: String,
    pub roles: Vec<CommunityRole>,
    pub enrolled_cohorts: Vec<String>,
    pub pinned_payout_target: Option<String>,
    #[serde(default)]
    pub payout_target_updated_at_unix: Option<i64>,
    pub delegated_shop_pubkey: Option<String>,
    pub admitted_at_unix: i64,
    pub updated_at_unix: i64,
    pub is_banned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedCommunityHandleRecord {
    pub handle_normalized: String,
    pub handle_skeleton: String,
    pub confusable_skeleton: String,
    pub pubkey_hex64: String,
    pub profile_slot: String,
    pub status: String,
    pub lnurl_domain: String,
    pub lnurl_nostr_pubkey: Option<String>,
    pub reserved_until_unix: Option<i64>,
    pub rename_count_30d: i64,
    pub last_renamed_at_unix: Option<i64>,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedReleasedHandleCooldownRecord {
    pub handle_skeleton: String,
    pub confusable_skeleton: String,
    pub prior_pubkey_hex64: String,
    pub cooldown_until_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedZapReceiptPaymentRecord {
    pub payment_hash: String,
    pub receipt_event_id: String,
    pub target_event_id: Option<String>,
    pub recipient_pubkey: String,
    pub amount_msat: i64,
    pub created_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedBlobIndexEntry {
    pub sha256: String,
    pub storage_class: MediaClass,
    pub mime: String,
    pub size_bytes: u64,
    /// MUST strictly be `None` (`null` in JSON) for `MediaClass::ClassB2` (`SEC-P2-002`).
    pub uploader_pubkey: Option<String>,
    pub delete_token_hash: Option<String>,
    pub scan_status: String,
    pub created_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedDenylistEntry {
    pub sha256: String,
    pub reason_code: String,
    pub added_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedCommunityProfileConfig {
    pub display_name: String,
    pub description: String,
    pub welcome_message: String,
    pub contact: String,
    pub default_language: String,
    pub default_currency: String,
    pub tourist_can_post_general: bool,
    pub market_categories_json: String,
    pub avatar_image_url: Option<String>,
    pub banner_image_url: Option<String>,
    pub pinned_announcement_ids_json: String,
    pub updated_by_pubkey: String,
    pub updated_at_unix: i64,
}

/// Deterministic content payload covered by `manifest_sha256` and `manifest_event` Schnorr signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SovereignExportPayload {
    pub community_slug: String,
    pub canonical_wss_url: String,
    pub exported_at_unix: i64,
    pub events: Vec<NostrEventEnvelope>,
    #[serde(default)]
    pub event_channel_scopes: BTreeMap<String, String>,
    pub blossom_index: Vec<ExportedBlobIndexEntry>,
    pub blossom_blobs_hex: BTreeMap<String, String>,
    pub denylist_sha256: Vec<ExportedDenylistEntry>,
    pub governance_state: Vec<ExportedMemberRecord>,
    #[serde(default)]
    pub community_handles: Vec<ExportedCommunityHandleRecord>,
    #[serde(default)]
    pub released_handle_cooldowns: Vec<ExportedReleasedHandleCooldownRecord>,
    #[serde(default)]
    pub zap_receipt_payments: Vec<ExportedZapReceiptPaymentRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community_profile_config: Option<ExportedCommunityProfileConfig>,
    pub audit_log_chain: Vec<AuditLogEntry>,
    pub tombstones: Vec<TombstoneEntry>,
}

/// Complete 1-click signed Sovereign Exit Export bundle (`manifest.json` + `manifest.sig`) for
/// hardware-/VPS-migration, disaster recovery, and cross-engine portability (`SQLite WAL <-> PostgreSQL 16+`)
/// without vendor lock-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SovereignExportBundle {
    pub payload: SovereignExportPayload,
    pub manifest_sha256: String,
    pub manifest_event: NostrEventEnvelope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportSummary {
    pub imported_members: usize,
    pub imported_events: usize,
    pub imported_blobs: usize,
    pub skipped_tombstoned_events: usize,
    pub skipped_tombstoned_blobs: usize,
    pub imported_audit_entries: usize,
}

fn validate_imported_profile_media_url(
    raw: Option<&str>,
    wss_host: &str,
    tombstoned_blobs: &HashSet<String>,
    denylisted_blobs: &HashSet<String>,
    trace_id: &str,
) -> Result<Option<(String, String)>, DomainError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    if s.is_empty() || s != s.trim() || s.len() > 2048 {
        return Err(export_err(
            trace_id,
            "invalid community_profile_config media URL in bundle",
        ));
    }
    let Some(without_scheme) = s.strip_prefix("https://") else {
        return Err(export_err(
            trace_id,
            "community_profile_config media URL must use lowercase https://",
        ));
    };
    let Some((authority, _rest_path)) = without_scheme.split_once('/') else {
        return Err(export_err(
            trace_id,
            "community_profile_config media URL missing /blossom/<sha256> path",
        ));
    };
    let origin = format!("https://{authority}");
    let host_lower = parse_and_validate_bare_https_origin(&origin, trace_id).map_err(|_| {
        export_err(
            trace_id,
            "community_profile_config media URL failed bare HTTPS public FQDN validation",
        )
    })?;
    if authority != host_lower && authority != format!("{host_lower}:443") {
        return Err(export_err(
            trace_id,
            "community_profile_config media URL authority must use canonical lowercase host",
        ));
    }
    if host_lower == wss_host {
        return Err(export_err(
            trace_id,
            "community_profile_config Blossom media host must not collide with relay WSS host",
        ));
    }
    let Some(canonical_url) = canonicalize_pinned_classroom_cover_url(s, &host_lower) else {
        return Err(export_err(
            trace_id,
            "community_profile_config media URL must match pinned https://<host>/blossom/<64hex>",
        ));
    };
    let Some((_, digest)) = canonical_url.rsplit_once("/blossom/") else {
        return Err(export_err(
            trace_id,
            "community_profile_config media URL missing canonical blossom digest",
        ));
    };
    if tombstoned_blobs.contains(digest) || denylisted_blobs.contains(digest) {
        return Ok(None);
    }
    Ok(Some((canonical_url, host_lower)))
}

struct ValidatedImportedCommunityProfile {
    display_name: String,
    description: String,
    welcome_message: String,
    contact: String,
    default_language: String,
    default_currency: String,
    tourist_can_post_general: bool,
    market_categories_json: String,
    avatar_image_url: Option<String>,
    banner_image_url: Option<String>,
    pinned_announcement_ids_json: String,
    updated_by_pubkey: String,
    updated_at_unix: i64,
}

fn export_err(trace_id: &str, detail: &'static str) -> DomainError {
    DomainError::new(
        ErrorCode::ExportBundleIntegrityFailed,
        "relay-server::sovereign_export",
        trace_id,
    )
    .with_detail(detail)
}

fn compute_payload_manifest_hash(
    payload: &SovereignExportPayload,
    trace_id: &str,
) -> Result<String, DomainError> {
    let bytes = serde_json::to_vec(payload)
        .map_err(|_| export_err(trace_id, "failed serializing sovereign payload"))?;
    Ok(sha256_hex(&bytes))
}

fn parse_media_class(raw: &str, trace_id: &str) -> Result<MediaClass, DomainError> {
    match raw {
        "A" => Ok(MediaClass::ClassA),
        "B-1" => Ok(MediaClass::ClassB1),
        "B-2" => Ok(MediaClass::ClassB2),
        _ => Err(export_err(trace_id, "unknown Blossom storage_class")),
    }
}

fn media_class_to_db(class: MediaClass) -> &'static str {
    match class {
        MediaClass::ClassA => "A",
        MediaClass::ClassB1 => "B-1",
        MediaClass::ClassB2 => "B-2",
    }
}

fn is_allowed_export_mime(class: MediaClass, mime: &str) -> bool {
    if class == MediaClass::ClassB2 {
        return mime == "application/octet-stream";
    }
    matches!(
        mime.to_ascii_lowercase().as_str(),
        "image/jpeg"
            | "image/png"
            | "image/webp"
            | "audio/ogg"
            | "audio/mpeg"
            | "audio/mp4"
            | "application/pdf"
    )
}

/// Extracts optional valid `NIP-40` `expiration` unix timestamp from an event (rejects malformed/duplicate).
pub fn parse_nip40_expiration(
    event: &NostrEventEnvelope,
    trace_id: &str,
) -> Result<Option<i64>, DomainError> {
    let exps = event.tag_values("expiration");
    if exps.is_empty() {
        return Ok(None);
    }
    if exps.len() > 1 {
        return Err(export_err(trace_id, "duplicate NIP-40 expiration tags"));
    }
    let ts = exps[0]
        .parse::<i64>()
        .map_err(|_| export_err(trace_id, "malformed NIP-40 expiration tag"))?;
    Ok(Some(ts))
}

/// Exports the full community state from SQLite WAL or PostgreSQL 16+ into a cryptographically
/// signed Sovereign Exit Bundle for hardware-/VPS-migration, disaster recovery, and full
/// cross-engine data portability (`SQLite WAL <-> PostgreSQL 16+`) without vendor lock-in.
pub async fn export_community_bundle<'a>(
    pool: impl Into<RelayDbPoolRef<'a>>,
    community_slug: &str,
    canonical_wss_url: &str,
    signer: &SeparatedKeyVault,
    exported_at_unix: i64,
    trace_id: &str,
) -> Result<SovereignExportBundle, DomainError> {
    let pool = pool.into();
    let tombstones = list_tombstones(pool, trace_id).await?;
    let tombstoned_events: HashSet<String> = tombstones
        .iter()
        .filter(|t| t.artifact_type == TombstoneArtifactType::Event)
        .map(|t| t.artifact_id.to_ascii_lowercase())
        .collect();
    let tombstoned_blobs: HashSet<String> = tombstones
        .iter()
        .filter(|t| t.artifact_type == TombstoneArtifactType::Blob)
        .map(|t| t.artifact_id.to_ascii_lowercase())
        .collect();

    // Denylist loaded FIRST so export strictly excludes denylisted blobs as defense-in-depth (`CR-P4S1-06`)
    let deny_rows = pool
        .fetch_all(
            "SELECT sha256, reason_code, added_at_unix FROM blossom_denylist ORDER BY sha256 ASC",
            &[],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed querying blossom_denylist"))?;
    let mut denylist_sha256 = Vec::with_capacity(deny_rows.len());
    let mut denylisted_set = HashSet::new();
    for row in deny_rows {
        let sha = row
            .try_get_string("sha256")
            .map_err(|_| export_err(trace_id, "failed decoding blossom_denylist sha256"))?
            .to_ascii_lowercase();
        if !is_canonical_lower_hex(&sha, 64) {
            return Err(export_err(trace_id, "non-canonical denylist sha256"));
        }
        denylisted_set.insert(sha.clone());
        denylist_sha256.push(ExportedDenylistEntry {
            sha256: sha,
            reason_code: row
                .try_get_string("reason_code")
                .map_err(|_| export_err(trace_id, "failed decoding denylist reason_code"))?,
            added_at_unix: row
                .try_get_i64("added_at_unix")
                .map_err(|_| export_err(trace_id, "failed decoding denylist added_at_unix"))?,
        });
    }

    // 1. Events (deterministic order, excluding ephemeral kinds, tombstoned IDs, & expired NIP-40 events)
    let event_rows = pool
        .fetch_all(
            "SELECT id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix \
             FROM nostr_events \
             WHERE kind NOT IN (22242, 27235) \
               AND (expiration_unix IS NULL OR expiration_unix > ?1) \
             ORDER BY created_at ASC, id ASC",
            &[BindParam::I64(exported_at_unix)],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed querying nostr_events"))?;

    let mut events = Vec::with_capacity(event_rows.len());
    let mut event_channel_scopes = BTreeMap::new();
    for row in event_rows {
        let id = row
            .try_get_string("id")
            .map_err(|_| export_err(trace_id, "failed decoding event id"))?;
        if tombstoned_events.contains(&id.to_ascii_lowercase()) {
            continue;
        }
        let tags_json = row
            .try_get_string("tags_json")
            .map_err(|_| export_err(trace_id, "failed decoding event tags_json"))?;
        let tags: Vec<Vec<String>> = serde_json::from_str(&tags_json)
            .map_err(|_| export_err(trace_id, "corrupted event tags_json"))?;
        let kind_i32 = row
            .try_get_i32("kind")
            .map_err(|_| export_err(trace_id, "failed decoding event kind"))?;
        let kind = u16::try_from(kind_i32)
            .map_err(|_| export_err(trace_id, "out-of-range event kind"))?;
        let channel_scope = row
            .try_get_opt_string("channel_scope")
            .map_err(|_| export_err(trace_id, "failed decoding event channel_scope"))?;
        if let Some(sc) = channel_scope {
            if !sc.trim().is_empty() {
                event_channel_scopes.insert(id.clone(), sc);
            }
        }
        events.push(NostrEventEnvelope {
            id,
            pubkey: row
                .try_get_string("pubkey")
                .map_err(|_| export_err(trace_id, "failed decoding event pubkey"))?,
            created_at: row
                .try_get_i64("created_at")
                .map_err(|_| export_err(trace_id, "failed decoding event created_at"))?,
            kind,
            tags,
            content: row
                .try_get_string("content")
                .map_err(|_| export_err(trace_id, "failed decoding event content"))?,
            sig: row
                .try_get_string("sig")
                .map_err(|_| export_err(trace_id, "failed decoding event sig"))?,
        });
    }

    // 2. Blossom blobs & index (STRICT Class B-2 `uploader_pubkey == null` & exact `size_bytes` check!)
    let blob_rows = pool
        .fetch_all(
            "SELECT sha256, storage_class, mime, size_bytes, uploader_pubkey, \
             delete_token_hash, scan_status, created_at_unix, payload \
             FROM blossom_blobs ORDER BY sha256 ASC",
            &[],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed querying blossom_blobs"))?;

    let mut blossom_index = Vec::new();
    let mut blossom_blobs_hex = BTreeMap::new();
    for row in blob_rows {
        let sha = row
            .try_get_string("sha256")
            .map_err(|_| export_err(trace_id, "failed decoding blob sha256"))?
            .to_ascii_lowercase();
        if !is_canonical_lower_hex(&sha, 64) {
            return Err(export_err(trace_id, "non-canonical blob sha256 in DB"));
        }
        if tombstoned_blobs.contains(&sha) || denylisted_set.contains(&sha) {
            continue;
        }
        let raw_class = row
            .try_get_string("storage_class")
            .map_err(|_| export_err(trace_id, "failed decoding blob storage_class"))?;
        let storage_class = parse_media_class(&raw_class, trace_id)?;
        let uploader_pubkey = row
            .try_get_opt_string("uploader_pubkey")
            .map_err(|_| export_err(trace_id, "failed decoding blob uploader_pubkey"))?;
        if storage_class == MediaClass::ClassB2 && uploader_pubkey.is_some() {
            return Err(export_err(
                trace_id,
                "Class B-2 blob violated uploader_pubkey == null invariant on export",
            ));
        }
        let size_i64 = row
            .try_get_i64("size_bytes")
            .map_err(|_| export_err(trace_id, "failed decoding blob size_bytes"))?;
        let size_bytes = u64::try_from(size_i64)
            .map_err(|_| export_err(trace_id, "negative blob size_bytes in DB"))?;
        let payload_bytes = row
            .try_get_bytes("payload")
            .map_err(|_| export_err(trace_id, "failed decoding blob payload"))?;
        if payload_bytes.len() as u64 != size_bytes || sha256_hex(&payload_bytes) != sha {
            return Err(DomainError::new(
                ErrorCode::BlossomHashMismatch,
                "relay-server::sovereign_export",
                trace_id,
            ));
        }
        blossom_blobs_hex.insert(sha.clone(), hex::encode(&payload_bytes));
        blossom_index.push(ExportedBlobIndexEntry {
            sha256: sha,
            storage_class,
            mime: row
                .try_get_string("mime")
                .map_err(|_| export_err(trace_id, "failed decoding blob mime"))?,
            size_bytes,
            uploader_pubkey,
            delete_token_hash: row
                .try_get_opt_string("delete_token_hash")
                .map_err(|_| export_err(trace_id, "failed decoding blob delete_token_hash"))?,
            scan_status: row
                .try_get_string("scan_status")
                .map_err(|_| export_err(trace_id, "failed decoding blob scan_status"))?,
            created_at_unix: row
                .try_get_i64("created_at_unix")
                .map_err(|_| export_err(trace_id, "failed decoding blob created_at_unix"))?,
        });
    }

    // 3. Governance member roster
    let member_rows = pool
        .fetch_all(
            "SELECT pubkey_hex64, roles_json, enrolled_cohorts_json, pinned_payout_target, \
             payout_target_updated_at_unix, delegated_shop_pubkey, admitted_at_unix, updated_at_unix, is_banned \
             FROM community_members ORDER BY pubkey_hex64 ASC",
            &[],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed querying community_members"))?;
    let mut governance_state = Vec::with_capacity(member_rows.len());
    for row in member_rows {
        let roles_json = row
            .try_get_string("roles_json")
            .map_err(|_| export_err(trace_id, "failed decoding member roles_json"))?;
        let cohorts_json = row
            .try_get_string("enrolled_cohorts_json")
            .map_err(|_| export_err(trace_id, "failed decoding member enrolled_cohorts_json"))?;
        let roles: Vec<CommunityRole> = serde_json::from_str(&roles_json)
            .map_err(|_| export_err(trace_id, "corrupted roles_json"))?;
        let enrolled_cohorts: Vec<String> = serde_json::from_str(&cohorts_json)
            .map_err(|_| export_err(trace_id, "corrupted enrolled_cohorts_json"))?;
        let banned_i32 = row
            .try_get_i32("is_banned")
            .map_err(|_| export_err(trace_id, "failed decoding member is_banned"))?;
        governance_state.push(ExportedMemberRecord {
            pubkey_hex64: row
                .try_get_string("pubkey_hex64")
                .map_err(|_| export_err(trace_id, "failed decoding member pubkey_hex64"))?,
            roles,
            enrolled_cohorts,
            pinned_payout_target: row
                .try_get_opt_string("pinned_payout_target")
                .map_err(|_| export_err(trace_id, "failed decoding pinned_payout_target"))?,
            payout_target_updated_at_unix: row
                .try_get_opt_i64("payout_target_updated_at_unix")
                .map_err(|_| {
                    export_err(trace_id, "failed decoding payout_target_updated_at_unix")
                })?,
            delegated_shop_pubkey: row
                .try_get_opt_string("delegated_shop_pubkey")
                .map_err(|_| export_err(trace_id, "failed decoding delegated_shop_pubkey"))?,
            admitted_at_unix: row
                .try_get_i64("admitted_at_unix")
                .map_err(|_| export_err(trace_id, "failed decoding admitted_at_unix"))?,
            updated_at_unix: row
                .try_get_i64("updated_at_unix")
                .map_err(|_| export_err(trace_id, "failed decoding updated_at_unix"))?,
            is_banned: banned_i32 != 0,
        });
    }

    // 3b. Community handles, released handle cooldowns, and zap receipt payment dedup records (`SEC-P4S5-10`)
    let handle_rows = pool
        .fetch_all(
            "SELECT handle_normalized, handle_skeleton, confusable_skeleton, pubkey_hex64, profile_slot, \
             status, lnurl_domain, lnurl_nostr_pubkey, reserved_until_unix, rename_count_30d, \
             last_renamed_at_unix, created_at_unix, updated_at_unix \
             FROM community_handles ORDER BY handle_normalized ASC",
            &[],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed querying community_handles"))?;
    let mut community_handles = Vec::with_capacity(handle_rows.len());
    for row in handle_rows {
        let rename_count_i32 = row
            .try_get_i32("rename_count_30d")
            .map_err(|_| export_err(trace_id, "failed decoding handle rename_count_30d"))?;
        community_handles.push(ExportedCommunityHandleRecord {
            handle_normalized: row
                .try_get_string("handle_normalized")
                .map_err(|_| export_err(trace_id, "failed decoding handle_normalized"))?,
            handle_skeleton: row
                .try_get_string("handle_skeleton")
                .map_err(|_| export_err(trace_id, "failed decoding handle_skeleton"))?,
            confusable_skeleton: row
                .try_get_string("confusable_skeleton")
                .map_err(|_| export_err(trace_id, "failed decoding confusable_skeleton"))?,
            pubkey_hex64: row
                .try_get_string("pubkey_hex64")
                .map_err(|_| export_err(trace_id, "failed decoding handle pubkey_hex64"))?,
            profile_slot: row
                .try_get_string("profile_slot")
                .map_err(|_| export_err(trace_id, "failed decoding profile_slot"))?,
            status: row
                .try_get_string("status")
                .map_err(|_| export_err(trace_id, "failed decoding handle status"))?,
            lnurl_domain: row
                .try_get_string("lnurl_domain")
                .map_err(|_| export_err(trace_id, "failed decoding handle lnurl_domain"))?,
            lnurl_nostr_pubkey: row
                .try_get_opt_string("lnurl_nostr_pubkey")
                .map_err(|_| export_err(trace_id, "failed decoding lnurl_nostr_pubkey"))?,
            reserved_until_unix: row
                .try_get_opt_i64("reserved_until_unix")
                .map_err(|_| export_err(trace_id, "failed decoding reserved_until_unix"))?,
            rename_count_30d: i64::from(rename_count_i32),
            last_renamed_at_unix: row
                .try_get_opt_i64("last_renamed_at_unix")
                .map_err(|_| export_err(trace_id, "failed decoding last_renamed_at_unix"))?,
            created_at_unix: row
                .try_get_i64("created_at_unix")
                .map_err(|_| export_err(trace_id, "failed decoding handle created_at_unix"))?,
            updated_at_unix: row
                .try_get_i64("updated_at_unix")
                .map_err(|_| export_err(trace_id, "failed decoding handle updated_at_unix"))?,
        });
    }

    let cooldown_rows = pool
        .fetch_all(
            "SELECT handle_skeleton, confusable_skeleton, prior_pubkey_hex64, cooldown_until_unix \
             FROM released_handle_cooldowns ORDER BY handle_skeleton ASC",
            &[],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed querying released_handle_cooldowns"))?;
    let mut released_handle_cooldowns = Vec::with_capacity(cooldown_rows.len());
    for row in cooldown_rows {
        released_handle_cooldowns.push(ExportedReleasedHandleCooldownRecord {
            handle_skeleton: row
                .try_get_string("handle_skeleton")
                .map_err(|_| export_err(trace_id, "failed decoding cooldown handle_skeleton"))?,
            confusable_skeleton: row
                .try_get_string("confusable_skeleton")
                .map_err(|_| export_err(trace_id, "failed decoding cooldown confusable_skeleton"))?,
            prior_pubkey_hex64: row
                .try_get_string("prior_pubkey_hex64")
                .map_err(|_| export_err(trace_id, "failed decoding prior_pubkey_hex64"))?,
            cooldown_until_unix: row
                .try_get_i64("cooldown_until_unix")
                .map_err(|_| export_err(trace_id, "failed decoding cooldown_until_unix"))?,
        });
    }

    let zap_rows = pool
        .fetch_all(
            "SELECT payment_hash, receipt_event_id, target_event_id, recipient_pubkey, amount_msat, created_at_unix \
             FROM zap_receipt_payments ORDER BY payment_hash ASC",
            &[],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed querying zap_receipt_payments"))?;
    let mut zap_receipt_payments = Vec::with_capacity(zap_rows.len());
    for row in zap_rows {
        let receipt_id = row
            .try_get_string("receipt_event_id")
            .map_err(|_| export_err(trace_id, "failed decoding zap receipt_event_id"))?;
        if tombstoned_events.contains(&receipt_id.to_ascii_lowercase()) {
            continue;
        }
        zap_receipt_payments.push(ExportedZapReceiptPaymentRecord {
            payment_hash: row
                .try_get_string("payment_hash")
                .map_err(|_| export_err(trace_id, "failed decoding zap payment_hash"))?,
            receipt_event_id: receipt_id,
            target_event_id: row
                .try_get_opt_string("target_event_id")
                .map_err(|_| export_err(trace_id, "failed decoding zap target_event_id"))?,
            recipient_pubkey: row
                .try_get_string("recipient_pubkey")
                .map_err(|_| export_err(trace_id, "failed decoding zap recipient_pubkey"))?,
            amount_msat: row
                .try_get_i64("amount_msat")
                .map_err(|_| export_err(trace_id, "failed decoding zap amount_msat"))?,
            created_at_unix: row
                .try_get_i64("created_at_unix")
                .map_err(|_| export_err(trace_id, "failed decoding zap created_at_unix"))?,
        });
    }

    // 3c. Non-secret singleton community_profile_config (`ADR-0006` §15.1);
    //     explicitly EXCLUDES transient `townsquare_report_signals` and `admin_governance_sign_requests`!
    let profile_row = pool
        .fetch_optional(
            "SELECT display_name, description, welcome_message, contact, default_language, \
                    default_currency, tourist_can_post_general, market_categories_json, \
                    avatar_image_url, banner_image_url, pinned_announcement_ids_json, \
                    updated_by_pubkey, updated_at_unix \
             FROM community_profile_config WHERE id = 1 LIMIT 1",
            &[],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed querying community_profile_config"))?;
    let community_profile_config = match profile_row {
        Some(row) => Some(ExportedCommunityProfileConfig {
            display_name: row
                .try_get_string("display_name")
                .map_err(|_| export_err(trace_id, "failed decoding profile display_name"))?,
            description: row
                .try_get_string("description")
                .map_err(|_| export_err(trace_id, "failed decoding profile description"))?,
            welcome_message: row
                .try_get_string("welcome_message")
                .map_err(|_| export_err(trace_id, "failed decoding profile welcome_message"))?,
            contact: row
                .try_get_string("contact")
                .map_err(|_| export_err(trace_id, "failed decoding profile contact"))?,
            default_language: row
                .try_get_string("default_language")
                .map_err(|_| export_err(trace_id, "failed decoding profile default_language"))?,
            default_currency: row
                .try_get_string("default_currency")
                .map_err(|_| export_err(trace_id, "failed decoding profile default_currency"))?,
            tourist_can_post_general: row
                .try_get_i32("tourist_can_post_general")
                .map_err(|_| {
                    export_err(trace_id, "failed decoding profile tourist_can_post_general")
                })?
                != 0,
            market_categories_json: row.try_get_string("market_categories_json").map_err(|_| {
                export_err(trace_id, "failed decoding profile market_categories_json")
            })?,
            avatar_image_url: row
                .try_get_opt_string("avatar_image_url")
                .map_err(|_| export_err(trace_id, "failed decoding profile avatar_image_url"))?,
            banner_image_url: row
                .try_get_opt_string("banner_image_url")
                .map_err(|_| export_err(trace_id, "failed decoding profile banner_image_url"))?,
            pinned_announcement_ids_json: row
                .try_get_string("pinned_announcement_ids_json")
                .map_err(|_| {
                    export_err(
                        trace_id,
                        "failed decoding profile pinned_announcement_ids_json",
                    )
                })?,
            updated_by_pubkey: row
                .try_get_string("updated_by_pubkey")
                .map_err(|_| export_err(trace_id, "failed decoding profile updated_by_pubkey"))?,
            updated_at_unix: row
                .try_get_i64("updated_at_unix")
                .map_err(|_| export_err(trace_id, "failed decoding profile updated_at_unix"))?,
        }),
        None => None,
    };

    // 4. Audit log chain
    let audit_rows = pool
        .fetch_all(
            "SELECT seq, prev_hash, steward_pubkey, action, target_ref, reason_code, timestamp_unix, entry_hash \
             FROM moderation_audit_log ORDER BY seq ASC",
            &[],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed querying moderation_audit_log"))?;
    let mut audit_log_chain = Vec::with_capacity(audit_rows.len());
    for row in audit_rows {
        let seq_i64 = row
            .try_get_i64("seq")
            .map_err(|_| export_err(trace_id, "failed decoding audit seq"))?;
        let seq = u64::try_from(seq_i64)
            .map_err(|_| export_err(trace_id, "negative audit log seq in DB"))?;
        audit_log_chain.push(AuditLogEntry {
            seq,
            prev_hash: row
                .try_get_string("prev_hash")
                .map_err(|_| export_err(trace_id, "failed decoding audit prev_hash"))?,
            steward_pubkey: row
                .try_get_string("steward_pubkey")
                .map_err(|_| export_err(trace_id, "failed decoding audit steward_pubkey"))?,
            action: row
                .try_get_string("action")
                .map_err(|_| export_err(trace_id, "failed decoding audit action"))?,
            target_ref: row
                .try_get_string("target_ref")
                .map_err(|_| export_err(trace_id, "failed decoding audit target_ref"))?,
            reason_code: row
                .try_get_string("reason_code")
                .map_err(|_| export_err(trace_id, "failed decoding audit reason_code"))?,
            timestamp_unix: row
                .try_get_i64("timestamp_unix")
                .map_err(|_| export_err(trace_id, "failed decoding audit timestamp_unix"))?,
            entry_hash: row
                .try_get_string("entry_hash")
                .map_err(|_| export_err(trace_id, "failed decoding audit entry_hash"))?,
        });
    }
    verify_audit_chain(&audit_log_chain, trace_id)?;

    let payload = SovereignExportPayload {
        community_slug: community_slug.to_string(),
        canonical_wss_url: canonical_wss_url.to_string(),
        exported_at_unix,
        events,
        event_channel_scopes,
        blossom_index,
        blossom_blobs_hex,
        denylist_sha256,
        governance_state,
        community_handles,
        released_handle_cooldowns,
        zap_receipt_payments,
        community_profile_config,
        audit_log_chain,
        tombstones,
    };
    let manifest_sha256 = compute_payload_manifest_hash(&payload, trace_id)?;
    let manifest_event = signer.sign_nostr_event(
        exported_at_unix,
        SOVEREIGN_MANIFEST_KIND,
        vec![
            vec!["d".to_string(), format!("sovereign-export:{community_slug}")],
            vec!["manifest_sha256".to_string(), manifest_sha256.clone()],
        ],
        SOVEREIGN_MANIFEST_CONTENT.to_string(),
        trace_id,
    )?;

    Ok(SovereignExportBundle {
        payload,
        manifest_sha256,
        manifest_event,
    })
}

/// Verifies exact manifest binding (`kind`, `d`-tag, `content`, single `manifest_sha256`, Owner
/// BIP-340 sig), `100%` of Schnorr event signatures + `NIP-04`/`NIP-70`/`Zero-GPS`, `audit_log_chain`,
/// Class B-2 `uploader_pubkey == null`, blob SHA-256 + `size_bytes` + MIME allowlist, and unions
/// target + bundle tombstones/denylists (`0` resurrections, purging any matching pre-existing target rows!).
pub async fn import_community_bundle_into_fresh_db<'a>(
    pool: impl Into<RelayDbPoolRef<'a>>,
    bundle: &SovereignExportBundle,
    expected_owner_pubkey: &str,
    trace_id: &str,
) -> Result<ImportSummary, DomainError> {
    let pool = pool.into();
    if !is_canonical_lower_hex(expected_owner_pubkey, 64) {
        return Err(export_err(trace_id, "expected_owner_pubkey must be canonical lowercase hex"));
    }

    // 1. Strict manifest envelope & Schnorr signature verification (`SEC-P4S1-10`)
    if bundle.manifest_event.pubkey != expected_owner_pubkey
        || bundle.manifest_event.kind != SOVEREIGN_MANIFEST_KIND
        || bundle.manifest_event.content != SOVEREIGN_MANIFEST_CONTENT
    {
        return Err(export_err(
            trace_id,
            "manifest_event signer, kind, or content mismatch",
        ));
    }
    let expected_d = format!("sovereign-export:{}", bundle.payload.community_slug);
    let d_tags = bundle.manifest_event.tag_values("d");
    let hash_tags = bundle.manifest_event.tag_values("manifest_sha256");
    if d_tags.len() != 1 || d_tags[0] != expected_d || hash_tags.len() != 1 {
        return Err(export_err(
            trace_id,
            "manifest_event d-tag or manifest_sha256 tag binding invalid",
        ));
    }
    verify_nostr_event_signature(&bundle.manifest_event, trace_id)
        .map_err(|_| export_err(trace_id, "manifest_event Schnorr signature invalid"))?;
    let recomputed_hash = compute_payload_manifest_hash(&bundle.payload, trace_id)?;
    if recomputed_hash != bundle.manifest_sha256 || hash_tags[0] != recomputed_hash {
        return Err(export_err(trace_id, "manifest SHA-256 tampered or mismatched"));
    }

    // 2. Verify full audit log chain integrity
    verify_audit_chain(&bundle.payload.audit_log_chain, trace_id)?;

    // 3. Union pre-existing target DB tombstones & denylist with bundle tombstones & denylist (`SEC-P4S1-10`)
    let existing_tombstones = list_tombstones(pool, trace_id).await?;
    let mut tombstoned_events: HashSet<String> = existing_tombstones
        .iter()
        .filter(|t| t.artifact_type == TombstoneArtifactType::Event)
        .map(|t| t.artifact_id.to_ascii_lowercase())
        .collect();
    let mut tombstoned_blobs: HashSet<String> = existing_tombstones
        .iter()
        .filter(|t| t.artifact_type == TombstoneArtifactType::Blob)
        .map(|t| t.artifact_id.to_ascii_lowercase())
        .collect();

    for t in &bundle.payload.tombstones {
        let norm = t.artifact_id.to_ascii_lowercase();
        if !is_canonical_lower_hex(&norm, 64) {
            return Err(export_err(trace_id, "non-canonical tombstone artifact_id in bundle"));
        }
        match t.artifact_type {
            TombstoneArtifactType::Event => {
                tombstoned_events.insert(norm);
            }
            TombstoneArtifactType::Blob => {
                tombstoned_blobs.insert(norm);
            }
        }
    }

    let existing_deny_rows = pool
        .fetch_all("SELECT sha256 FROM blossom_denylist", &[])
        .await
        .map_err(|_| export_err(trace_id, "failed querying existing target blossom_denylist"))?;
    let mut denylisted_blobs: HashSet<String> = HashSet::with_capacity(existing_deny_rows.len());
    for r in existing_deny_rows {
        let sha = r
            .try_get_string("sha256")
            .map_err(|_| export_err(trace_id, "failed decoding existing target blossom_denylist"))?;
        denylisted_blobs.insert(sha.to_ascii_lowercase());
    }
    for d in &bundle.payload.denylist_sha256 {
        let norm = d.sha256.to_ascii_lowercase();
        if !is_canonical_lower_hex(&norm, 64) {
            return Err(export_err(trace_id, "non-canonical denylist sha256 in bundle"));
        }
        denylisted_blobs.insert(norm);
    }

    // 4. Pre-verify 100% of events & blobs BEFORE opening transaction
    let mut verified_events: Vec<(&NostrEventEnvelope, Option<i64>)> = Vec::new();
    let mut skipped_tombstoned_events = 0usize;
    for ev in &bundle.payload.events {
        if matches!(ev.kind, 22242 | 27235) {
            return Err(export_err(
                trace_id,
                "ephemeral auth event forbidden inside Sovereign Export bundle",
            ));
        }
        if !is_canonical_lower_hex(&ev.id, 64) {
            return Err(export_err(trace_id, "non-canonical event id in bundle"));
        }
        if tombstoned_events.contains(&ev.id) {
            skipped_tombstoned_events += 1;
            continue;
        }
        verify_nostr_event_signature(ev, trace_id).map_err(|_| {
            export_err(
                trace_id,
                "event failed BIP-340 Schnorr verification during Sovereign Import",
            )
        })?;
        validate_outbound_scope(
            ev,
            RelayScope::LocalCommunity,
            RelayScope::LocalCommunity,
            &[],
            trace_id,
        )
        .map_err(|_| export_err(trace_id, "event violated NIP-04/NIP-70 community scope on import"))?;
        enforce_zero_gps_on_event(ev, trace_id)
            .map_err(|_| export_err(trace_id, "event violated Zero-GPS invariant on import"))?;
        let exp = parse_nip40_expiration(ev, trace_id)?;
        verified_events.push((ev, exp));
    }

    // SEC-P4S5-01 & SEC-P4S5-10: Build authoritative channel scope map for non-9735 events and
    // cross-check EVERY kind:9735 receipt's exported channel_scope against its target event's scope!
    let mut target_scope_by_id: BTreeMap<&str, Option<String>> = BTreeMap::new();
    let mut target_scope_by_addr: BTreeMap<(u16, &str, &str), Option<String>> = BTreeMap::new();
    for (ev, _) in &verified_events {
        if ev.kind == KIND_ZAP_RECEIPT {
            continue;
        }
        let extracted = extract_event_channel_scopes(ev)
            .first()
            .map(|s| (*s).to_string());
        let exported = bundle.payload.event_channel_scopes.get(&ev.id).cloned();
        let resolved_scope = match (extracted, exported) {
            (Some(ext), Some(exp)) if ext != exp => {
                return Err(export_err(
                    trace_id,
                    "exported event_channel_scopes conflicts with signed event channel tag",
                ));
            }
            (Some(ext), _) => Some(ext),
            (None, Some(exp)) => Some(exp),
            (None, None) => None,
        };
        target_scope_by_id.insert(ev.id.as_str(), resolved_scope.clone());
        if let Some(d_slug) = ev.first_tag_value("d") {
            target_scope_by_addr.insert((ev.kind, ev.pubkey.as_str(), d_slug), resolved_scope);
        }
    }

    let mut resolved_event_scopes: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (ev, _) in &verified_events {
        if ev.kind == KIND_ZAP_RECEIPT {
            // SEC-P4S5-CODE-07 #5: Assert embedded kind:9734 carries exact single 2-element
            // `["relays", url]` matching `bundle.payload.canonical_wss_url`!
            let desc_tags = ev.tag_values("description");
            if desc_tags.len() != 1 {
                return Err(export_err(
                    trace_id,
                    "kind:9735 missing single description tag on Sovereign Import",
                ));
            }
            let inner_9734: NostrEventEnvelope = serde_json::from_str(desc_tags[0]).map_err(|_| {
                export_err(
                    trace_id,
                    "kind:9735 malformed embedded kind:9734 description JSON on Sovereign Import",
                )
            })?;
            let relays_tags: Vec<&Vec<String>> = inner_9734
                .tags
                .iter()
                .filter(|t| t.first().map(String::as_str) == Some("relays"))
                .collect();
            if relays_tags.len() != 1 || relays_tags[0].len() != 2 {
                return Err(export_err(
                    trace_id,
                    "kind:9735 inner kind:9734 must carry exact single 2-element relays tag",
                ));
            }
            let expected_bundle_wss =
                canonicalize_wss_relay_url(&bundle.payload.canonical_wss_url, trace_id).map_err(
                    |_| export_err(trace_id, "bundle canonical_wss_url is not a valid wss:// URL"),
                )?;
            let inner_wss = canonicalize_wss_relay_url(&relays_tags[0][1], trace_id).map_err(
                |_| export_err(trace_id, "kind:9735 inner relays tag is not a valid wss:// URL"),
            )?;
            if inner_wss != expected_bundle_wss {
                return Err(export_err(
                    trace_id,
                    "kind:9735 inner kind:9734 relays URL does not match bundle canonical_wss_url",
                ));
            }

            let exported_scope = bundle.payload.event_channel_scopes.get(&ev.id).cloned();
            if let Some(target_id) = ev.first_tag_value("e") {
                if let Some(expected_scope) = target_scope_by_id.get(target_id) {
                    if &exported_scope != expected_scope {
                        return Err(export_err(
                            trace_id,
                            "kind:9735 exported channel_scope does not match target e-tag event scope",
                        ));
                    }
                }
            }
            if let Some(coord) = ev.first_tag_value("a") {
                if let Some((a_kind, a_pk, a_d)) = parse_addressable_coord(coord) {
                    if let Some(expected_scope) = target_scope_by_addr.get(&(a_kind, a_pk, a_d)) {
                        if &exported_scope != expected_scope {
                            return Err(export_err(
                                trace_id,
                                "kind:9735 exported channel_scope does not match target a-tag event scope",
                            ));
                        }
                    }
                }
            }
            resolved_event_scopes.insert(ev.id.clone(), exported_scope);
        } else {
            let sc = target_scope_by_id
                .get(ev.id.as_str())
                .cloned()
                .flatten();
            resolved_event_scopes.insert(ev.id.clone(), sc);
        }
    }

    // Validate exported handles, cooldowns, and zap_receipt_payments before committing (`SEC-P5S2-SPEC-04`)
    let mut seen_handle_norm: HashSet<String> = HashSet::new();
    let mut seen_handle_skel: HashSet<String> = HashSet::new();
    let mut seen_pubkey_slot: HashSet<(String, String)> = HashSet::new();
    let mut validated_handles: Vec<(&ExportedCommunityHandleRecord, i32)> =
        Vec::with_capacity(bundle.payload.community_handles.len());
    for h in &bundle.payload.community_handles {
        let Ok(rename_count_i32) = i32::try_from(h.rename_count_30d) else {
            return Err(export_err(
                trace_id,
                "community_handles rename_count_30d out of i32 range in bundle",
            ));
        };
        let lnurl_pk_valid = h
            .lnurl_nostr_pubkey
            .as_deref()
            .is_none_or(|pk| is_canonical_lower_hex(pk, 64));
        if !is_canonical_lower_hex(&h.pubkey_hex64, 64)
            || !matches!(h.profile_slot.as_str(), "personal" | "shop")
            || !matches!(h.status.as_str(), "reserved_pending_backup" | "active")
            || h.handle_normalized.is_empty()
            || h.handle_skeleton.is_empty()
            || h.confusable_skeleton.is_empty()
            || h.lnurl_domain.is_empty()
            || rename_count_i32 < 0
            || !lnurl_pk_valid
            || !seen_handle_norm.insert(h.handle_normalized.to_ascii_lowercase())
            || !seen_handle_skel.insert(h.handle_skeleton.to_ascii_lowercase())
            || !seen_pubkey_slot.insert((h.pubkey_hex64.clone(), h.profile_slot.clone()))
        {
            return Err(export_err(
                trace_id,
                "invalid or duplicate community_handles entry in bundle",
            ));
        }
        validated_handles.push((h, rename_count_i32));
    }
    for c in &bundle.payload.released_handle_cooldowns {
        if !is_canonical_lower_hex(&c.prior_pubkey_hex64, 64)
            || c.handle_skeleton.is_empty()
            || c.confusable_skeleton.is_empty()
        {
            return Err(export_err(
                trace_id,
                "invalid released_handle_cooldowns entry in bundle",
            ));
        }
    }
    let mut seen_payment_hashes = HashSet::new();
    let mut seen_receipt_event_ids = HashSet::new();
    for z in &bundle.payload.zap_receipt_payments {
        if !is_canonical_lower_hex(&z.payment_hash, 64)
            || !is_canonical_lower_hex(&z.receipt_event_id, 64)
            || !is_canonical_lower_hex(&z.recipient_pubkey, 64)
            || z.amount_msat <= 0
            || !seen_payment_hashes.insert(z.payment_hash.clone())
            || !seen_receipt_event_ids.insert(z.receipt_event_id.to_ascii_lowercase())
        {
            return Err(export_err(
                trace_id,
                "invalid or duplicate zap_receipt_payments entry in bundle",
            ));
        }
    }

    let validated_profile = if let Some(ref prof) = bundle.payload.community_profile_config {
        let canonical_wss =
            canonicalize_wss_relay_url(&bundle.payload.canonical_wss_url, trace_id).map_err(
                |_| export_err(trace_id, "bundle canonical_wss_url is not a valid wss:// URL"),
            )?;
        let wss_authority = canonical_wss
            .strip_prefix("wss://")
            .and_then(|rest| rest.split('/').next())
            .unwrap_or("");
        let wss_host = wss_authority
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();

        let display_name = validate_profile_text_field(&prof.display_name, 1, 64, false)
            .map_err(|_| {
                export_err(
                    trace_id,
                    "invalid community_profile_config display_name in bundle",
                )
            })?;
        let description = validate_profile_text_field(&prof.description, 0, 500, true)
            .map_err(|_| {
                export_err(
                    trace_id,
                    "invalid community_profile_config description in bundle",
                )
            })?;
        let welcome_message = validate_profile_text_field(&prof.welcome_message, 0, 500, true)
            .map_err(|_| {
                export_err(
                    trace_id,
                    "invalid community_profile_config welcome_message in bundle",
                )
            })?;
        let contact = validate_profile_text_field(&prof.contact, 0, 128, false).map_err(|_| {
            export_err(
                trace_id,
                "invalid community_profile_config contact in bundle",
            )
        })?;
        let Some(default_language) = validate_bcp47_language_tag(&prof.default_language) else {
            return Err(export_err(
                trace_id,
                "invalid community_profile_config default_language in bundle",
            ));
        };
        let Some(default_currency) = validate_currency_code(&prof.default_currency) else {
            return Err(export_err(
                trace_id,
                "invalid community_profile_config default_currency in bundle",
            ));
        };
        if !is_canonical_lower_hex(&prof.updated_by_pubkey, 64) || prof.updated_at_unix < 0 {
            return Err(export_err(
                trace_id,
                "invalid community_profile_config updated_by_pubkey or timestamp in bundle",
            ));
        }

        let raw_cats: Vec<String> = serde_json::from_str(&prof.market_categories_json)
            .map_err(|_| {
                export_err(
                    trace_id,
                    "invalid community_profile_config market_categories_json in bundle",
                )
            })?;
        let validated_cats = validate_community_market_categories(&raw_cats, trace_id).map_err(
            |_| {
                export_err(
                    trace_id,
                    "community_profile_config market_categories failed validation in bundle",
                )
            },
        )?;
        let market_categories_json = serde_json::to_string(&validated_cats).map_err(|_| {
            export_err(
                trace_id,
                "failed serializing validated market_categories_json",
            )
        })?;

        let raw_pins: Vec<String> = serde_json::from_str(&prof.pinned_announcement_ids_json)
            .map_err(|_| {
                export_err(
                    trace_id,
                    "invalid community_profile_config pinned_announcement_ids_json in bundle",
                )
            })?;
        if raw_pins.len() > 2 {
            return Err(export_err(
                trace_id,
                "community_profile_config pinned_announcement_ids exceeds max 2",
            ));
        }
        let mut seen_pins = HashSet::with_capacity(2);
        let mut sanitized_pins = Vec::with_capacity(raw_pins.len());
        for pin_id in raw_pins {
            if !is_canonical_lower_hex(&pin_id, 64) || !seen_pins.insert(pin_id.clone()) {
                return Err(export_err(
                    trace_id,
                    "invalid or duplicate pinned_announcement_ids entry in bundle",
                ));
            }
            if !tombstoned_events.contains(&pin_id) {
                sanitized_pins.push(pin_id);
            }
        }
        let pinned_announcement_ids_json =
            serde_json::to_string(&sanitized_pins).map_err(|_| {
                export_err(
                    trace_id,
                    "failed serializing sanitized pinned_announcement_ids_json",
                )
            })?;

        let avatar_validated = validate_imported_profile_media_url(
            prof.avatar_image_url.as_deref(),
            &wss_host,
            &tombstoned_blobs,
            &denylisted_blobs,
            trace_id,
        )?;
        let banner_validated = validate_imported_profile_media_url(
            prof.banner_image_url.as_deref(),
            &wss_host,
            &tombstoned_blobs,
            &denylisted_blobs,
            trace_id,
        )?;
        if let (Some((_, ref avatar_host)), Some((_, ref banner_host))) =
            (&avatar_validated, &banner_validated)
        {
            if avatar_host != banner_host {
                return Err(export_err(
                    trace_id,
                    "community_profile_config avatar and banner URLs must pin the same Blossom host",
                ));
            }
        }

        Some(ValidatedImportedCommunityProfile {
            display_name,
            description,
            welcome_message,
            contact,
            default_language,
            default_currency,
            tourist_can_post_general: prof.tourist_can_post_general,
            market_categories_json,
            avatar_image_url: avatar_validated.map(|(u, _)| u),
            banner_image_url: banner_validated.map(|(u, _)| u),
            pinned_announcement_ids_json,
            updated_by_pubkey: prof.updated_by_pubkey.clone(),
            updated_at_unix: prof.updated_at_unix,
        })
    } else {
        None
    };

    let mut verified_blobs: Vec<(&ExportedBlobIndexEntry, Vec<u8>)> = Vec::new();
    let mut skipped_tombstoned_blobs = 0usize;
    for entry in &bundle.payload.blossom_index {
        let norm_sha = entry.sha256.to_ascii_lowercase();
        if !is_canonical_lower_hex(&norm_sha, 64) || norm_sha != entry.sha256 {
            return Err(export_err(trace_id, "non-canonical blob sha256 in bundle"));
        }
        if entry.storage_class == MediaClass::ClassB2 && entry.uploader_pubkey.is_some() {
            return Err(export_err(
                trace_id,
                "Class B-2 blob violated uploader_pubkey == null during Sovereign Import",
            ));
        }
        if !is_allowed_export_mime(entry.storage_class, &entry.mime) {
            return Err(export_err(trace_id, "disallowed Blossom MIME type in bundle"));
        }
        if tombstoned_blobs.contains(&norm_sha) || denylisted_blobs.contains(&norm_sha) {
            skipped_tombstoned_blobs += 1;
            continue;
        }
        let hex_payload = bundle
            .payload
            .blossom_blobs_hex
            .get(&entry.sha256)
            .ok_or_else(|| export_err(trace_id, "blossom_index entry missing payload bytes"))?;
        let raw_bytes = hex::decode(hex_payload)
            .map_err(|_| export_err(trace_id, "malformed blob hex payload"))?;
        if raw_bytes.len() as u64 != entry.size_bytes {
            return Err(export_err(
                trace_id,
                "blob payload length disagrees with blossom_index size_bytes",
            ));
        }
        if sha256_hex(&raw_bytes) != entry.sha256 {
            return Err(DomainError::new(
                ErrorCode::BlossomHashMismatch,
                "relay-server::sovereign_export",
                trace_id,
            ));
        }
        verified_blobs.push((entry, raw_bytes));
    }

    // 5. Commit atomically inside a dual-engine transaction (purging pre-existing tombstoned/denylisted target rows!)
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| export_err(trace_id, "failed starting Sovereign Import transaction"))?;

    for t in &bundle.payload.tombstones {
        record_tombstone_in_tx(
            &mut tx,
            t.artifact_type,
            &t.artifact_id,
            t.purged_at_unix,
            &t.reason_code,
            trace_id,
        )
        .await?;
    }

    // Purge any pre-existing target DB rows covered by tombstones or denylist (`SEC-P4S1-10`)
    for ev_id in &tombstoned_events {
        tx.execute(
            "DELETE FROM nostr_events WHERE lower(id) = ?1",
            &[BindParam::Text(ev_id)],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed purging tombstoned target event"))?;
    }
    for blob_sha in tombstoned_blobs.union(&denylisted_blobs) {
        tx.execute(
            "DELETE FROM blossom_blobs WHERE lower(sha256) = ?1",
            &[BindParam::Text(blob_sha)],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed purging tombstoned/denylisted target blob"))?;
    }

    for d in &bundle.payload.denylist_sha256 {
        let norm_sha = d.sha256.to_ascii_lowercase();
        tx.execute(
            "INSERT INTO blossom_denylist (sha256, reason_code, added_at_unix) \
             VALUES (?1, ?2, ?3) \
             ON CONFLICT (sha256) DO NOTHING",
            &[
                BindParam::Text(&norm_sha),
                BindParam::Text(&d.reason_code),
                BindParam::I64(d.added_at_unix),
            ],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed importing blossom_denylist"))?;
    }

    for m in &bundle.payload.governance_state {
        let roles_json = serde_json::to_string(&m.roles)
            .map_err(|_| export_err(trace_id, "failed serializing member roles"))?;
        let cohorts_json = serde_json::to_string(&m.enrolled_cohorts)
            .map_err(|_| export_err(trace_id, "failed serializing member cohorts"))?;
        tx.execute(
            "INSERT INTO community_members \
             (pubkey_hex64, roles_json, enrolled_cohorts_json, pinned_payout_target, payout_target_updated_at_unix, delegated_shop_pubkey, admitted_at_unix, updated_at_unix, is_banned) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT (pubkey_hex64) DO UPDATE SET \
             roles_json = excluded.roles_json, \
             enrolled_cohorts_json = excluded.enrolled_cohorts_json, \
             pinned_payout_target = excluded.pinned_payout_target, \
             payout_target_updated_at_unix = excluded.payout_target_updated_at_unix, \
             delegated_shop_pubkey = excluded.delegated_shop_pubkey, \
             admitted_at_unix = excluded.admitted_at_unix, \
             updated_at_unix = excluded.updated_at_unix, \
             is_banned = excluded.is_banned",
            &[
                BindParam::Text(&m.pubkey_hex64),
                BindParam::Text(&roles_json),
                BindParam::Text(&cohorts_json),
                BindParam::OptText(m.pinned_payout_target.as_deref()),
                BindParam::OptI64(m.payout_target_updated_at_unix),
                BindParam::OptText(m.delegated_shop_pubkey.as_deref()),
                BindParam::I64(m.admitted_at_unix),
                BindParam::I64(m.updated_at_unix),
                BindParam::I32(i32::from(m.is_banned)),
            ],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed importing community_members"))?;
    }

    for (ev, exp) in &verified_events {
        let tags_json = serde_json::to_string(&ev.tags)
            .map_err(|_| export_err(trace_id, "failed serializing event tags"))?;
        let scope = resolved_event_scopes.get(&ev.id).cloned().flatten();
        tx.execute(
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
                BindParam::OptI64(*exp),
            ],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed importing nostr_events"))?;
    }

    // SEC-P5S2-SPEC-04: Atomic pre-DELETE across all 3 unique keys + plain INSERT preserves
    // 100% SQLite/PostgreSQL parity after pre-tx intra-bundle uniqueness verification!
    for (h, rename_count_i32) in &validated_handles {
        tx.execute(
            "DELETE FROM community_handles \
             WHERE handle_normalized = ?1 OR handle_skeleton = ?2 \
                OR (pubkey_hex64 = ?3 AND profile_slot = ?4)",
            &[
                BindParam::Text(&h.handle_normalized),
                BindParam::Text(&h.handle_skeleton),
                BindParam::Text(&h.pubkey_hex64),
                BindParam::Text(&h.profile_slot),
            ],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed clearing conflicting community_handles row"))?;

        tx.execute(
            "INSERT INTO community_handles \
             (handle_normalized, handle_skeleton, confusable_skeleton, pubkey_hex64, profile_slot, \
              status, lnurl_domain, lnurl_nostr_pubkey, reserved_until_unix, rename_count_30d, \
              last_renamed_at_unix, created_at_unix, updated_at_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            &[
                BindParam::Text(&h.handle_normalized),
                BindParam::Text(&h.handle_skeleton),
                BindParam::Text(&h.confusable_skeleton),
                BindParam::Text(&h.pubkey_hex64),
                BindParam::Text(&h.profile_slot),
                BindParam::Text(&h.status),
                BindParam::Text(&h.lnurl_domain),
                BindParam::OptText(h.lnurl_nostr_pubkey.as_deref()),
                BindParam::OptI64(h.reserved_until_unix),
                BindParam::I32(*rename_count_i32),
                BindParam::OptI64(h.last_renamed_at_unix),
                BindParam::I64(h.created_at_unix),
                BindParam::I64(h.updated_at_unix),
            ],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed importing community_handles"))?;
    }

    for c in &bundle.payload.released_handle_cooldowns {
        tx.execute(
            "INSERT INTO released_handle_cooldowns \
             (handle_skeleton, confusable_skeleton, prior_pubkey_hex64, cooldown_until_unix) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (handle_skeleton) DO UPDATE SET \
             confusable_skeleton = excluded.confusable_skeleton, \
             prior_pubkey_hex64 = excluded.prior_pubkey_hex64, \
             cooldown_until_unix = excluded.cooldown_until_unix",
            &[
                BindParam::Text(&c.handle_skeleton),
                BindParam::Text(&c.confusable_skeleton),
                BindParam::Text(&c.prior_pubkey_hex64),
                BindParam::I64(c.cooldown_until_unix),
            ],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed importing released_handle_cooldowns"))?;
    }

    for z in &bundle.payload.zap_receipt_payments {
        if tombstoned_events.contains(&z.receipt_event_id.to_ascii_lowercase()) {
            continue;
        }
        tx.execute(
            "INSERT INTO zap_receipt_payments \
             (payment_hash, receipt_event_id, target_event_id, recipient_pubkey, amount_msat, created_at_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT DO NOTHING",
            &[
                BindParam::Text(&z.payment_hash),
                BindParam::Text(&z.receipt_event_id),
                BindParam::OptText(z.target_event_id.as_deref()),
                BindParam::Text(&z.recipient_pubkey),
                BindParam::I64(z.amount_msat),
                BindParam::I64(z.created_at_unix),
            ],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed importing zap_receipt_payments"))?;
    }

    if let Some(ref prof) = validated_profile {
        tx.execute(
            "INSERT INTO community_profile_config \
             (id, display_name, description, welcome_message, contact, default_language, \
              default_currency, tourist_can_post_general, market_categories_json, \
              avatar_image_url, banner_image_url, pinned_announcement_ids_json, \
              updated_by_pubkey, updated_at_unix) \
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
             ON CONFLICT (id) DO UPDATE SET \
             display_name = excluded.display_name, \
             description = excluded.description, \
             welcome_message = excluded.welcome_message, \
             contact = excluded.contact, \
             default_language = excluded.default_language, \
             default_currency = excluded.default_currency, \
             tourist_can_post_general = excluded.tourist_can_post_general, \
             market_categories_json = excluded.market_categories_json, \
             avatar_image_url = excluded.avatar_image_url, \
             banner_image_url = excluded.banner_image_url, \
             pinned_announcement_ids_json = excluded.pinned_announcement_ids_json, \
             updated_by_pubkey = excluded.updated_by_pubkey, \
             updated_at_unix = excluded.updated_at_unix",
            &[
                BindParam::Text(&prof.display_name),
                BindParam::Text(&prof.description),
                BindParam::Text(&prof.welcome_message),
                BindParam::Text(&prof.contact),
                BindParam::Text(&prof.default_language),
                BindParam::Text(&prof.default_currency),
                BindParam::I32(i32::from(prof.tourist_can_post_general)),
                BindParam::Text(&prof.market_categories_json),
                BindParam::OptText(prof.avatar_image_url.as_deref()),
                BindParam::OptText(prof.banner_image_url.as_deref()),
                BindParam::Text(&prof.pinned_announcement_ids_json),
                BindParam::Text(&prof.updated_by_pubkey),
                BindParam::I64(prof.updated_at_unix),
            ],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed importing community_profile_config"))?;
    }

    for (entry, raw_bytes) in &verified_blobs {
        let size_i64 = i64::try_from(entry.size_bytes)
            .map_err(|_| export_err(trace_id, "blob size_bytes exceeds i64::MAX"))?;
        tx.execute(
            "INSERT INTO blossom_blobs \
             (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT (sha256) DO NOTHING",
            &[
                BindParam::Text(&entry.sha256),
                BindParam::Text(media_class_to_db(entry.storage_class)),
                BindParam::Text(&entry.mime),
                BindParam::I64(size_i64),
                BindParam::OptText(entry.uploader_pubkey.as_deref()),
                BindParam::OptText(entry.delete_token_hash.as_deref()),
                BindParam::Text(&entry.scan_status),
                BindParam::I64(entry.created_at_unix),
                BindParam::Bytes(raw_bytes),
            ],
        )
        .await
        .map_err(|_| export_err(trace_id, "failed importing blossom_blobs"))?;
    }

    for entry in &bundle.payload.audit_log_chain {
        let seq_i64 = i64::try_from(entry.seq)
            .map_err(|_| export_err(trace_id, "audit seq exceeds i64::MAX"))?;
        tx.execute(
            "INSERT INTO moderation_audit_log \
             (seq, prev_hash, steward_pubkey, action, target_ref, reason_code, timestamp_unix, entry_hash) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT (seq) DO NOTHING",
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
        .map_err(|_| export_err(trace_id, "failed importing moderation_audit_log"))?;
    }

    tx.commit()
        .await
        .map_err(|_| export_err(trace_id, "failed committing Sovereign Import transaction"))?;

    Ok(ImportSummary {
        imported_members: bundle.payload.governance_state.len(),
        imported_events: verified_events.len(),
        imported_blobs: verified_blobs.len(),
        skipped_tombstoned_events,
        skipped_tombstoned_blobs,
        imported_audit_entries: bundle.payload.audit_log_chain.len(),
    })
}
