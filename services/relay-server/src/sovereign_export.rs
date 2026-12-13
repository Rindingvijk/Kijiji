//! Tier-1 Sovereign Exit Export & Fresh-Node Round-Trip Verifier (`ADR-0004` §1, §7 #2, `NEG-11`, `SEC-P4S1-10`, `CR-P4S1-06`).
//!
//! Zero silent `unwrap_or` fallbacks; verifies exact manifest `kind`/`d`-tag/`content`/single-hash-tag,
//! canonical lowercase hex, `size_bytes == raw_bytes.len()`, `NIP-04`/`NIP-70`/`Zero-GPS`/`NIP-40`
//! expiration, `uploader_pubkey == null` on Class B-2, `audit_log_chain`, and unions target + bundle
//! tombstones & denylists while purging any pre-existing target rows covered by imported tombstones!

use crate::tombstone_ledger::{
    list_tombstones, record_tombstone_in_tx, TombstoneArtifactType, TombstoneEntry,
};
use core_custody::{is_canonical_lower_hex, verify_nostr_event_signature, SeparatedKeyVault};
use core_protocol_engine::{
    channel_acl::extract_event_channel_scopes,
    directory_and_gps::enforce_zero_gps_on_event,
    moderation_and_blossom::{sha256_hex, verify_audit_chain, AuditLogEntry},
    nip42::canonicalize_wss_relay_url,
    nip57::{parse_addressable_coord, KIND_ZAP_RECEIPT},
    scope_firewall::validate_outbound_scope,
};
use core_types::{
    CommunityRole, DomainError, ErrorCode, MediaClass, NostrEventEnvelope, RelayScope,
};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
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
    pub audit_log_chain: Vec<AuditLogEntry>,
    pub tombstones: Vec<TombstoneEntry>,
}

/// Complete 1-click signed Sovereign Exit Export bundle (`manifest.json` + `manifest.sig`).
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

/// Exports the full community state from SQLite WAL into a signed Sovereign Exit Bundle.
pub async fn export_community_bundle(
    pool: &SqlitePool,
    community_slug: &str,
    canonical_wss_url: &str,
    signer: &SeparatedKeyVault,
    exported_at_unix: i64,
    trace_id: &str,
) -> Result<SovereignExportBundle, DomainError> {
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
    let deny_rows = sqlx::query(
        "SELECT sha256, reason_code, added_at_unix FROM blossom_denylist ORDER BY sha256 ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| export_err(trace_id, "failed querying blossom_denylist"))?;
    let mut denylist_sha256 = Vec::with_capacity(deny_rows.len());
    let mut denylisted_set = HashSet::new();
    for row in deny_rows {
        let sha: String = row.get::<String, _>("sha256").to_ascii_lowercase();
        if !is_canonical_lower_hex(&sha, 64) {
            return Err(export_err(trace_id, "non-canonical denylist sha256"));
        }
        denylisted_set.insert(sha.clone());
        denylist_sha256.push(ExportedDenylistEntry {
            sha256: sha,
            reason_code: row.get("reason_code"),
            added_at_unix: row.get("added_at_unix"),
        });
    }

    // 1. Events (deterministic order, excluding ephemeral kinds, tombstoned IDs, & expired NIP-40 events)
    let event_rows = sqlx::query(
        "SELECT id, pubkey, created_at, kind, tags_json, content, sig, channel_scope, expiration_unix \
         FROM nostr_events \
         WHERE kind NOT IN (22242, 27235) \
           AND (expiration_unix IS NULL OR expiration_unix > ?1) \
         ORDER BY created_at ASC, id ASC",
    )
    .bind(exported_at_unix)
    .fetch_all(pool)
    .await
    .map_err(|_| export_err(trace_id, "failed querying nostr_events"))?;

    let mut events = Vec::with_capacity(event_rows.len());
    let mut event_channel_scopes = BTreeMap::new();
    for row in event_rows {
        let id: String = row.get("id");
        if tombstoned_events.contains(&id.to_ascii_lowercase()) {
            continue;
        }
        let tags_json: String = row.get("tags_json");
        let tags: Vec<Vec<String>> = serde_json::from_str(&tags_json)
            .map_err(|_| export_err(trace_id, "corrupted event tags_json"))?;
        let kind_i64: i64 = row.get("kind");
        let kind = u16::try_from(kind_i64)
            .map_err(|_| export_err(trace_id, "out-of-range event kind"))?;
        let channel_scope: Option<String> = row.get("channel_scope");
        if let Some(sc) = channel_scope {
            if !sc.trim().is_empty() {
                event_channel_scopes.insert(id.clone(), sc);
            }
        }
        events.push(NostrEventEnvelope {
            id,
            pubkey: row.get("pubkey"),
            created_at: row.get("created_at"),
            kind,
            tags,
            content: row.get("content"),
            sig: row.get("sig"),
        });
    }

    // 2. Blossom blobs & index (STRICT Class B-2 `uploader_pubkey == null` & exact `size_bytes` check!)
    let blob_rows = sqlx::query(
        "SELECT sha256, storage_class, mime, size_bytes, uploader_pubkey, \
         delete_token_hash, scan_status, created_at_unix, payload \
         FROM blossom_blobs ORDER BY sha256 ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| export_err(trace_id, "failed querying blossom_blobs"))?;

    let mut blossom_index = Vec::new();
    let mut blossom_blobs_hex = BTreeMap::new();
    for row in blob_rows {
        let sha: String = row.get::<String, _>("sha256").to_ascii_lowercase();
        if !is_canonical_lower_hex(&sha, 64) {
            return Err(export_err(trace_id, "non-canonical blob sha256 in DB"));
        }
        if tombstoned_blobs.contains(&sha) || denylisted_set.contains(&sha) {
            continue;
        }
        let raw_class: String = row.get("storage_class");
        let storage_class = parse_media_class(&raw_class, trace_id)?;
        let uploader_pubkey: Option<String> = row.get("uploader_pubkey");
        if storage_class == MediaClass::ClassB2 && uploader_pubkey.is_some() {
            return Err(export_err(
                trace_id,
                "Class B-2 blob violated uploader_pubkey == null invariant on export",
            ));
        }
        let size_i64: i64 = row.get("size_bytes");
        let size_bytes = u64::try_from(size_i64)
            .map_err(|_| export_err(trace_id, "negative blob size_bytes in DB"))?;
        let payload_bytes: Vec<u8> = row.get("payload");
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
            mime: row.get("mime"),
            size_bytes,
            uploader_pubkey,
            delete_token_hash: row.get("delete_token_hash"),
            scan_status: row.get("scan_status"),
            created_at_unix: row.get("created_at_unix"),
        });
    }

    // 3. Governance member roster
    let member_rows = sqlx::query(
        "SELECT pubkey_hex64, roles_json, enrolled_cohorts_json, pinned_payout_target, \
         payout_target_updated_at_unix, delegated_shop_pubkey, admitted_at_unix, updated_at_unix, is_banned \
         FROM community_members ORDER BY pubkey_hex64 ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| export_err(trace_id, "failed querying community_members"))?;
    let mut governance_state = Vec::with_capacity(member_rows.len());
    for row in member_rows {
        let roles_json: String = row.get("roles_json");
        let cohorts_json: String = row.get("enrolled_cohorts_json");
        let roles: Vec<CommunityRole> = serde_json::from_str(&roles_json)
            .map_err(|_| export_err(trace_id, "corrupted roles_json"))?;
        let enrolled_cohorts: Vec<String> = serde_json::from_str(&cohorts_json)
            .map_err(|_| export_err(trace_id, "corrupted enrolled_cohorts_json"))?;
        let banned_i64: i64 = row.get("is_banned");
        governance_state.push(ExportedMemberRecord {
            pubkey_hex64: row.get("pubkey_hex64"),
            roles,
            enrolled_cohorts,
            pinned_payout_target: row.get("pinned_payout_target"),
            payout_target_updated_at_unix: row.get("payout_target_updated_at_unix"),
            delegated_shop_pubkey: row.get("delegated_shop_pubkey"),
            admitted_at_unix: row.get("admitted_at_unix"),
            updated_at_unix: row.get("updated_at_unix"),
            is_banned: banned_i64 != 0,
        });
    }

    // 3b. Community handles, released handle cooldowns, and zap receipt payment dedup records (`SEC-P4S5-10`)
    let handle_rows = sqlx::query(
        "SELECT handle_normalized, handle_skeleton, confusable_skeleton, pubkey_hex64, profile_slot, \
         status, lnurl_domain, lnurl_nostr_pubkey, reserved_until_unix, rename_count_30d, \
         last_renamed_at_unix, created_at_unix, updated_at_unix \
         FROM community_handles ORDER BY handle_normalized ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| export_err(trace_id, "failed querying community_handles"))?;
    let mut community_handles = Vec::with_capacity(handle_rows.len());
    for row in handle_rows {
        community_handles.push(ExportedCommunityHandleRecord {
            handle_normalized: row.get("handle_normalized"),
            handle_skeleton: row.get("handle_skeleton"),
            confusable_skeleton: row.get("confusable_skeleton"),
            pubkey_hex64: row.get("pubkey_hex64"),
            profile_slot: row.get("profile_slot"),
            status: row.get("status"),
            lnurl_domain: row.get("lnurl_domain"),
            lnurl_nostr_pubkey: row.get("lnurl_nostr_pubkey"),
            reserved_until_unix: row.get("reserved_until_unix"),
            rename_count_30d: row.get("rename_count_30d"),
            last_renamed_at_unix: row.get("last_renamed_at_unix"),
            created_at_unix: row.get("created_at_unix"),
            updated_at_unix: row.get("updated_at_unix"),
        });
    }

    let cooldown_rows = sqlx::query(
        "SELECT handle_skeleton, confusable_skeleton, prior_pubkey_hex64, cooldown_until_unix \
         FROM released_handle_cooldowns ORDER BY handle_skeleton ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| export_err(trace_id, "failed querying released_handle_cooldowns"))?;
    let mut released_handle_cooldowns = Vec::with_capacity(cooldown_rows.len());
    for row in cooldown_rows {
        released_handle_cooldowns.push(ExportedReleasedHandleCooldownRecord {
            handle_skeleton: row.get("handle_skeleton"),
            confusable_skeleton: row.get("confusable_skeleton"),
            prior_pubkey_hex64: row.get("prior_pubkey_hex64"),
            cooldown_until_unix: row.get("cooldown_until_unix"),
        });
    }

    let zap_rows = sqlx::query(
        "SELECT payment_hash, receipt_event_id, target_event_id, recipient_pubkey, amount_msat, created_at_unix \
         FROM zap_receipt_payments ORDER BY payment_hash ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| export_err(trace_id, "failed querying zap_receipt_payments"))?;
    let mut zap_receipt_payments = Vec::with_capacity(zap_rows.len());
    for row in zap_rows {
        let receipt_id: String = row.get("receipt_event_id");
        if tombstoned_events.contains(&receipt_id.to_ascii_lowercase()) {
            continue;
        }
        zap_receipt_payments.push(ExportedZapReceiptPaymentRecord {
            payment_hash: row.get("payment_hash"),
            receipt_event_id: receipt_id,
            target_event_id: row.get("target_event_id"),
            recipient_pubkey: row.get("recipient_pubkey"),
            amount_msat: row.get("amount_msat"),
            created_at_unix: row.get("created_at_unix"),
        });
    }

    // 4. Audit log chain
    let audit_rows = sqlx::query(
        "SELECT seq, prev_hash, steward_pubkey, action, target_ref, reason_code, timestamp_unix, entry_hash \
         FROM moderation_audit_log ORDER BY seq ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| export_err(trace_id, "failed querying moderation_audit_log"))?;
    let mut audit_log_chain = Vec::with_capacity(audit_rows.len());
    for row in audit_rows {
        let seq_i64: i64 = row.get("seq");
        let seq = u64::try_from(seq_i64)
            .map_err(|_| export_err(trace_id, "negative audit log seq in DB"))?;
        audit_log_chain.push(AuditLogEntry {
            seq,
            prev_hash: row.get("prev_hash"),
            steward_pubkey: row.get("steward_pubkey"),
            action: row.get("action"),
            target_ref: row.get("target_ref"),
            reason_code: row.get("reason_code"),
            timestamp_unix: row.get("timestamp_unix"),
            entry_hash: row.get("entry_hash"),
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
pub async fn import_community_bundle_into_fresh_db(
    pool: &SqlitePool,
    bundle: &SovereignExportBundle,
    expected_owner_pubkey: &str,
    trace_id: &str,
) -> Result<ImportSummary, DomainError> {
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

    let existing_deny_rows = sqlx::query("SELECT sha256 FROM blossom_denylist")
        .fetch_all(pool)
        .await
        .map_err(|_| export_err(trace_id, "failed querying existing target blossom_denylist"))?;
    let mut denylisted_blobs: HashSet<String> = existing_deny_rows
        .into_iter()
        .map(|r| r.get::<String, _>("sha256").to_ascii_lowercase())
        .collect();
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

    // Validate exported handles, cooldowns, and zap_receipt_payments before committing
    for h in &bundle.payload.community_handles {
        if !is_canonical_lower_hex(&h.pubkey_hex64, 64)
            || !matches!(h.profile_slot.as_str(), "personal" | "shop")
            || !matches!(h.status.as_str(), "reserved_pending_backup" | "active")
            || h.handle_normalized.is_empty()
            || h.handle_skeleton.is_empty()
            || h.confusable_skeleton.is_empty()
        {
            return Err(export_err(trace_id, "invalid community_handles entry in bundle"));
        }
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
    for z in &bundle.payload.zap_receipt_payments {
        if !is_canonical_lower_hex(&z.payment_hash, 64)
            || !is_canonical_lower_hex(&z.receipt_event_id, 64)
            || !is_canonical_lower_hex(&z.recipient_pubkey, 64)
            || z.amount_msat <= 0
            || !seen_payment_hashes.insert(z.payment_hash.clone())
        {
            return Err(export_err(
                trace_id,
                "invalid or duplicate zap_receipt_payments entry in bundle",
            ));
        }
    }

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

    // 5. Commit atomically inside a SQLite WAL transaction (purging pre-existing tombstoned/denylisted target rows!)
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| export_err(trace_id, "failed starting SQLite import transaction"))?;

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
        sqlx::query("DELETE FROM nostr_events WHERE lower(id) = ?1")
            .bind(ev_id)
            .execute(&mut *tx)
            .await
            .map_err(|_| export_err(trace_id, "failed purging tombstoned target event"))?;
    }
    for blob_sha in tombstoned_blobs.union(&denylisted_blobs) {
        sqlx::query("DELETE FROM blossom_blobs WHERE lower(sha256) = ?1")
            .bind(blob_sha)
            .execute(&mut *tx)
            .await
            .map_err(|_| export_err(trace_id, "failed purging tombstoned/denylisted target blob"))?;
    }

    for d in &bundle.payload.denylist_sha256 {
        sqlx::query(
            "INSERT OR IGNORE INTO blossom_denylist (sha256, reason_code, added_at_unix) \
             VALUES (?1, ?2, ?3)",
        )
        .bind(d.sha256.to_ascii_lowercase())
        .bind(&d.reason_code)
        .bind(d.added_at_unix)
        .execute(&mut *tx)
        .await
        .map_err(|_| export_err(trace_id, "failed importing blossom_denylist"))?;
    }

    for m in &bundle.payload.governance_state {
        let roles_json = serde_json::to_string(&m.roles)
            .map_err(|_| export_err(trace_id, "failed serializing member roles"))?;
        let cohorts_json = serde_json::to_string(&m.enrolled_cohorts)
            .map_err(|_| export_err(trace_id, "failed serializing member cohorts"))?;
        sqlx::query(
            "INSERT OR REPLACE INTO community_members \
             (pubkey_hex64, roles_json, enrolled_cohorts_json, pinned_payout_target, payout_target_updated_at_unix, delegated_shop_pubkey, admitted_at_unix, updated_at_unix, is_banned) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&m.pubkey_hex64)
        .bind(roles_json)
        .bind(cohorts_json)
        .bind(&m.pinned_payout_target)
        .bind(m.payout_target_updated_at_unix)
        .bind(&m.delegated_shop_pubkey)
        .bind(m.admitted_at_unix)
        .bind(m.updated_at_unix)
        .bind(if m.is_banned { 1i64 } else { 0i64 })
        .execute(&mut *tx)
        .await
        .map_err(|_| export_err(trace_id, "failed importing community_members"))?;
    }

    for (ev, exp) in &verified_events {
        let tags_json = serde_json::to_string(&ev.tags)
            .map_err(|_| export_err(trace_id, "failed serializing event tags"))?;
        let scope = resolved_event_scopes.get(&ev.id).cloned().flatten();
        sqlx::query(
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
        .bind(*exp)
        .execute(&mut *tx)
        .await
        .map_err(|_| export_err(trace_id, "failed importing nostr_events"))?;
    }

    for h in &bundle.payload.community_handles {
        sqlx::query(
            "INSERT OR REPLACE INTO community_handles \
             (handle_normalized, handle_skeleton, confusable_skeleton, pubkey_hex64, profile_slot, \
              status, lnurl_domain, lnurl_nostr_pubkey, reserved_until_unix, rename_count_30d, \
              last_renamed_at_unix, created_at_unix, updated_at_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )
        .bind(&h.handle_normalized)
        .bind(&h.handle_skeleton)
        .bind(&h.confusable_skeleton)
        .bind(&h.pubkey_hex64)
        .bind(&h.profile_slot)
        .bind(&h.status)
        .bind(&h.lnurl_domain)
        .bind(&h.lnurl_nostr_pubkey)
        .bind(h.reserved_until_unix)
        .bind(h.rename_count_30d)
        .bind(h.last_renamed_at_unix)
        .bind(h.created_at_unix)
        .bind(h.updated_at_unix)
        .execute(&mut *tx)
        .await
        .map_err(|_| export_err(trace_id, "failed importing community_handles"))?;
    }

    for c in &bundle.payload.released_handle_cooldowns {
        sqlx::query(
            "INSERT OR REPLACE INTO released_handle_cooldowns \
             (handle_skeleton, confusable_skeleton, prior_pubkey_hex64, cooldown_until_unix) \
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(&c.handle_skeleton)
        .bind(&c.confusable_skeleton)
        .bind(&c.prior_pubkey_hex64)
        .bind(c.cooldown_until_unix)
        .execute(&mut *tx)
        .await
        .map_err(|_| export_err(trace_id, "failed importing released_handle_cooldowns"))?;
    }

    for z in &bundle.payload.zap_receipt_payments {
        if tombstoned_events.contains(&z.receipt_event_id.to_ascii_lowercase()) {
            continue;
        }
        sqlx::query(
            "INSERT OR IGNORE INTO zap_receipt_payments \
             (payment_hash, receipt_event_id, target_event_id, recipient_pubkey, amount_msat, created_at_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(&z.payment_hash)
        .bind(&z.receipt_event_id)
        .bind(&z.target_event_id)
        .bind(&z.recipient_pubkey)
        .bind(z.amount_msat)
        .bind(z.created_at_unix)
        .execute(&mut *tx)
        .await
        .map_err(|_| export_err(trace_id, "failed importing zap_receipt_payments"))?;
    }

    for (entry, raw_bytes) in &verified_blobs {
        let size_i64 = i64::try_from(entry.size_bytes)
            .map_err(|_| export_err(trace_id, "blob size_bytes exceeds i64::MAX"))?;
        sqlx::query(
            "INSERT OR IGNORE INTO blossom_blobs \
             (sha256, storage_class, mime, size_bytes, uploader_pubkey, delete_token_hash, scan_status, created_at_unix, payload) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&entry.sha256)
        .bind(media_class_to_db(entry.storage_class))
        .bind(&entry.mime)
        .bind(size_i64)
        .bind(&entry.uploader_pubkey)
        .bind(&entry.delete_token_hash)
        .bind(&entry.scan_status)
        .bind(entry.created_at_unix)
        .bind(raw_bytes)
        .execute(&mut *tx)
        .await
        .map_err(|_| export_err(trace_id, "failed importing blossom_blobs"))?;
    }

    for entry in &bundle.payload.audit_log_chain {
        let seq_i64 = i64::try_from(entry.seq)
            .map_err(|_| export_err(trace_id, "audit seq exceeds i64::MAX"))?;
        sqlx::query(
            "INSERT OR IGNORE INTO moderation_audit_log \
             (seq, prev_hash, steward_pubkey, action, target_ref, reason_code, timestamp_unix, entry_hash) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(seq_i64)
        .bind(&entry.prev_hash)
        .bind(&entry.steward_pubkey)
        .bind(&entry.action)
        .bind(&entry.target_ref)
        .bind(&entry.reason_code)
        .bind(entry.timestamp_unix)
        .bind(&entry.entry_hash)
        .execute(&mut *tx)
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
