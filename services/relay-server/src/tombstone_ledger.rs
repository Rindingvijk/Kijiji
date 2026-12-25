//! Tier-1 Immutable Backup Purge Tombstone Ledger (`ADR-0004` §4.1, `NEG-11`, `SEC-P4S1-10`, `CR-P4S1-01`).
//!
//! Enforces canonical 64-char lowercase hex on all `artifact_id`s (preventing case-variant
//! resurrections) and supports atomic dual-engine transactions (`SQLite WAL` and `PostgreSQL 16+`)
//! alongside blob/event deletion.

use crate::db::{BindParam, RelayDbPoolRef, RelayDbTx};
use core_custody::is_canonical_lower_hex;
use core_types::{DomainError, ErrorCode};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TombstoneArtifactType {
    Event,
    Blob,
}

impl TombstoneArtifactType {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Event => "event",
            Self::Blob => "blob",
        }
    }

    pub fn from_db_str(raw: &str, trace_id: &str) -> Result<Self, DomainError> {
        match raw {
            "event" => Ok(Self::Event),
            "blob" => Ok(Self::Blob),
            _ => Err(DomainError::new(
                ErrorCode::ExportBundleIntegrityFailed,
                "relay-server::tombstone_ledger",
                trace_id,
            )
            .with_detail("unknown tombstone artifact_type")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneEntry {
    pub artifact_type: TombstoneArtifactType,
    pub artifact_id: String,
    pub purged_at_unix: i64,
    pub reason_code: String,
}

fn normalize_tombstone_id(artifact_id: &str, trace_id: &str) -> Result<String, DomainError> {
    let lower = artifact_id.to_ascii_lowercase();
    if !is_canonical_lower_hex(&lower, 64) {
        return Err(DomainError::new(
            ErrorCode::ExportBundleIntegrityFailed,
            "relay-server::tombstone_ledger",
            trace_id,
        )
        .with_detail("tombstone artifact_id must be canonical 64-char hex"));
    }
    Ok(lower)
}

/// Persists an immutable purge tombstone inside an active dual-engine transaction (`CR-P4S1-01`).
pub async fn record_tombstone_in_tx(
    tx: &mut RelayDbTx<'_>,
    artifact_type: TombstoneArtifactType,
    artifact_id: &str,
    purged_at_unix: i64,
    reason_code: &str,
    trace_id: &str,
) -> Result<(), DomainError> {
    let norm_id = normalize_tombstone_id(artifact_id, trace_id)?;
    tx.execute(
        "INSERT INTO backup_tombstone_ledger \
         (artifact_type, artifact_id, purged_at_unix, reason_code) \
         VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT (artifact_type, artifact_id) DO NOTHING",
        &[
            BindParam::Text(artifact_type.as_db_str()),
            BindParam::Text(&norm_id),
            BindParam::I64(purged_at_unix),
            BindParam::Text(reason_code),
        ],
    )
    .await
    .map_err(|_| {
        DomainError::new(
            ErrorCode::ExportBundleIntegrityFailed,
            "relay-server::tombstone_ledger",
            trace_id,
        )
        .with_detail("failed writing tombstone entry inside transaction")
    })?;
    Ok(())
}

/// Persists an immutable purge tombstone (idempotent on duplicate artifact).
pub async fn record_tombstone<'a>(
    pool: impl Into<RelayDbPoolRef<'a>>,
    artifact_type: TombstoneArtifactType,
    artifact_id: &str,
    purged_at_unix: i64,
    reason_code: &str,
    trace_id: &str,
) -> Result<(), DomainError> {
    let pool = pool.into();
    let mut tx = pool.begin().await.map_err(|_| {
        DomainError::new(
            ErrorCode::ExportBundleIntegrityFailed,
            "relay-server::tombstone_ledger",
            trace_id,
        )
    })?;
    record_tombstone_in_tx(
        &mut tx,
        artifact_type,
        artifact_id,
        purged_at_unix,
        reason_code,
        trace_id,
    )
    .await?;
    tx.commit().await.map_err(|_| {
        DomainError::new(
            ErrorCode::ExportBundleIntegrityFailed,
            "relay-server::tombstone_ledger",
            trace_id,
        )
    })?;
    Ok(())
}

/// Returns `true` if the canonical lowercase artifact ID has been permanently tombstoned
/// inside an active write transaction (`SEC-SF-05`).
pub async fn is_tombstoned_in_tx(
    tx: &mut RelayDbTx<'_>,
    artifact_type: TombstoneArtifactType,
    artifact_id: &str,
    trace_id: &str,
) -> Result<bool, DomainError> {
    let norm_id = normalize_tombstone_id(artifact_id, trace_id)?;
    let row = tx
        .fetch_optional(
            "SELECT 1 FROM backup_tombstone_ledger \
             WHERE artifact_type = ?1 AND lower(artifact_id) = ?2 LIMIT 1",
            &[
                BindParam::Text(artifact_type.as_db_str()),
                BindParam::Text(&norm_id),
            ],
        )
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::ExportBundleIntegrityFailed,
                "relay-server::tombstone_ledger",
                trace_id,
            )
            .with_detail("failed querying backup_tombstone_ledger inside transaction")
        })?;
    Ok(row.is_some())
}

/// Returns `true` if the canonical lowercase artifact ID has been permanently tombstoned.
pub async fn is_tombstoned<'a>(
    pool: impl Into<RelayDbPoolRef<'a>>,
    artifact_type: TombstoneArtifactType,
    artifact_id: &str,
    trace_id: &str,
) -> Result<bool, DomainError> {
    let pool = pool.into();
    let norm_id = normalize_tombstone_id(artifact_id, trace_id)?;
    let row = pool
        .fetch_optional(
            "SELECT 1 FROM backup_tombstone_ledger \
             WHERE artifact_type = ?1 AND lower(artifact_id) = ?2 LIMIT 1",
            &[
                BindParam::Text(artifact_type.as_db_str()),
                BindParam::Text(&norm_id),
            ],
        )
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::ExportBundleIntegrityFailed,
                "relay-server::tombstone_ledger",
                trace_id,
            )
            .with_detail("failed querying backup_tombstone_ledger")
        })?;
    Ok(row.is_some())
}

/// Lists all tombstones in deterministic `(artifact_type, artifact_id)` order.
pub async fn list_tombstones<'a>(
    pool: impl Into<RelayDbPoolRef<'a>>,
    trace_id: &str,
) -> Result<Vec<TombstoneEntry>, DomainError> {
    let pool = pool.into();
    let rows = pool
        .fetch_all(
            "SELECT artifact_type, artifact_id, purged_at_unix, reason_code \
             FROM backup_tombstone_ledger \
             ORDER BY artifact_type ASC, artifact_id ASC",
            &[],
        )
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::ExportBundleIntegrityFailed,
                "relay-server::tombstone_ledger",
                trace_id,
            )
        })?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let decode_err = |_| {
            DomainError::new(
                ErrorCode::ExportBundleIntegrityFailed,
                "relay-server::tombstone_ledger",
                trace_id,
            )
            .with_detail("failed decoding backup_tombstone_ledger row")
        };
        let raw_type = row.try_get_string("artifact_type").map_err(decode_err)?;
        let raw_id = row.try_get_string("artifact_id").map_err(decode_err)?;
        out.push(TombstoneEntry {
            artifact_type: TombstoneArtifactType::from_db_str(&raw_type, trace_id)?,
            artifact_id: normalize_tombstone_id(&raw_id, trace_id)?,
            purged_at_unix: row.try_get_i64("purged_at_unix").map_err(decode_err)?,
            reason_code: row.try_get_string("reason_code").map_err(decode_err)?,
        });
    }
    Ok(out)
}
