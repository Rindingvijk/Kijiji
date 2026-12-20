//! Project_Communty_App — Closed Circular-Economy Relay & Embedded Blossom Server (`ADR-0004` Option B).
//!
//! Tier-1 Fail-Closed Server Modules:
//! - `admission`: Atomic invite issuance/redemption/revocation, RBAC & `--issue-invite` CLI (`ARCH-M2S2B-001`)
//! - `db`: Explicit dual-storage pool (`SQLite WAL` + live `PostgreSQL 16+`), fail-closed TLS boot gate, 5-state placeholder rewriter
//! - `startup_preflight`: 7-point fail-closed boot gate
//! - `tombstone_ledger`: Immutable Backup Purge Tombstone Ledger
//! - `sovereign_export`: 1-click signed Sovereign Exit Export & fresh-DB round-trip verifier
//! - `live_revocation`: Active WS subscription `CLOSED`-before-`EVENT` teardown
//!
//! Tier-2 Transport Module:
//! - `ws_transport`: Axum HTTP/WebSocket loop, dual-engine EventStore, Embedded Blossom (`0` `lopdf` deps)

pub mod admission;
pub mod db;
pub mod live_revocation;
pub mod map_merchants;
pub mod map_tiles;
pub mod sovereign_export;
pub mod startup_preflight;
pub mod tombstone_ledger;
pub mod ws_transport;
