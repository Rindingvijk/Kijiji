//! Project_Communty_App — Closed Circular-Economy Relay & Embedded Blossom Server (`ADR-0004` Option B).
//!
//! Tier-1 Fail-Closed Server Modules:
//! - `admin_api`: Self-Hosted Kijiji Community Admin Dashboard API (`ADR-0006` §4.3, §12 Amendment 5)
//! - `admission`: Atomic invite issuance/redemption/revocation, RBAC & `--issue-invite` CLI (`ARCH-M2S2B-001`)
//! - `auth_nip98`: Shared Tier-1 `NIP-98`/`BUD-11` verifier & bounded `120 s` replay cache (`CR-ADR6-04`)
//! - `db`: Explicit dual-storage pool (`SQLite WAL` + live `PostgreSQL 16+`), fail-closed TLS boot gate, 5-state placeholder rewriter
//! - `startup_preflight`: 7-point fail-closed boot gate
//! - `tombstone_ledger`: Immutable Backup Purge Tombstone Ledger
//! - `sovereign_export`: 1-click signed Sovereign Exit Export & fresh-DB round-trip verifier
//! - `live_revocation`: Active WS subscription `CLOSED`-before-`EVENT` teardown
//! - `platform_nip05`: Neutral `getkijiji.com` Platform `NIP-05` Registry mode (`PCA_SERVER_MODE=platform_nip05`, `ADR-0006` §18.4, `SEC-FC-11`)
//!
//! Tier-2 Transport Module:
//! - `ws_transport`: Axum HTTP/WebSocket loop, dual-engine EventStore, Embedded Blossom (`0` `lopdf` deps)

pub mod admin_api;
pub mod admission;
pub mod auth_nip98;
pub mod db;
pub mod live_revocation;
pub mod map_merchants;
pub mod map_tiles;
pub mod platform_nip05;
pub mod sovereign_export;
pub mod startup_preflight;
pub mod tombstone_ledger;
pub mod ws_transport;
