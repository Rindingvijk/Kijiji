//! Project_Communty_App — Closed Circular-Economy Relay & Embedded Blossom Server (`ADR-0004` Option B).
//!
//! Tier-1 Fail-Closed Server Modules:
//! - `startup_preflight`: 7-point fail-closed boot gate
//! - `tombstone_ledger`: Immutable Backup Purge Tombstone Ledger
//! - `sovereign_export`: 1-click signed Sovereign Exit Export & fresh-DB round-trip verifier
//! - `live_revocation`: Active WS subscription `CLOSED`-before-`EVENT` teardown
//!
//! Tier-2 Transport Module:
//! - `ws_transport`: Axum HTTP/WebSocket loop, SQLite WAL EventStore, Embedded Blossom (`0` `lopdf` deps)

pub mod live_revocation;
pub mod sovereign_export;
pub mod startup_preflight;
pub mod tombstone_ledger;
pub mod ws_transport;
