-- Project_Communty_App — ADR-0007 Slice 1 Reversible Rollback Drill (SQLite WAL 0004 -> 0003)
-- Tier 1 Immutable Migration Drill Script: NEVER auto-executed in production (R3.6 expand-and-contract).

DROP INDEX IF EXISTS idx_regional_btcmap_merchants_synced;
DROP TABLE IF EXISTS regional_btcmap_merchants;
DROP INDEX IF EXISTS idx_verified_merchant_storefronts_slug;
DROP TABLE IF EXISTS verified_merchant_storefronts;
