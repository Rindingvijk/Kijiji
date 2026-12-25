-- Project_Communty_App — ADR-0007 Amendment 1 Reversible Rollback Drill (PostgreSQL 0005 -> 0004)
-- Tier 1 Immutable Migration Drill Script: NEVER auto-executed in production (R3.6 expand-and-contract).

DROP TABLE IF EXISTS community_map_config;

ALTER TABLE regional_btcmap_merchants DROP COLUMN IF EXISTS accepts_onchain;
ALTER TABLE regional_btcmap_merchants DROP COLUMN IF EXISTS accepts_lightning;
ALTER TABLE regional_btcmap_merchants DROP COLUMN IF EXISTS opening_hours;
ALTER TABLE regional_btcmap_merchants DROP COLUMN IF EXISTS neighborhood;
