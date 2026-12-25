-- Project_Communty_App — ADR-0007 Amendment 1 Reversible Rollback Drill (SQLite WAL 0005 -> 0004)
-- Tier 1 Immutable Migration Drill Script: NEVER auto-executed in production (R3.6 expand-and-contract).
-- Rebuilds `regional_btcmap_merchants` back to 0004 schema cleanly because SQLite rejects DROP COLUMN on CHECK-constrained columns.

DROP TABLE IF EXISTS community_map_config;

CREATE TABLE regional_btcmap_merchants_0004 (
    btcmap_id TEXT PRIMARY KEY NOT NULL CHECK (length(btcmap_id) >= 1 AND length(btcmap_id) <= 64),
    name TEXT NOT NULL CHECK (length(name) >= 1 AND length(name) <= 96),
    category TEXT NOT NULL CHECK (length(category) >= 1 AND length(category) <= 32),
    lat_e5 INTEGER NOT NULL CHECK (lat_e5 >= -8505110 AND lat_e5 <= 8505110),
    lon_e5 INTEGER NOT NULL CHECK (lon_e5 >= -18000000 AND lon_e5 <= 18000000),
    osm_node_id INTEGER,
    verified_by_community INTEGER NOT NULL DEFAULT 0 CHECK (verified_by_community IN (0, 1)),
    synced_at_unix INTEGER NOT NULL
);

INSERT INTO regional_btcmap_merchants_0004
    (btcmap_id, name, category, lat_e5, lon_e5, osm_node_id, verified_by_community, synced_at_unix)
SELECT
    btcmap_id, name, category, lat_e5, lon_e5, osm_node_id, verified_by_community, synced_at_unix
FROM regional_btcmap_merchants;

DROP INDEX IF EXISTS idx_regional_btcmap_merchants_synced;
DROP TABLE regional_btcmap_merchants;
ALTER TABLE regional_btcmap_merchants_0004 RENAME TO regional_btcmap_merchants;

CREATE INDEX IF NOT EXISTS idx_regional_btcmap_merchants_synced
    ON regional_btcmap_merchants (synced_at_unix);
