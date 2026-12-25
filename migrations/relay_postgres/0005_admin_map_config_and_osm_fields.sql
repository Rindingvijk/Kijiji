-- Project_Communty_App — ADR-0007 Amendment 1 & ADR-0006 Amendment 5 Expand-Only Migration:
-- Dynamic Community Map Configuration & OpenStreetMap Overpass Merchant Fields
-- Tier 1 Immutable Migration: Reversible PostgreSQL parity with `migrations/relay_sqlite/0005_admin_map_config_and_osm_fields.sql`.

CREATE TABLE IF NOT EXISTS community_map_config (
    id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
    center_lat_e5 INTEGER NOT NULL CHECK (center_lat_e5 >= -8505110 AND center_lat_e5 <= 8505110),
    center_lon_e5 INTEGER NOT NULL CHECK (center_lon_e5 >= -18000000 AND center_lon_e5 <= 18000000),
    radius_meters INTEGER NOT NULL CHECK (radius_meters IN (500, 1000, 5000, 10000)),
    tile_proxy_enabled INTEGER NOT NULL DEFAULT 1 CHECK (tile_proxy_enabled IN (0, 1)),
    osm_sync_enabled INTEGER NOT NULL DEFAULT 1 CHECK (osm_sync_enabled IN (0, 1)),
    last_osm_sync_unix BIGINT,
    updated_at_unix BIGINT NOT NULL,
    updated_by_pubkey TEXT NOT NULL CHECK (length(updated_by_pubkey) = 64)
);

ALTER TABLE regional_btcmap_merchants ADD COLUMN IF NOT EXISTS neighborhood TEXT NOT NULL DEFAULT '';
ALTER TABLE regional_btcmap_merchants ADD COLUMN IF NOT EXISTS opening_hours TEXT NOT NULL DEFAULT '';
ALTER TABLE regional_btcmap_merchants ADD COLUMN IF NOT EXISTS accepts_lightning INTEGER NOT NULL DEFAULT 0 CHECK (accepts_lightning IN (0, 1));
ALTER TABLE regional_btcmap_merchants ADD COLUMN IF NOT EXISTS accepts_onchain INTEGER NOT NULL DEFAULT 0 CHECK (accepts_onchain IN (0, 1));
