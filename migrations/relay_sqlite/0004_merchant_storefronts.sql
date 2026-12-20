-- Project_Communty_App — ADR-0007 Slice 1 Expand-Only Migration: Verified Merchant Storefronts & Regional BTCMap Cache
-- Tier 1 Immutable Migration: Reversible SQLite WAL parity with `migrations/relay_postgres/0004_merchant_storefronts.sql`.
-- Preserves strict Zero-GPS isolation across all Nostr events by isolating opted-in public VerifiedMerchant storefront
-- coordinates (fixed-point 5-decimal lat_e5/lon_e5) and read-only regional BTCMap cache rows in dedicated tables.

CREATE TABLE IF NOT EXISTS verified_merchant_storefronts (
    merchant_pubkey TEXT PRIMARY KEY NOT NULL CHECK (length(merchant_pubkey) = 64),
    community_slug TEXT NOT NULL CHECK (length(community_slug) >= 3 AND length(community_slug) <= 48),
    public_shop_lat_e5 INTEGER NOT NULL CHECK (public_shop_lat_e5 >= -8505110 AND public_shop_lat_e5 <= 8505110),
    public_shop_lon_e5 INTEGER NOT NULL CHECK (public_shop_lon_e5 >= -18000000 AND public_shop_lon_e5 <= 18000000),
    landmark_label TEXT NOT NULL CHECK (length(landmark_label) >= 1 AND length(landmark_label) <= 96),
    shop_name TEXT NOT NULL DEFAULT '',
    shop_category TEXT NOT NULL DEFAULT 'merchant',
    publish_public_pin INTEGER NOT NULL DEFAULT 0 CHECK (publish_public_pin IN (0, 1)),
    osm_node_id INTEGER,
    osm_sync_consent INTEGER NOT NULL DEFAULT 0 CHECK (osm_sync_consent IN (0, 1)),
    updated_at_unix INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_verified_merchant_storefronts_slug
    ON verified_merchant_storefronts (community_slug);

CREATE TABLE IF NOT EXISTS regional_btcmap_merchants (
    btcmap_id TEXT PRIMARY KEY NOT NULL CHECK (length(btcmap_id) >= 1 AND length(btcmap_id) <= 64),
    name TEXT NOT NULL CHECK (length(name) >= 1 AND length(name) <= 96),
    category TEXT NOT NULL CHECK (length(category) >= 1 AND length(category) <= 32),
    lat_e5 INTEGER NOT NULL CHECK (lat_e5 >= -8505110 AND lat_e5 <= 8505110),
    lon_e5 INTEGER NOT NULL CHECK (lon_e5 >= -18000000 AND lon_e5 <= 18000000),
    osm_node_id INTEGER,
    verified_by_community INTEGER NOT NULL DEFAULT 0 CHECK (verified_by_community IN (0, 1)),
    synced_at_unix INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_regional_btcmap_merchants_synced
    ON regional_btcmap_merchants (synced_at_unix);
