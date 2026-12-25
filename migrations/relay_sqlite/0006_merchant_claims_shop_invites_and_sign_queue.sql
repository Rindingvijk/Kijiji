-- Project_Communty_App — ADR-0007 Amendment 2 & ADR-0006 Amendment 6 Expand-Only Migration:
-- Shop-Linked Invites, Anti-Hijack Merchant Verification Claims & Zero-Custody Admin Phone Signing Queue
-- Tier 1 Immutable Migration: Reversible SQLite WAL parity with `migrations/relay_postgres/0006_merchant_claims_shop_invites_and_sign_queue.sql`.

CREATE TABLE IF NOT EXISTS admission_invite_shop_links (
    code_sha256 TEXT PRIMARY KEY NOT NULL CHECK (length(code_sha256) = 64) REFERENCES admission_invites(code_sha256),
    osm_node_id INTEGER,
    shop_name TEXT NOT NULL CHECK (length(shop_name) >= 1 AND length(shop_name) <= 64),
    shop_category TEXT NOT NULL DEFAULT 'merchant' CHECK (length(shop_category) >= 1 AND length(shop_category) <= 32),
    public_shop_lat_e5 INTEGER NOT NULL CHECK (public_shop_lat_e5 >= -8505110 AND public_shop_lat_e5 <= 8505110),
    public_shop_lon_e5 INTEGER NOT NULL CHECK (public_shop_lon_e5 >= -18000000 AND public_shop_lon_e5 <= 18000000),
    landmark_label TEXT NOT NULL CHECK (length(landmark_label) >= 1 AND length(landmark_label) <= 96),
    created_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS merchant_verification_claims (
    claim_id TEXT PRIMARY KEY NOT NULL CHECK (length(claim_id) >= 8 AND length(claim_id) <= 64),
    claimant_pubkey TEXT NOT NULL CHECK (length(claimant_pubkey) = 64),
    osm_node_id INTEGER,
    requested_shop_name TEXT NOT NULL CHECK (length(requested_shop_name) >= 1 AND length(requested_shop_name) <= 64),
    requested_category TEXT NOT NULL DEFAULT 'merchant' CHECK (length(requested_category) >= 1 AND length(requested_category) <= 32),
    requested_landmark TEXT NOT NULL CHECK (length(requested_landmark) >= 1 AND length(requested_landmark) <= 96),
    requested_lat_e5 INTEGER CHECK (requested_lat_e5 IS NULL OR (requested_lat_e5 >= -8505110 AND requested_lat_e5 <= 8505110)),
    requested_lon_e5 INTEGER CHECK (requested_lon_e5 IS NULL OR (requested_lon_e5 >= -18000000 AND requested_lon_e5 <= 18000000)),
    steward_note TEXT NOT NULL DEFAULT '' CHECK (length(steward_note) <= 280),
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'withdrawn')),
    reviewed_by_pubkey TEXT CHECK (reviewed_by_pubkey IS NULL OR length(reviewed_by_pubkey) = 64),
    review_reason TEXT NOT NULL DEFAULT '' CHECK (length(review_reason) <= 280),
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sign_requests (
    req_id TEXT PRIMARY KEY NOT NULL CHECK (length(req_id) >= 8 AND length(req_id) <= 64),
    author_pubkey TEXT NOT NULL CHECK (length(author_pubkey) = 64),
    kind INTEGER NOT NULL CHECK (kind IN (30004, 30023)),
    d_slug TEXT NOT NULL CHECK (length(d_slug) >= 1 AND length(d_slug) <= 128),
    summary_label TEXT NOT NULL CHECK (length(summary_label) >= 1 AND length(summary_label) <= 128),
    tags_json TEXT NOT NULL,
    content TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'completed', 'cancelled', 'expired')),
    published_event_id TEXT CHECK (published_event_id IS NULL OR length(published_event_id) = 64),
    created_at_unix INTEGER NOT NULL,
    expires_at_unix INTEGER NOT NULL CHECK (expires_at_unix > created_at_unix),
    updated_at_unix INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_verified_merchant_storefronts_osm_node_unique
    ON verified_merchant_storefronts (osm_node_id) WHERE osm_node_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_merchant_claims_one_pending_per_claimant
    ON merchant_verification_claims (claimant_pubkey) WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_merchant_claims_claimant_created
    ON merchant_verification_claims (claimant_pubkey, created_at_unix DESC);

CREATE INDEX IF NOT EXISTS idx_merchant_claims_osm_status
    ON merchant_verification_claims (osm_node_id, status);

CREATE INDEX IF NOT EXISTS idx_admin_sign_requests_author_status
    ON admin_sign_requests (author_pubkey, status, created_at_unix DESC);
