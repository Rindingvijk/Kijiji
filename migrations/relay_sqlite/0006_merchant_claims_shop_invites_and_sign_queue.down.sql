-- Project_Communty_App — ADR-0007 Amendment 2 & ADR-0006 Amendment 6 Reversible Rollback Drill (SQLite WAL 0006 -> 0005)
-- Tier 1 Immutable Migration Drill Script: NEVER auto-executed in production (R3.6 expand-and-contract).

DROP INDEX IF EXISTS idx_admin_sign_requests_author_status;
DROP TABLE IF EXISTS admin_sign_requests;

DROP INDEX IF EXISTS idx_merchant_claims_osm_status;
DROP INDEX IF EXISTS idx_merchant_claims_claimant_created;
DROP INDEX IF EXISTS idx_merchant_claims_one_pending_per_claimant;
DROP TABLE IF EXISTS merchant_verification_claims;

DROP INDEX IF EXISTS idx_verified_merchant_storefronts_osm_node_unique;
DROP TABLE IF EXISTS admission_invite_shop_links;
