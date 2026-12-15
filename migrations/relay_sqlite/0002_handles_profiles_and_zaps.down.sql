-- Project_Communty_App — Phase 5 Slice 5.2 Reversible Rollback Drill (SQLite WAL 0002 -> 0001)
-- Tier 1 Immutable Migration Drill Script: NEVER auto-executed in production (R3.6 expand-and-contract).
-- Requires bundled SQLite >= 3.35.0 (workspace locks libsqlite3-sys 0.30.1 -> SQLite 3.46.0).

DROP INDEX IF EXISTS idx_zap_receipt_payments_target;
DROP TABLE IF EXISTS zap_receipt_payments;

DROP INDEX IF EXISTS idx_released_cooldowns_confusable;
DROP TABLE IF EXISTS released_handle_cooldowns;

DROP INDEX IF EXISTS idx_community_handles_pubkey;
DROP INDEX IF EXISTS idx_community_handles_confusable;
DROP TABLE IF EXISTS community_handles;

ALTER TABLE community_members DROP COLUMN payout_target_updated_at_unix;
