-- Project_Communty_App — Phase 5 Slice 5.2 Reversible Rollback Drill (PostgreSQL 0001 -> empty)
-- Tier 1 Immutable Migration Drill Script: NEVER auto-executed in production (R3.6 expand-and-contract).

DROP TABLE IF EXISTS moderation_audit_log;
DROP TABLE IF EXISTS backup_tombstone_ledger;
DROP TABLE IF EXISTS blossom_denylist;

DROP INDEX IF EXISTS idx_blossom_class_created;
DROP TABLE IF EXISTS blossom_blobs;

DROP INDEX IF EXISTS idx_nostr_events_expiration;
DROP INDEX IF EXISTS idx_nostr_events_scope;
DROP INDEX IF EXISTS idx_nostr_events_kind;
DROP INDEX IF EXISTS idx_nostr_events_created;
DROP TABLE IF EXISTS nostr_events;

DROP TABLE IF EXISTS community_members;
