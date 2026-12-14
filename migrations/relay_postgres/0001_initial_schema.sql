-- Project_Communty_App — BYOR Community Relay & Embedded Blossom Initial Schema (ADR-0004, CR-P4S5-09)
-- Tier 1 Immutable Migration: Reversible Expand-and-Contract PostgreSQL baseline (`migrations/relay_postgres/`).
-- 100% table, column, NOT NULL, CHECK, composite PRIMARY KEY, and index parity with `migrations/relay_sqlite/0001_initial_schema.sql`.
-- ZERO private keys, ZERO NIP-42/NIP-98 ephemeral auth storage, ZERO uploader_pubkey on Class B-2 blobs!

-- 1. Admitted Community Member Roster, Roles & Merchant Delegation Pins (`NIP-43` `kind:13534` + Decision A1)
CREATE TABLE IF NOT EXISTS community_members (
    pubkey_hex64 TEXT PRIMARY KEY NOT NULL,
    roles_json TEXT NOT NULL,
    enrolled_cohorts_json TEXT NOT NULL DEFAULT '[]',
    pinned_payout_target TEXT,
    delegated_shop_pubkey TEXT,
    admitted_at_unix BIGINT NOT NULL,
    updated_at_unix BIGINT NOT NULL,
    is_banned INTEGER NOT NULL DEFAULT 0 CHECK (is_banned IN (0, 1))
);

-- 2. Stored Community Nostr Events (DB-level guard excludes ephemeral kind:22242 / kind:27235!)
CREATE TABLE IF NOT EXISTS nostr_events (
    id TEXT PRIMARY KEY NOT NULL,
    pubkey TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    kind INTEGER NOT NULL CHECK (kind NOT IN (22242, 27235)),
    tags_json TEXT NOT NULL,
    content TEXT NOT NULL,
    sig TEXT NOT NULL,
    channel_scope TEXT,
    expiration_unix BIGINT
);

CREATE INDEX IF NOT EXISTS idx_nostr_events_created ON nostr_events (created_at DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_nostr_events_kind ON nostr_events (kind, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_nostr_events_scope ON nostr_events (channel_scope, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_nostr_events_expiration ON nostr_events (expiration_unix);

-- 3. Embedded Blossom Hybrid Media Metadata (Decision A3 + SEC-P2-002 + SEC-P3-01)
-- INVARIANT: uploader_pubkey MUST BE NULL for storage_class = 'B-2'!
CREATE TABLE IF NOT EXISTS blossom_blobs (
    sha256 TEXT PRIMARY KEY NOT NULL,
    storage_class TEXT NOT NULL CHECK (storage_class IN ('A', 'B-1', 'B-2')),
    mime TEXT NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    uploader_pubkey TEXT CHECK (storage_class != 'B-2' OR uploader_pubkey IS NULL),
    delete_token_hash TEXT,
    scan_status TEXT NOT NULL DEFAULT 'CLEAN' CHECK (scan_status IN ('CLEAN', 'QUARANTINED', 'MATCH_BLOCKED')),
    created_at_unix BIGINT NOT NULL,
    payload BYTEA NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_blossom_class_created ON blossom_blobs (storage_class, created_at_unix);

-- 4. Permanent Blossom SHA-256 Deny-List (`BUD-09` / `INT-06` emergency purge)
CREATE TABLE IF NOT EXISTS blossom_denylist (
    sha256 TEXT PRIMARY KEY NOT NULL,
    reason_code TEXT NOT NULL,
    added_at_unix BIGINT NOT NULL
);

-- 5. Immutable Backup Purge Tombstone Ledger (`ADR-0004` §4.1 / `NEG-11` non-resurrection)
CREATE TABLE IF NOT EXISTS backup_tombstone_ledger (
    artifact_type TEXT NOT NULL CHECK (artifact_type IN ('event', 'blob')),
    artifact_id TEXT NOT NULL,
    purged_at_unix BIGINT NOT NULL,
    reason_code TEXT NOT NULL,
    PRIMARY KEY (artifact_type, artifact_id)
);

-- 6. SHA-256 Hash-Chained Moderation Audit Log (`INT-06` / `NEG-12`)
CREATE TABLE IF NOT EXISTS moderation_audit_log (
    seq BIGINT PRIMARY KEY NOT NULL,
    prev_hash TEXT NOT NULL,
    steward_pubkey TEXT NOT NULL,
    action TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    timestamp_unix BIGINT NOT NULL,
    entry_hash TEXT NOT NULL
);
