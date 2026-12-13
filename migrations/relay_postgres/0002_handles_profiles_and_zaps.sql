-- Project_Communty_App — Phase 4 Slice 5 Expand-Only Migration: Handles, Profiles & NIP-57 Zaps
-- Tier 1 Immutable Migration: Reversible PostgreSQL parity with `migrations/relay_sqlite/0002_handles_profiles_and_zaps.sql`.
-- Enforces UNIQUE (pubkey_hex64, profile_slot), handle_skeleton + confusable_skeleton anti-squatting,
-- 30-day privileged handle cooldowns, and single-receipt-per-payment_hash anti-inflation.

ALTER TABLE community_members ADD COLUMN IF NOT EXISTS payout_target_updated_at_unix BIGINT;

CREATE TABLE IF NOT EXISTS community_handles (
    handle_normalized TEXT PRIMARY KEY NOT NULL,
    handle_skeleton TEXT NOT NULL UNIQUE,
    confusable_skeleton TEXT NOT NULL,
    pubkey_hex64 TEXT NOT NULL,
    profile_slot TEXT NOT NULL CHECK (profile_slot IN ('personal', 'shop')),
    status TEXT NOT NULL CHECK (status IN ('reserved_pending_backup', 'active')),
    lnurl_domain TEXT NOT NULL,
    lnurl_nostr_pubkey TEXT,
    reserved_until_unix BIGINT,
    rename_count_30d INTEGER NOT NULL DEFAULT 0,
    last_renamed_at_unix BIGINT,
    created_at_unix BIGINT NOT NULL,
    updated_at_unix BIGINT NOT NULL,
    UNIQUE (pubkey_hex64, profile_slot)
);

CREATE INDEX IF NOT EXISTS idx_community_handles_confusable ON community_handles (confusable_skeleton);
CREATE INDEX IF NOT EXISTS idx_community_handles_pubkey ON community_handles (pubkey_hex64);

CREATE TABLE IF NOT EXISTS released_handle_cooldowns (
    handle_skeleton TEXT PRIMARY KEY NOT NULL,
    confusable_skeleton TEXT NOT NULL,
    prior_pubkey_hex64 TEXT NOT NULL,
    cooldown_until_unix BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_released_cooldowns_confusable ON released_handle_cooldowns (confusable_skeleton);

CREATE TABLE IF NOT EXISTS zap_receipt_payments (
    payment_hash TEXT PRIMARY KEY NOT NULL,
    receipt_event_id TEXT NOT NULL UNIQUE,
    target_event_id TEXT,
    recipient_pubkey TEXT NOT NULL,
    amount_msat BIGINT NOT NULL CHECK (amount_msat > 0),
    created_at_unix BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_zap_receipt_payments_target ON zap_receipt_payments (target_event_id);
