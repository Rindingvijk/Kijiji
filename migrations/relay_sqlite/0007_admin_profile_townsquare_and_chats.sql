-- Project_Communty_App — ADR-0006 Amendment 8 (Sprint H) Expand-Only Migration:
-- Community Profile Config, Privacy-First Hybrid Townsquare Report Signals & Zero-Custody Governance Phone Signing Queue
-- Tier 1 Immutable Migration: Reversible SQLite WAL parity with `migrations/relay_postgres/0007_admin_profile_townsquare_and_chats.sql`.

CREATE TABLE IF NOT EXISTS community_profile_config (
    id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
    display_name TEXT NOT NULL CHECK (length(display_name) >= 1 AND length(display_name) <= 64),
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 500),
    welcome_message TEXT NOT NULL DEFAULT '' CHECK (length(welcome_message) <= 500),
    contact TEXT NOT NULL DEFAULT '' CHECK (length(contact) <= 128),
    default_language TEXT NOT NULL DEFAULT 'en' CHECK (length(default_language) >= 2 AND length(default_language) <= 16),
    default_currency TEXT NOT NULL DEFAULT 'KES' CHECK (length(default_currency) >= 3 AND length(default_currency) <= 4),
    tourist_can_post_general INTEGER NOT NULL DEFAULT 0 CHECK (tourist_can_post_general IN (0, 1)),
    market_categories_json TEXT NOT NULL DEFAULT '[]',
    avatar_image_url TEXT,
    banner_image_url TEXT,
    pinned_announcement_ids_json TEXT NOT NULL DEFAULT '[]',
    updated_by_pubkey TEXT NOT NULL CHECK (length(updated_by_pubkey) = 64),
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS townsquare_report_signals (
    signal_id TEXT PRIMARY KEY NOT NULL CHECK (length(signal_id) >= 8 AND length(signal_id) <= 64),
    target_event_id TEXT NOT NULL CHECK (length(target_event_id) = 64),
    category TEXT NOT NULL CHECK (category IN ('spam', 'scam', 'harassment', 'illegal', 'off_topic')),
    reporter_dedup_hash TEXT NOT NULL CHECK (length(reporter_dedup_hash) = 64),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'resolved', 'dismissed')),
    resolved_by_pubkey TEXT CHECK (resolved_by_pubkey IS NULL OR length(resolved_by_pubkey) = 64),
    resolved_at_unix INTEGER,
    created_at_unix INTEGER NOT NULL,
    UNIQUE (target_event_id, reporter_dedup_hash)
);

CREATE INDEX IF NOT EXISTS idx_townsquare_report_signals_status_target
    ON townsquare_report_signals (status, target_event_id, created_at_unix DESC);

CREATE TABLE IF NOT EXISTS admin_governance_sign_requests (
    req_id TEXT PRIMARY KEY NOT NULL CHECK (length(req_id) >= 8 AND length(req_id) <= 64),
    author_pubkey TEXT NOT NULL CHECK (length(author_pubkey) = 64),
    kind INTEGER NOT NULL CHECK (kind IN (1, 30078)),
    target_slug TEXT NOT NULL CHECK (length(target_slug) >= 1 AND length(target_slug) <= 128),
    summary_label TEXT NOT NULL CHECK (length(summary_label) >= 1 AND length(summary_label) <= 128),
    tags_json TEXT NOT NULL,
    content TEXT NOT NULL,
    pin_after_publish INTEGER NOT NULL DEFAULT 0 CHECK (pin_after_publish IN (0, 1)),
    status TEXT NOT NULL CHECK (status IN ('pending', 'completed', 'cancelled', 'expired')),
    published_event_id TEXT CHECK (published_event_id IS NULL OR length(published_event_id) = 64),
    created_at_unix INTEGER NOT NULL,
    expires_at_unix INTEGER NOT NULL CHECK (expires_at_unix > created_at_unix),
    updated_at_unix INTEGER NOT NULL,
    CHECK (kind = 1 OR pin_after_publish = 0)
);

CREATE INDEX IF NOT EXISTS idx_admin_gov_sign_requests_author_status
    ON admin_governance_sign_requests (author_pubkey, status, created_at_unix DESC);
