-- Project_Communty_App — Milestone 2 Slice M2.2b Expand-Only Migration: Admission Invites
-- Tier 1 Immutable Migration: Reversible SQLite WAL parity with `migrations/relay_postgres/0003_admission_invites.sql`.
-- Stores strictly SHA-256 hashes of invite codes (ZERO plaintext codes!) and restricts target_role to the
-- 5 non-steward grantable roles (owner, board_admin, moderator, shop_manager, cashier_pos forbidden by CHECK).

CREATE TABLE IF NOT EXISTS admission_invites (
    code_sha256 TEXT PRIMARY KEY NOT NULL CHECK (length(code_sha256) = 64),
    target_role TEXT NOT NULL CHECK (target_role IN (
        'probation_member', 'neighbor', 'program_member', 'verified_merchant', 'educator'
    )),
    issued_by_pubkey TEXT NOT NULL CHECK (length(issued_by_pubkey) = 64),
    issued_at_unix INTEGER NOT NULL,
    expires_at_unix INTEGER NOT NULL CHECK (expires_at_unix > issued_at_unix),
    max_uses INTEGER NOT NULL CHECK (max_uses >= 1 AND max_uses <= 100),
    uses INTEGER NOT NULL DEFAULT 0 CHECK (uses >= 0 AND uses <= max_uses),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1))
);

CREATE INDEX IF NOT EXISTS idx_admission_invites_expires
    ON admission_invites (expires_at_unix);

CREATE TABLE IF NOT EXISTS admission_invite_claims (
    code_sha256 TEXT NOT NULL CHECK (length(code_sha256) = 64),
    claimant_pubkey TEXT NOT NULL CHECK (length(claimant_pubkey) = 64),
    claimed_at_unix INTEGER NOT NULL,
    PRIMARY KEY (code_sha256, claimant_pubkey),
    FOREIGN KEY (code_sha256) REFERENCES admission_invites(code_sha256)
);
