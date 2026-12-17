-- Project_Communty_App — Milestone 2 Slice M2.2b Reversible Rollback Drill (PostgreSQL 0003 -> 0002)
-- Tier 1 Immutable Migration Drill Script: NEVER auto-executed in production (R3.6 expand-and-contract).

DROP INDEX IF EXISTS idx_admission_invites_expires;
DROP TABLE IF EXISTS admission_invite_claims;
DROP TABLE IF EXISTS admission_invites;
