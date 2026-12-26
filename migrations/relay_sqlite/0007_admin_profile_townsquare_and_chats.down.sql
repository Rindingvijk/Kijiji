-- Project_Communty_App — ADR-0006 Amendment 8 (Sprint H) Reversible Rollback Drill (SQLite WAL 0007 -> 0006)
-- Tier 1 Immutable Migration Drill Script: NEVER auto-executed in production (R3.6 expand-and-contract).

DROP INDEX IF EXISTS idx_admin_gov_sign_requests_author_status;
DROP TABLE IF EXISTS admin_governance_sign_requests;

DROP INDEX IF EXISTS idx_townsquare_report_signals_status_target;
DROP TABLE IF EXISTS townsquare_report_signals;

DROP TABLE IF EXISTS community_profile_config;
