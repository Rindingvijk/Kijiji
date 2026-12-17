# Milestone 2 · Slice M2.2b — Live Relay Admission Redemption & Steward Invite Issuance Contract

- **Contract ID:** `ARCH-M2S2B-001` (Round 2 — Pre-Code Security/QA Hardened)
- **Status:** Approved for Tier-1 Implementation (Human Operator Ramon Korpel HITL sign-off `2026-12-17`)
- **Date:** 2026-12-17 | **Baseline:** Shipped Android APK `3a5c9fa` + Milestone 1B `c953f88`
- **Author:** `architect` | **Governing ADRs & Contracts:** `ADR-0004`, `ADR-0006`, `ARCH-M2S2-001`, `SEC-M22-03`, `SEC-P4S6-SPEC-06`, `NEG-12`, `NEG-19`

---

## 0. Scope, Compatibility & Zero-Churn Invariants

- **Zero Android APK Rebuild:** `POST /api/v1/admission/redeem` matches the exact wire protocol already shipped in `crates/adapter-relay-sync/src/http_client.rs:309-355` (`3a5c9fa`).
- **Zero Caddy Changes:** `infra/caddy/Caddyfile:48-53` already reverse-proxies `/api/v1/*` on `{$PCA_RELAY_HOST}` to `relay-server:8080` and hard-blocks `/api/*` on `{$PCA_MEDIA_HOST}` (`L85-90`).
- **Zero New External Rust Crates:** `0` new external crates in `Cargo.lock`. Add already-workspace-locked `zeroize.workspace = true` to `services/relay-server/Cargo.toml` for zeroizing raw invite codes/URIs in RAM.
- **Sovereign Export Scope:** Ephemeral `admission_invites` & `admission_invite_claims` rows are excluded from `SovereignExportPayload`; admitted `community_members` and hash-chained `moderation_audit_log` rows export/verify automatically (`NEG-11`, `NEG-12`).

---

## 1. Tier-1 Reversible Dual-Storage Migrations (`0003_admission_invites`)

Create 4 Tier-1 migration files with 100% schema/constraint/FK/index parity (`migrations/relay_sqlite/` and `migrations/relay_postgres/`):
- `0003_admission_invites.sql` (pure expand-only `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS`, `N-1` compatible with `0002`-era binaries).
- `0003_admission_invites.down.sql` (drill-only reversible rollback: `DROP INDEX IF EXISTS idx_admission_invites_expires; DROP TABLE IF EXISTS admission_invite_claims; DROP TABLE IF EXISTS admission_invites;` — NEVER executed in prod!).

### 1.1 Exact Dual-Engine DDL (`SQLite` vs `PostgreSQL` — `SEC-M22B-SPEC-04`)
Timestamp columns use `INTEGER` in SQLite and `BIGINT` in PostgreSQL (`BindParam::I64`); integer counters/flags use `INTEGER` in both (`BindParam::I32`, matching `services/relay-server/src/db.rs:131-140`):

```sql
CREATE TABLE IF NOT EXISTS admission_invites (
    code_sha256 TEXT PRIMARY KEY NOT NULL CHECK (length(code_sha256) = 64),
    target_role TEXT NOT NULL CHECK (target_role IN (
        'probation_member', 'neighbor', 'program_member', 'verified_merchant', 'educator'
    )),
    issued_by_pubkey TEXT NOT NULL CHECK (length(issued_by_pubkey) = 64),
    issued_at_unix BIGINT NOT NULL,       -- INTEGER in relay_sqlite/0003_admission_invites.sql
    expires_at_unix BIGINT NOT NULL CHECK (expires_at_unix > issued_at_unix), -- INTEGER in SQLite
    max_uses INTEGER NOT NULL CHECK (max_uses >= 1 AND max_uses <= 100),
    uses INTEGER NOT NULL DEFAULT 0 CHECK (uses >= 0 AND uses <= max_uses),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1))
);

CREATE INDEX IF NOT EXISTS idx_admission_invites_expires
    ON admission_invites (expires_at_unix);

CREATE TABLE IF NOT EXISTS admission_invite_claims (
    code_sha256 TEXT NOT NULL CHECK (length(code_sha256) = 64),
    claimant_pubkey TEXT NOT NULL CHECK (length(claimant_pubkey) = 64),
    claimed_at_unix BIGINT NOT NULL,      -- INTEGER in relay_sqlite/0003_admission_invites.sql
    PRIMARY KEY (code_sha256, claimant_pubkey),
    FOREIGN KEY (code_sha256) REFERENCES admission_invites(code_sha256)
);
```

- **Zero Plaintext & Zero Escalation:** Only lowercase 64-hex `SHA-256(trimmed_code)` is stored in DB; `CHECK` forbids `owner`, `board_admin`, `moderator`, `shop_manager`, and `cashier_pos` in invite grants.
- **Idempotent Migration Runner & Write Transactions (`services/relay-server/src/db.rs` — `SEC-M22B-SPEC-01`, `QA-M22B-04`):**
  - Embed `SQLITE_SLICE22B_MIGRATION_SQL` and `PG_SLICE22B_MIGRATION_SQL` via `include_str!` and apply idempotently inside `init_sqlite_pool` (`L1454`) and `apply_postgres_migrations` (`L1484`).
  - Add **`RelayDbPool::begin_write_tx(&self) -> Result<RelayDbTx<'_>, sqlx::Error>`**:
    - *SQLite:* Calls `SqlitePool::begin_with("BEGIN IMMEDIATE")` so multi-process writers (CLI `--issue-invite` vs live `relay-server`) genuinely honor `SQLITE_BUSY_TIMEOUT = 5 s` with zero read-to-write `SQLITE_BUSY` deadlocks!
    - *PostgreSQL:* Calls `p.begin().await` and immediately executes `LOCK TABLE moderation_audit_log IN SHARE ROW EXCLUSIVE MODE` inside the transaction for BOTH HTTP admission handlers and CLI `--issue-invite`.
  - Update `cr_p4s5_09` (`ws_transport/mod.rs:6739`) to assert **`11` tables / `10` indexes** and extend `services/relay-server/tests/storage_parity_tests.rs` for `0003` SQLite + Stage-6 PostgreSQL migration/rollback/parity verification.

---

## 2. Exact Wire Contracts & Security Enforcement (`services/relay-server`)

### 2.1 Shared NIP-98 Helper, Headers & Isolated Replay Cache (`SEC-M22B-SPEC-04`, `QA-M22B-03`)
Refactor `authenticate_nip98_for_origin` (`ws_transport/mod.rs:3485-3589`) to extract:
- **`verify_nip98_envelope_and_sig(headers, clock_now_unix, expected_origin, expected_method, expected_path, expected_body_sha256, payload_mismatch_code: ErrorCode) -> Result<NostrEventEnvelope, (StatusCode, Json<Value>)>`**
  - Enforces **`raw_hdr.len() <= 4_096` BEFORE `serde_json::from_str`** (`SEC-M22B-SPEC-04`), `kind == 27235`, **`auth_ev.content.is_empty()`**, `created_at.abs_diff(now) <= 60`, exact single `["method", expected_method]`, exact single `["u", "<expected_origin><expected_path>"]`, exact body SHA-256 (`payload` / `x` tag returning caller-supplied `payload_mismatch_code`: `BlossomHashMismatch` for Blossom vs `RelayAuthChallengeFailed` for admission), and real BIP-340 Schnorr signature (`verify_nostr_event_signature`).
- **Uniform Response Headers on `/api/v1/admission/*`:** ALL responses (both success AND error!) under `/api/v1/admission/*` MUST include `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
- **Isolated Non-Member Replay Cache:** `RelayAppState` owns a dedicated bounded `admission_auth_replay: Mutex<BlossomReplayCache>` (`120 s` TTL, `MAX_ADMISSION_AUTH_REPLAY_ENTRIES = 4_096`, fail-closed when saturated) strictly for `POST /api/v1/admission/redeem` so non-members can never saturate `blossom_auth_replay` (`SEC-P4S1-FU2`). Member-only endpoints (`POST/DELETE /api/v1/admission/invites`, Blossom, handles) continue using full `authenticate_nip98_for_origin`.

### 2.2 `POST /api/v1/admission/redeem` (Non-Member Claimant Admission)
- **Extractor, Limits & Dual Rate Limiter (`SEC-M22B-SPEC-03`, `QA-M22B-02`):**
  - `DefaultBodyLimit::max(4_096)`; handler accepts `connect_info: Option<Extension<ConnectInfo<SocketAddr>>>` and resolves `client_ip` via existing `extract_public_discovery_ip_key(&headers, connect_info.map(|Extension(ci)| ci), state.trusted_proxy_ip)` (`ws_transport/mod.rs:5187`).
  - `admission_claim_limiter: Mutex<AdmissionClaimRateLimiter>` tracks failed attempts per `actor_pubkey` (cap `<= 4_096`) AND per `client_ip` (cap `<= 4_096`) over sliding `ADMISSION_CLAIM_RATE_WINDOW_SECONDS = 900 s` (`ADMISSION_CLAIM_RATE_LIMIT_MAX = 5`, backward-clock-drift safe: retain `ts >= now.saturating_sub(900)`).
  - Pre-check IP limit BEFORE auth/DB; pre-check actor limit immediately after verifying NIP-98 sig; saturation or `>= 5` failures -> HTTP **`429 Too Many Requests`** `{"error":"ADMISSION_RATE_LIMITED"}`.
- **Auth & Pre-Tx Fail-Closed Checks:**
  1. Run `verify_nip98_envelope_and_sig(..., ErrorCode::RelayAuthChallengeFailed)` against `state.relay_https_origin`, `"POST"`, `"/api/v1/admission/redeem"`, `Some(&sha256_hex(&body))`. Failure -> record IP fail, return `401` `{"error":"RELAY_AUTH_CHALLENGE_FAILED"}`.
  2. Pre-check actor rate limit -> `429` if exceeded; insert `auth_ev.id` into `admission_auth_replay` — on replay/saturation, **record dual `(actor_pubkey, client_ip)` fail** before returning `401` `{"error":"RELAY_AUTH_CHALLENGE_FAILED"}` (`SEC-M22B-SPEC-03`).
  3. Reject non-human LNURL signer / Mode A zap publisher pubkeys (`state.is_configured_lnurl_service_pubkey(&claimant_pk)`, `SEC-P4S6-SPEC-06`) -> record dual fail, return uniform `403` `{"error":"ADMISSION_INVITE_INVALID"}`.
  4. Parse strict JSON `#[serde(deny_unknown_fields)] struct AdmissionRedeemRequest { invite_code: String }` -> move into `Zeroizing<String>`, trim, enforce `1..=256` printable ASCII (`0x21..=0x7E`); any JSON/format failure -> **record dual `(actor_pubkey, client_ip)` fail** and return uniform `403` `{"error":"ADMISSION_INVITE_INVALID"}` (`SEC-M22B-SPEC-03`). Hash to lowercase 64-hex `code_sha256` and immediately drop/zeroize raw `invite_code`.
- **Single Atomic Write Transaction (`SEC-M22B-SPEC-01`, `SEC-M22B-SPEC-02`, `SEC-M22B-SPEC-03`):**
  Acquire in-process **`state.audit_log_write_lock: tokio::sync::Mutex<()>`** and hold it across **BOTH `tx.commit().await` AND `state.subscriptions.apply_member_acl_update(...)`** (and acquire the exact same `state.audit_log_write_lock` inside `upsert_member_full` and `revoke_member_access_live` so a concurrent ban can NEVER be overwritten in RAM by a completing redeem!). Open `let mut tx = state.pool.begin_write_tx().await?;`:
  1. **Reject Banned Member:** Query `community_members` for `claimant_pubkey`; if `is_banned != 0`, rollback, record dual fail, return uniform `403` `{"error":"ADMISSION_INVITE_INVALID"}` (NEVER unban!).
  2. **Reject Duplicate Self-Claim:** Query `admission_invite_claims` for `(code_sha256, claimant_pubkey)`; if present, rollback, record dual fail, return `403` `ADMISSION_INVITE_INVALID`.
  3. **Atomic Compare-and-Increment:** `UPDATE admission_invites SET uses = uses + 1 WHERE code_sha256 = ?1 AND revoked = 0 AND expires_at_unix > ?2 AND uses < max_uses` (`now == expires_at_unix` is expired/rejected!). Require `rows_affected == 1`; if `0`, rollback, record dual fail, return `403` `ADMISSION_INVITE_INVALID`.
  4. **Load Invite & Verify Live Issuer Authority (`SEC-M22B-SPEC-02`):** `SELECT target_role, issued_by_pubkey FROM admission_invites WHERE code_sha256 = ?1 LIMIT 1`; parse `target_role` strictly in the 5 grantable non-steward roles. Query `issued_by_pubkey` in `community_members`: MUST exist, have `is_banned == 0`, AND still hold issuance authority for `target_role` (`Owner | BoardAdmin` for all 5; `Moderator` strictly for `probation_member | neighbor`). If issuer was banned/demoted/removed -> rollback, record dual fail, return uniform `403` `ADMISSION_INVITE_INVALID`.
  5. **Record Claim:** `INSERT INTO admission_invite_claims (code_sha256, claimant_pubkey, claimed_at_unix) VALUES (?1, ?2, ?3)`.
  6. **Merge-Upsert `community_members` (`SEC-M22B-SPEC-03`):** If `claimant_pubkey` exists (`is_banned == 0`), preserve existing `enrolled_cohorts_json`, `pinned_payout_target`, and `delegated_shop_pubkey` untouched; merge `target_role` without downgrading existing stewards/roles, AND **remove `ProbationMember` whenever promoting to a higher role** (`Neighbor`, `ProgramMember`, `VerifiedMerchant`, `Educator`). Otherwise insert `[target_role]`, `enrolled_cohorts_json = '[]'`, `admitted_at_unix = now`, `updated_at_unix = now`, `is_banned = 0`.
  7. **Append Hash-Chained `moderation_audit_log` (`NEG-12`):** Inside tx, call `AuditLogEntry::create(next_seq, prev_hash, issued_by_pubkey, "INVITE_REDEEMED", format!("member:{claimant_pubkey}:invite:{}", &code_sha256[..12]), format!("ADMITTED_ROLE_{role_upper}"), now)` (`seq = 0`, `prev_hash = "GENESIS"` on empty table — `moderation_and_blossom.rs:354-420`).
  8. **Commit & Sync RAM ACL (Still Holding `audit_log_write_lock`):** `tx.commit().await` -> `state.subscriptions.apply_member_acl_update(&state.config.community_slug, &claimant_pk, Some((merged_roles, policy)), None)` -> release lock.
  9. **Success Response:** HTTP **`200 OK`** `{"admitted":true,"role":"<snake_case_CommunityRole>"}`.

### 2.3 Steward HTTP Invite Management (`SEC-M22B-SPEC-02`, `SEC-M22B-SPEC-04`)
Both routes authenticate via full `authenticate_nip98_for_origin` (`payload_mismatch_code = RelayAuthChallengeFailed`), require `roles.iter().any(|r| r.is_steward())` (non-stewards -> `403 RELAY_CHANNEL_ACL_DENIED`), and emit `Cache-Control: no-store` + `X-Content-Type-Options: nosniff` on ALL responses:
- **`POST /api/v1/admission/invites`** (`DefaultBodyLimit::max(4_096)`, `#[serde(deny_unknown_fields)]`):
  - Fields: `target_role` (default `neighbor`), `max_uses` (`1..=100`, default `1`), `ttl_seconds` (`300..=604800`, default `3600`). Forbidden roles (`owner`, `board_admin`, `moderator`, `shop_manager`, `cashier_pos`) or out-of-range values -> `400` `{"error":"ADMISSION_INVITE_MALFORMED"}`.
  - **RBAC-Scoped Issuance:** `Owner | BoardAdmin` may issue all 5 grantable roles; `Moderator` is strictly restricted to `probation_member | neighbor` (`403` `{"error":"RELAY_CHANNEL_ACL_DENIED"}` for `program_member`/`verified_merchant`/`educator`).
  - Inside `audit_log_write_lock` + `begin_write_tx()`: enforce active (unrevoked, unexpired: `revoked = 0 AND expires_at_unix > ?1`) invite cap **`MAX_ACTIVE_ADMISSION_INVITES = 1_000`** (`429` `{"error":"RELAY_RATE_LIMITED"}` if `>= 1_000`); mint 128-bit CSPRNG `inv_<32hex>` via `state.entropy` inside `Zeroizing`; insert `code_sha256` + append `moderation_audit_log` (`INVITE_ISSUED`, `reason_code = "STEWARD_INVITE_ISSUED"`); commit; return **`201 Created`** `{ "invite_code", "code_sha256", "target_role", "max_uses", "expires_at_unix", "invite_uri": "nostr+community://<relay_host>?invite=<invite_code>" }` and zeroize raw code/URI immediately.
- **`DELETE /api/v1/admission/invites/{code_sha256}`**:
  - Validate canonical lowercase 64-hex `code_sha256` (`400 ADMISSION_INVITE_MALFORMED` if invalid).
  - Inside `audit_log_write_lock` + `begin_write_tx()`: load existing invite's `issued_by_pubkey` and `revoked` state (if missing or `revoked != 0` -> rollback, `404` `{"error":"ADMISSION_INVITE_INVALID"}`); if caller is `Moderator` (not `Owner | BoardAdmin`), check `issued_by_pubkey`'s roles — `Moderator` may revoke ONLY invites issued by self or another `Moderator` (never `Owner`/`BoardAdmin` invites -> rollback, `403` `{"error":"RELAY_CHANNEL_ACL_DENIED"}`).
  - Execute `UPDATE admission_invites SET revoked = 1 WHERE code_sha256 = ?1 AND revoked = 0` (`rows_affected == 0` -> `404` `ADMISSION_INVITE_INVALID`, guaranteeing zero duplicate `INVITE_REVOKED` audit rows!), append `moderation_audit_log` (`INVITE_REVOKED`, `reason_code = "STEWARD_INVITE_REVOKED"`), commit, return **`200 OK`** `{"revoked":true,"code_sha256":"<64hex>"}`.

### 2.4 Operator `FROM scratch` CLI Subcommand (`relay-server --issue-invite` — `SEC-M22B-SPEC-04`, `QA-M22B-05`)
- **Injectable Design:** Extract pure `parse_issue_invite_cli(args, get_env)` and `run_issue_invite(pool, cfg, clock, entropy)` in `services/relay-server/src/admission.rs`, called thinly by `services/relay-server/src/main.rs`.
- **Fail-Closed Arg & Env Validation (ZERO raw arg/env/DSN/code echo on stderr!):**
  - Flags: `--issue-invite [--role <snake_case>] [--max-uses <1..=100>] [--ttl-seconds <300..=604800>]` (defaults: `neighbor`, `1`, `3600`). Reject unknown, duplicate, or conflicting flags (including `--healthcheck` combined with `--issue-invite`) and non-grantable roles with non-zero exit.
  - `PCA_DATABASE_URL` validated via `validate_database_url_policy`.
  - `OWNER_PUBKEY` / `PCA_OWNER_PUBKEY`: accept either (or both when equal after canonical lowercase trim), fail closed if conflicting, malformed, or colliding with any configured `PCA_LNURL_*` service pubkey (`parse_lnurl_env_config`).
  - `PCA_CANONICAL_WSS_URL` / `PCA_RELAY_URL`: accept either (or both when canonically identical via `canonicalize_wss_relay_url`), fail closed if conflicting or invalid `wss://` origin.
- **Execution:** Initialize DB pool + migrations (`0001`..`0003`), open `begin_write_tx()`: verify `owner_pk` is an active non-banned `Owner` in `community_members` (bootstrapping `[Owner]` ONLY if `community_members` is completely empty; failing closed if a different Owner exists or `owner_pk` is banned/non-Owner!). Enforce `MAX_ACTIVE_ADMISSION_INVITES = 1_000`, mint `inv_<32hex>` via `OsCsprngEntropy`, insert `code_sha256` + append `moderation_audit_log` (`INVITE_ISSUED`, `reason_code = "CLI_INVITE_ISSUED"`), commit, print ONE JSON line to stdout (`invite_code`, `code_sha256`, `target_role`, `max_uses`, `expires_at_unix`, `invite_uri`), zeroize buffers, close pool, exit `0`.

---

## 3. Blast-Radius Tier Map & Verification Matrix (`NEG-M22B-01`..`NEG-M22B-06`)

- **Tier 1 (`HITL_REQUIRED`, Human-Approved):** `migrations/relay_sqlite/0003_admission_invites{,.down}.sql`, `migrations/relay_postgres/0003_admission_invites{,.down}.sql`, `services/relay-server/Cargo.toml`, `services/relay-server/src/{db.rs,main.rs,admission.rs}`, `crates/app-runtime/tests/m22_live_relay_tests.rs`.
- **Tier 2:** `services/relay-server/src/{lib.rs,ws_transport/mod.rs}`, `services/relay-server/tests/{storage_parity_tests.rs,admission_invites_tests.rs}`.

| ID | Mandatory Deterministic Verification (`VirtualClock`, Zero Sleep, Repo-Local `target/m22b-test-sandboxes/<id>`) |
| :--- | :--- |
| `NEG-M22B-01` | Uniform `403 ADMISSION_INVITE_INVALID` anti-enumeration: unknown/expired (`now == expires_at_unix` rejected vs `expires_at_unix - 1` accepted)/revoked/exhausted/duplicate self-claim/malformed JSON/banned member (never unbanned)/LNURL signer pubkey collision (`SEC-P4S6-SPEC-06`)/banned or demoted issuer on redeem (`SEC-M22B-SPEC-02`); `ProbationMember` stripped on promotion while preserving cohorts/payout pins (`SEC-M22B-SPEC-03`); `Cache-Control: no-store` + `nosniff` on all success & error responses. |
| `NEG-M22B-02` | Concurrent TOCTOU & lock-safety race (`QA-M22B-01`, `SEC-M22B-SPEC-03`): `8` distinct claimant pubkeys + `8` distinct client IPs (`X-Forwarded-For` via trusted loopback `ConnectInfo`) synchronized via `tokio::sync::Barrier::new(8)` against `max_uses = 1` -> strictly `1 × 200 OK` + `7 × 403 ADMISSION_INVITE_INVALID`, `uses == 1`, `1` claim row, `verify_audit_chain` passes (`NEG-12`); concurrent ban vs redeem never resurrects banned member in RAM ACL. |
| `NEG-M22B-03` | Dual bounded rate limiter (`QA-M22B-03`, `SEC-M22B-SPEC-03`): `5` failed claims (including malformed JSON & replay hits) in `900 s` -> 6th returns `429 ADMISSION_RATE_LIMITED` independently by `actor_pubkey` AND by `client_ip`; `VirtualClock` backward-drift safe + `+901 s` window recovery; untrusted-peer `X-Forwarded-For` spoofing ignored; non-member `admission_auth_replay` isolated from `blossom_auth_replay`. |
| `NEG-M22B-04` | NIP-98 binding & replay defense: `raw_hdr > 4_096 B` rejected pre-parse, non-empty `content` rejected, wrong method/origin/path/body SHA-256 (`RelayAuthChallengeFailed` on admission vs `BlossomHashMismatch` preserved on Blossom), `±60 s` accepted vs `±61 s` rejected, forged Schnorr sig, replayed `auth_ev.id` rejected (and evicted cleanly after `+121 s`). |
| `NEG-M22B-05` | Steward AuthZ, cap, zero plaintext & CLI (`SEC-M22B-SPEC-02`, `SEC-M22B-SPEC-04`, `QA-M22B-05`): non-steward -> `403`; `Moderator` blocked from issuing `program_member`/`verified_merchant`/`educator` (`403`) & blocked from revoking `Owner`/`BoardAdmin` invites (`403`); duplicate `DELETE` -> `404` with `0` duplicate audit rows; forbidden roles -> `400`; `MAX_ACTIVE_ADMISSION_INVITES = 1_000` cap enforced; `0` plaintext `inv_<32hex>` in DB or `moderation_audit_log`; `verify_audit_chain` passes; injectable `parse_issue_invite_cli`/`run_issue_invite` + black-box `CARGO_BIN_EXE_relay-server` subprocess test in `target/m22b-test-sandboxes/<id>` (missing/conflicting env, `--healthcheck`+`--issue-invite` conflict, wrong Owner rejected). |
| `NEG-M22B-06` | End-to-end live-client parity & dual-storage migration parity (`QA-M22B-02`, `QA-M22B-04`): `AppRuntime::JoinCommunityLive` -> real `services/relay-server` `POST /api/v1/admission/redeem` (advancing `clock.advance_secs(1)` per retry in `m22_live_relay_tests.rs:1295-1322`) -> immediate `wss://` NIP-42 `AUTH` + `EVENT`/`REQ` sync; `cr_p4s5_09` updated to `11` tables / `10` indexes + `storage_parity_tests.rs` `0003` SQLite/PostgreSQL parity & `.down.sql` drill. |
