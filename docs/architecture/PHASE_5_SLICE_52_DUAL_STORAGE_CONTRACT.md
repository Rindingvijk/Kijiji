---
artifact_id: ARCH-P5S2-001
title: "Phase 5 Slice 5.2 Architecture Contract — Live PostgreSQL sqlx::PgPool Wiring, Reversible Migrations & Stage 6 Dual-Storage Parity"
phase: "Phase 5 (Deployment & Operations Readiness — Slice 5.2)"
status: Proposed
author_role: architect
reviewers:
  - security-auditor
  - qa-strategist
  - code-reviewer
  - deploy-ops
governing_adrs:
  - docs/adr/ADR-0004-community-relay-and-blossom-stack.md
  - docs/adr/ADR-0005-hosting-observability-and-ops-stack.md
parent_plans:
  - docs/ops/PHASE_5_EXECUTION_PLAN.md
  - docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md
  - docs/AUTOMATED_BUGFIX_PREREQUISITES.md
hitl_approval: "Human Operator (Ramon Korpel) explicit Tier-1 HITL approval granted 2026-12-15 to start Phase 5 Slice 5.2"
last_updated: "2026-12-15"
---

# Phase 5 Slice 5.2 Architecture Contract: Dual-Storage Parity (`SQLite WAL` + Live `PostgreSQL 16+`)

## 0. Scope, Invariants & Blast-Radius Governance

This contract specifies the concrete module boundaries, dependency/license posture, SQLite-to-PostgreSQL type and SQL dialect normalization rules, fail-closed `PCA_DATABASE_URL` + TLS boot gate, reversible expand-and-contract `.down.sql` migrations, and Stage 6 containerized parity suite required to close **`OPS-P4S6-04` #3** (`docs/ops/PHASE_5_EXECUTION_PLAN.md` §3, `ADR-0004` §4.1 & §7 #2).

### Non-Negotiable Architectural Invariants
1. **Explicit Dual-Pool Enum (Zero `sqlx::Any`):** `services/relay-server/src/db.rs` (Tier 1) exposes explicit `RelayDbPool` (`Sqlite(SqlitePool) | Postgres(PgPool)`) and `RelayDbTx<'a>` (`Sqlite(Transaction<'a, Sqlite>) | Postgres(Transaction<'a, Postgres>)`). `sqlx::Any` is explicitly **forbidden** because it erases backend-specific connection options (`SqliteConnectOptions` WAL PRAGMAs vs. `PgConnectOptions` TLS `PgSslMode`), drops `BYTEA`/`BLOB` type safety, and obscures Postgres `INT4`/`INT8` mismatches.
2. **100% Offline Stage 3 CI (`SQLX_OFFLINE=true`):** Default `just verify-r3-gate` and `SQLX_OFFLINE=true cargo test --workspace --offline` MUST remain 100% offline with **zero** running PostgreSQL daemon, **zero** `.sqlx/` compile-time macro cache, and **zero** flaky or failing tests.
3. **Zero `lopdf` Contamination (`SEC-P3-03`) & Zero OpenSSL:** Enabling `sqlx` PostgreSQL + TLS MUST NOT introduce `lopdf`, `openssl-sys`, or CMake/NASM/Go build dependencies (`aws-lc-sys`) into `relay-server` or its `FROM scratch` static MUSL image (`infra/relay/Dockerfile`).
4. **Fail-Closed Secrets & TLS Hygiene (`10-security-invariants.md`):** Raw `PCA_DATABASE_URL`, credentials, or `sqlx::Error` strings containing DSN fragments MUST NEVER be echoed to `stderr`, logs, `/readyz`, or `/metrics`. Non-loopback PostgreSQL hosts MUST fail closed unless TLS is strictly `require`, `verify-ca`, or `verify-full`.
5. **100% Semantic Parity Across Engines:** Wire protocol (`NEG-01`–`NEG-18`), DB `CHECK` constraints (`storage_class != 'B-2' OR uploader_pubkey IS NULL`), immutable Tombstone non-resurrection (`NEG-11`), and cross-engine Sovereign Exit (`PostgreSQL 16+ -> fresh BYOR SQLite WAL`) MUST behave identically across both storage engines.

### Blast-Radius Tier Map for Slice 5.2 Files (Explicit Tier-1 HITL Inventory — `SEC-P5S2-SPEC-06`)

| Path | Blast-Radius Tier | Governance Basis & Required HITL Scope |
|---|---|---|
| `services/relay-server/src/db.rs` *(new)* | **Tier 1 (`HITL_REQUIRED`)** | Core dual-pool & PostgreSQL TLS boundary; **MUST be explicitly added to `TIER_1_EXPLICIT_GLOBS` in `.agents/hooks/guard.mjs` (`L118-121`) and `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md` §4** alongside `startup_preflight.rs`, `tombstone_ledger.rs`, `sovereign_export.rs`, `live_revocation.rs` (`SEC-P5S2-SPEC-06`) |
| `.agents/hooks/guard.mjs`, `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md` | **Tier 1 (`HITL_REQUIRED`)** | Explicit governance hook & Tier-1 map update adding `services/relay-server/src/db.rs` (`SEC-P5S2-SPEC-06`) — requires explicit Human HITL approval |
| `deny.toml`, `.gitignore` | **Tier 1 (`HITL_REQUIRED`)** | Supply-chain license/ban policy (`SEC-P5S2-SPEC-02`) & `infra/compose/certs/` secret-exclusion rule (`SEC-P5S2-SPEC-05`) — requires explicit Human HITL approval |
| `services/relay-server/Cargo.toml`, `Cargo.lock` | **Tier 1 (`HITL_REQUIRED`)** | Supply-chain & manifest boundary (`guard.mjs:88-90`) |
| `services/relay-server/src/{lib.rs,main.rs,startup_preflight.rs,tombstone_ledger.rs,sovereign_export.rs}` | **Tier 1 (`HITL_REQUIRED`)** | Fail-closed boot gate, Tombstone Ledger, Sovereign Exit (`BOUNDED_CONTEXTS_AND_TIER_MAP.md`) |
| `migrations/relay_postgres/*.down.sql`, `migrations/relay_sqlite/*.down.sql` | **Tier 1 (`HITL_REQUIRED`)** | Immutable migration drill boundary (`migrations/**`) |
| `justfile`, `scripts/test_storage_parity.mjs` *(new)*, `services/relay-server/tests/storage_parity_tests.rs` *(new)* | **Tier 1 (`HITL_REQUIRED`)** | CI gate & parity harness (`guard.mjs:98` / Default-Deny) |
| `tests/neg_suites/tests/neg_15_handles_profiles_and_zaps.rs` *(3-line pool accessor update)* | **Tier 1 (`HITL_REQUIRED`)** | Protected negative test suite (`tests/neg_suites/**`) |
| `services/relay-server/src/ws_transport/mod.rs` | **Tier 2** | Transport/handler wiring (SQL dialect normalization, `i32` decode fixes, `QueryBuilder` dual-dispatch, dynamic `db_backend` label) |
| `infra/compose/{docker-compose.managed.yml,.env.managed.example}` | **Tier 2** | Managed Postgres TLS & `PCA_DATABASE_URL` alignment |

---

## 1. `sqlx 0.8` Tier-1 Feature, Build Portability & `deny.toml` License Selection

### 1.1 Exact `services/relay-server/Cargo.toml` Specification
Direct inspection of `Cargo.lock:1773-1781`, `sqlx-0.8.6/Cargo.toml:501-514`, and `sqlx-core-0.8.6/Cargo.toml:146-157,221-223,253-268` confirms:
- Locked `sqlx` version: **`0.8.6`**.
- Bundled SQLite version (`libsqlite3-sys = "0.30.1"`, `Cargo.lock:1151-1159`, `sqlite3.h:149-150`): **SQLite `3.46.0`** (supports `ALTER TABLE ... DROP COLUMN`, introduced in SQLite `3.35.0`).
- In `sqlx 0.8.6`, feature `tls-rustls` resolves via `tls-rustls` -> `tls-rustls-ring` -> **`tls-rustls-ring-webpki`**, which activates `sqlx-core/_tls-rustls-ring-webpki` -> `rustls 0.23.x` (`default-features = false`, `features = ["std", "tls12", "ring"]`) + `webpki-roots 0.26.x`.

**Required manifest update at `services/relay-server/Cargo.toml:17`:**
```toml
sqlx = { version = "0.8", default-features = false, features = ["runtime-tokio", "sqlite", "postgres", "tls-rustls-ring-webpki"] }
```

### 1.2 Why `tls-rustls-ring-webpki` Specifically (Decision Matrix)

| Candidate `sqlx 0.8` TLS Feature | Verdict | Technical Rationale (Verified Against Workspace) |
|---|---|---|
| **`tls-rustls-ring-webpki`** | **SELECTED** | Pure-Rust `rustls 0.23` + `ring` + bundled Mozilla root certificates (`webpki-roots`). **Zero** OpenSSL (`openssl-sys`), **zero** CMake/NASM/Go/Perl (`aws-lc-sys`), builds cleanly on Windows MSVC, Linux glibc, and Alpine static MUSL (`x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`). Works inside `infra/relay/Dockerfile:33-40` **`FROM scratch`** (which has NO `/etc/ssl/certs` host CA store), while still supporting custom internal CA certificates via `PgConnectOptions::ssl_root_cert(...)` (`sslrootcert=...`). Explicit pinning prevents a future `sqlx` minor upgrade from flipping the `tls-rustls` alias default to `aws-lc-rs`. |
| `tls-rustls` *(alias)* | Rejected | Alias currently forwards to `tls-rustls-ring-webpki`, but upstream `sqlx` may re-point aliases to `aws-lc-rs`; explicit feature pinning is safer and more auditable. |
| `tls-rustls-aws-lc-rs` | Rejected | Pulls `aws-lc-rs` / `aws-lc-sys`, requiring CMake + NASM/Perl/Go toolchains that break offline Windows MSVC & lean Alpine MUSL builds. |
| `tls-rustls-ring-native-roots` | Rejected | Relies on OS trust store (`/etc/ssl/certs`), which does **not** exist in the `FROM scratch` relay image (`infra/relay/Dockerfile:33-40`). |
| `tls-native-tls` | Rejected | Pulls `openssl-sys`, violating `ADR-0004` / `PHASE_5_EXECUTION_PLAN.md:123` zero-OpenSSL static MUSL portability. |

### 1.3 Upfront `deny.toml` Supply-Chain, License & Advisory Posture (`SEC-P5S2-SPEC-02`, Requires Human + `security-auditor` Sign-Off)
Current `deny.toml:9-20` allows: `MIT`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`, `CC0-1.0`, `Unlicense`.

Enabling `postgres` + `tls-rustls-ring-webpki` requires four explicit supply-chain guardrails in Tier-1 `deny.toml` and `Cargo.lock`:

1. **Strictly Crate-Scoped License Exceptions (NEVER Global `[licenses].allow`):**
   - Do **NOT** add `"CDLA-Permissive-2.0"` or `"OpenSSL"` to global `[licenses].allow`. Scope **BOTH** non-standard licenses strictly to their owning crates inside `[licenses].exceptions`:
     ```toml
     [licenses]
     # Existing `[licenses].allow` list remains UNCHANGED!
     exceptions = [
         { allow = ["CDLA-Permissive-2.0"], crate = "webpki-roots" },
         { allow = ["OpenSSL"], crate = "ring" },
     ]

     [[licenses.clarify]]
     crate = "ring"
     expression = "MIT AND ISC AND OpenSSL"
     license-files = [{ path = "LICENSE", hash = 0xbd0eed23 }] # verify exact version & hash via `cargo deny check licenses --locked`
     ```
2. **Explicit `openssl-sys` Ban (`[bans].deny`):**
   - Add `{ name = "openssl-sys", wrappers = [] }` to `deny.toml` `[bans].deny` so OpenSSL can never be pulled in transitively by any workspace crate.
3. **Patched TLS Dependency Floors & Zero Advisory Waivers (`0` `[advisories].ignore`):**
   - Locked TLS crates in `Cargo.lock` MUST resolve to patched, non-vulnerable releases:
     - `webpki-roots >= 0.26.11` (or re-exporting `>= 1.0.10`)
     - Non-vulnerable `rustls-webpki`
     - `ring >= 0.17.12`
     closing **`RUSTSEC-2026-0381`**, **`RUSTSEC-2026-0382`**, and **`RUSTSEC-2025-0009`**, with **`0` `[advisories].ignore` waivers** in `deny.toml`.
4. **Other Transitive Crates (`sqlx-postgres`, `rustls`, `rustls-webpki`, `rustls-pki-types`, `untrusted`, `hkdf`, `hmac`, `md-5`, `whoami`, `etcetera`, `home`, `stringprep`, etc.):**
   - `untrusted` (`ISC`) and standard RustCrypto/rustls crates (`MIT` / `Apache-2.0` / `ISC`) are already covered by `deny.toml:9-20`.
   - **Mandatory Verification Command after lockfile refresh:**
     `cargo deny check advisories licenses bans sources --locked` AND `just check-zero-lopdf`.
5. **Zero `lopdf` Impact (`SEC-P3-03`):**
   - Neither `sqlx-postgres` nor `rustls`/`ring`/`webpki-roots` depends on `lopdf`. `just check-zero-lopdf` remains strictly `0`.
6. **100% Offline Stage 3 CI (`SQLX_OFFLINE=true`) Proof:**
   - `default-features = false` keeps `sqlx/macros` **disabled** (`services/relay-server/Cargo.toml:17`).
   - Direct inspection of `ws_transport/mod.rs`, `tombstone_ledger.rs`, and `sovereign_export.rs` confirms **100%** of queries use runtime `sqlx::query(...)`, `sqlx::query_scalar(...)`, and `sqlx::QueryBuilder` (ZERO `sqlx::query!` / `sqlx::query_as!` compile-time macros).
   - Therefore **`SQLX_OFFLINE=true cargo test --workspace --offline`** compiles and executes completely offline with **zero `.sqlx/` query cache** and **zero running PostgreSQL daemon**.

---

## 2. `RelayDbPool` & `RelayDbTx` Dual-Backend Abstraction (`services/relay-server/src/db.rs`, Tier 1)

### 2.1 Explicit Dual-Pool Module & Types (`services/relay-server/src/db.rs`)

Add `pub mod db;` in `services/relay-server/src/lib.rs` (Tier 1) and export `RelayDbPool`, `RelayDbPoolRef`, `RelayDbTx`, `RelayRow`, `BindParam`, `init_sqlite_pool`, `init_postgres_pool`, `init_relay_db_pool`, and `rewrite_sqlite_placeholders_for_pg`. Re-export `init_sqlite_pool` from `ws_transport` (`pub use crate::db::init_sqlite_pool;`) to keep 100% of existing import paths (`relay_server::ws_transport::init_sqlite_pool`) compiling unchanged.

```rust
use sqlx::{
    postgres::{PgPool, PgPoolOptions, PgRow},
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteRow, SqliteSynchronous},
    Postgres, Row, Sqlite, Transaction,
};

/// Explicit dual-engine pool (`ADR-0004` §4.1, zero `sqlx::Any`!).
#[derive(Clone, Debug)]
pub enum RelayDbPool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

/// Borrowed pool reference enabling zero-clone backwards-compatible callers
/// (`&SqlitePool`, `&PgPool`, or `&RelayDbPool`).
#[derive(Clone, Copy, Debug)]
pub enum RelayDbPoolRef<'a> {
    Sqlite(&'a SqlitePool),
    Postgres(&'a PgPool),
}

/// Explicit dual-engine transaction (`Pool::begin(&self)` returns `Transaction<'static, DB>`,
/// which coerces cleanly into `RelayDbTx<'a>` for any `'a`).
pub enum RelayDbTx<'a> {
    Sqlite(Transaction<'a, Sqlite>),
    Postgres(Transaction<'a, Postgres>),
}

/// Explicit dual-engine row wrapper enforcing uniform `i32`/`i64`/text/bytes decoding across SQLite and PostgreSQL.
pub enum RelayRow {
    Sqlite(SqliteRow),
    Postgres(PgRow),
}

/// Strongly-typed SQL bind parameter preventing accidental `i64` binds into Postgres `INT4` (`INTEGER`) columns.
pub enum BindParam<'a> {
    Str(&'a str),
    OptStr(Option<&'a str>),
    I32(i32),
    I64(i64),
    OptI64(Option<i64>),
    Bytes(&'a [u8]),
}
```

#### Core Methods on `RelayDbPool`, `RelayDbPoolRef<'a>`, `RelayDbTx<'a>`, and `RelayRow`
- `From<SqlitePool> for RelayDbPool`, `From<PgPool> for RelayDbPool`
- `From<&'a SqlitePool> for RelayDbPoolRef<'a>`, `From<&'a PgPool> for RelayDbPoolRef<'a>`, `From<&'a RelayDbPool> for RelayDbPoolRef<'a>`
- `RelayDbPool::backend_label(&self) -> &'static str` -> `"sqlite"` | `"postgres"` (drives `/readyz` and `pca_build_info{db_backend="..."}`!)
- `RelayDbPool::as_sqlite(&self) -> Option<&SqlitePool>` and `RelayDbPool::as_postgres(&self) -> Option<&PgPool>` (read-only engine inspection for targeted unit/parity tests)
- `RelayDbPool::begin(&self) -> Result<RelayDbTx<'static>, sqlx::Error>` and `RelayDbPoolRef::begin(self) -> Result<RelayDbTx<'static>, sqlx::Error>`
- `RelayDbPool::close(&self)` (awaits `SqlitePool::close` or `PgPool::close` cleanly during graceful shutdown in `main.rs:356,363,371,398`)
- `RelayDbTx::commit(self) -> Result<(), sqlx::Error>` and `RelayDbTx::rollback(self) -> Result<(), sqlx::Error>`
- Parameterized execution methods on BOTH `RelayDbPool` / `RelayDbPoolRef` and `&mut RelayDbTx<'_>` **MUST accept `sql: &'static str`** (`SEC-P5S2-SPEC-03` — compile-time defense against runtime SQL string interpolation; dynamic NIP-01 `REQ` filtering stays strictly inside parameterized `sqlx::QueryBuilder`!):
  - `execute(sql: &'static str, params: &[BindParam<'_>]) -> Result<u64, sqlx::Error>` (returns `rows_affected()`)
  - `fetch_all(sql: &'static str, params: &[BindParam<'_>]) -> Result<Vec<RelayRow>, sqlx::Error>`
  - `fetch_optional(sql: &'static str, params: &[BindParam<'_>]) -> Result<Option<RelayRow>, sqlx::Error>`
  - `fetch_scalar_i64(sql: &'static str, params: &[BindParam<'_>]) -> Result<i64, sqlx::Error>` (for `SELECT COUNT(*)`)
  - `fetch_scalar_i32(sql: &'static str, params: &[BindParam<'_>]) -> Result<i32, sqlx::Error>` (for `SELECT 1`)
  - `fetch_optional_scalar_i32(sql: &'static str, params: &[BindParam<'_>]) -> Result<Option<i32>, sqlx::Error>` (for `SELECT 1 ... LIMIT 1`)
  - `fetch_optional_scalar_string(sql: &'static str, params: &[BindParam<'_>]) -> Result<Option<String>, sqlx::Error>`
  - `fetch_optional_scalar_opt_string(sql: &'static str, params: &[BindParam<'_>]) -> Result<Option<Option<String>>, sqlx::Error>` (for nullable `SELECT pinned_payout_target ...`)
- Every Postgres execution path passes `sql` through `rewrite_sqlite_placeholders_for_pg(sql)` (Section 2.3 D) before preparing the `sqlx::query::<Postgres>(&pg_sql)` statement and binding every `BindParam` in positional order.
- **Strictly Non-Panicking `RelayRow` Accessors (`SEC-P5S2-SPEC-03`):** Expose ONLY fallible `try_get_*` methods (zero panicking `.get()` helpers on `RelayRow`; callers propagate DB decode errors cleanly as typed `DomainError` / `ErrorCode::RelayUnreachable` or `ExportBundleIntegrityFailed`):
  - `try_get_string(&self, col: &str) -> Result<String, sqlx::Error>`
  - `try_get_opt_string(&self, col: &str) -> Result<Option<String>, sqlx::Error>`
  - `try_get_i32(&self, col: &str) -> Result<i32, sqlx::Error>` (strictly for `INTEGER` / `INT4` columns!)
  - `try_get_i64(&self, col: &str) -> Result<i64, sqlx::Error>` (strictly for `BIGINT` / `INT8` columns!)
  - `try_get_opt_i64(&self, col: &str) -> Result<Option<i64>, sqlx::Error>`
  - `try_get_bytes(&self, col: &str) -> Result<Vec<u8>, sqlx::Error>` (`BLOB` on SQLite, `BYTEA` on Postgres)
- **Statement Logging Hard-Disabled (`SEC-P5S2-SPEC-03`, Pillar R3.3):** Both `SqliteConnectOptions` (in `init_sqlite_pool`) AND `PgConnectOptions` (in `init_postgres_pool`) **MUST** invoke `sqlx::ConnectOptions::disable_statement_logging()` (verified in `sqlx-core-0.8.6/src/connection.rs:262-265`) so SQL statements, member UGC, and `delete_token_hash` bind contexts can never be emitted to `log`/`tracing` output.

---

### 2.2 Complete 9-Table `INTEGER` (`INT4` `i32`) vs. `BIGINT` (`INT8` `i64`) Column Type Map

**Critical PostgreSQL `sqlx` Runtime Trap:** SQLite dynamically coerces any `INTEGER` column into Rust `i32` or `i64`. PostgreSQL is strictly typed at wire protocol level: `INTEGER` is **`INT4` (OID 23 -> Rust `i32`)** and `BIGINT` is **`INT8` (OID 20 -> Rust `i64`)**. Decoding a Postgres `INT4` column as `i64` (or binding `i64` to an `INT4` parameter) causes `sqlx` to fail with `ColumnDecode` / `MismatchedTypes`! Meanwhile, binding and decoding Rust `i32` on `INTEGER` columns works cleanly on **BOTH** SQLite and PostgreSQL.

Direct line-by-line audit of `migrations/relay_postgres/{0001_initial_schema.sql,0002_handles_profiles_and_zaps.sql}` vs. `migrations/relay_sqlite/{0001,0002}.sql`:

| # | Table | `INTEGER` (`INT4` -> **MUST use Rust `i32`**) | `BIGINT` (`INT8` -> Rust `i64` / `Option<i64>`) | Binary (`BYTEA` / `BLOB`) |
|---|---|---|---|---|
| 1 | `community_members` | **`is_banned`** (`0001:15`, `CHECK (is_banned IN (0, 1))`) | `admitted_at_unix`, `updated_at_unix`, `payout_target_updated_at_unix` *(nullable, `0002:6`)* | — |
| 2 | `nostr_events` | **`kind`** (`0001:23`, `CHECK (kind NOT IN (22242, 27235))`) | `created_at`, `expiration_unix` *(nullable)* | — |
| 3 | `blossom_blobs` | — | `size_bytes` (`>= 0`), `created_at_unix` | `payload` (`Vec<u8>` / `&[u8]`) |
| 4 | `blossom_denylist` | — | `added_at_unix` | — |
| 5 | `backup_tombstone_ledger` | — | `purged_at_unix` | — |
| 6 | `moderation_audit_log` | — | `seq`, `timestamp_unix` | — |
| 7 | `community_handles` | **`rename_count_30d`** (`0002:18`, `DEFAULT 0`) | `reserved_until_unix` *(nullable)*, `last_renamed_at_unix` *(nullable)*, `created_at_unix`, `updated_at_unix` | — |
| 8 | `released_handle_cooldowns` | — | `cooldown_until_unix` | — |
| 9 | `zap_receipt_payments` | — | `amount_msat` (`> 0`), `created_at_unix` | — |

#### Extra Critical PostgreSQL Catch: Untyped Literal `SELECT 1` Returns `INT4` (`i32`)!
In PostgreSQL, `SELECT 1` returns **`INT4` (`i32`)**, whereas `SELECT COUNT(*)` returns **`INT8` (`i64`)**. Currently `ws_transport/mod.rs` decodes `SELECT 1` as `i64` at **5 sites** — every one of these will fail on live PostgreSQL unless migrated to `i32` (or row-presence `fetch_optional`):

| Category | Exact Current Sites (`file:line`) | Required Dual-Backend Fix |
|---|---|---|
| **`SELECT 1` literal -> `INT4` (`i32`)** | `ws_transport/mod.rs:1662`, `1676`, `1949`, `1956`, `4587` | Decode as `i32` / `Option<i32>` via `fetch_scalar_i32` / `fetch_optional_scalar_i32` (Note: `tombstone_ledger.rs:138` and `ws_transport/mod.rs:3498` already use `fetch_optional` without decoding `1`, so they only need placeholder dispatch). |
| **`SELECT COUNT(*)` -> `INT8` (`i64`)** | `ws_transport/mod.rs:663` | Keep `i64` via `fetch_scalar_i64` (`COUNT(*)` is `INT8` in Postgres and `i64` in SQLite). |
| **`community_members.is_banned` (`INT4`)** | Bind: `ws_transport/mod.rs:1027`, `1109`; `sovereign_export.rs:884`<br>Decode: `ws_transport/mod.rs:1155`, `1268`, `1302`, `1339`, `1369`; `sovereign_export.rs:365` | Bind `BindParam::I32(i32::from(is_banned))`; decode `try_get_i32("is_banned")` (`!= 0`). |
| **`nostr_events.kind` (`INT4`)** | Bind: `ws_transport/mod.rs:2616` (`QueryBuilder`), `3214`, `4281`, `4465`; `sovereign_export.rs:902`<br>Decode: `ws_transport/mod.rs:2681`, `3067`, `4243`; `sovereign_export.rs:275` | Bind `BindParam::I32(i32::from(kind))` (and `i32::from(k)` in `QueryBuilder`); decode `try_get_i32("kind")` -> `u16::try_from(kind_i32)` (and `row_kind == 30402i32` at `L3093`). |
| **`community_handles.rename_count_30d` (`INT4`)** | Decode: `ws_transport/mod.rs:5466`, `sovereign_export.rs:401`<br>Compare/Bind: `ws_transport/mod.rs:5499`, `5577`; `sovereign_export.rs:930` | Decode `try_get_i32("rename_count_30d")`; compare against `i32::from(MAX_HANDLE_RENAMES_PER_30D)` (`L5499`); bind `BindParam::I32(next_rename_count)` (`L5577`). In `ExportedCommunityHandleRecord` (JSON wire schema stays `i64` for backwards compatibility), widen `i64::from(rename_count_i32)` on export (`sovereign_export.rs:401`) and validate `h.rename_count_30d >= 0` + `i32::try_from(h.rename_count_30d)` before binding `BindParam::I32` on import (`sovereign_export.rs:930`). |

---

### 2.3 Exhaustive SQL Dialect Normalization Inventory (`file:line`)

Every SQLite-only dialect statement in `services/relay-server/src/` MUST be rewritten to standard ANSI SQL compatible with both SQLite `3.46.0` and PostgreSQL `16+`:

#### A. All 11 `INSERT OR IGNORE` Sites -> ANSI `ON CONFLICT ... DO NOTHING`

| # | Location (`file:line`) | Table | Exact ANSI Replacement Clause | Parity Notes |
|---|---|---|---|---|
| 1 | `tombstone_ledger.rs:73` | `backup_tombstone_ledger` | `INSERT INTO backup_tombstone_ledger (...) VALUES (...) ON CONFLICT (artifact_type, artifact_id) DO NOTHING` | Idempotent tombstone write |
| 2 | `sovereign_export.rs:855` | `blossom_denylist` | `INSERT INTO blossom_denylist (...) VALUES (...) ON CONFLICT (sha256) DO NOTHING` | Idempotent import |
| 3 | `sovereign_export.rs:895` | `nostr_events` | `INSERT INTO nostr_events (...) VALUES (...) ON CONFLICT (id) DO NOTHING` | Bind `kind` as `i32` |
| 4 | `sovereign_export.rs:959` | `zap_receipt_payments` | `INSERT INTO zap_receipt_payments (...) VALUES (...) ON CONFLICT DO NOTHING` | **Important:** Plain `ON CONFLICT DO NOTHING` covers BOTH `PRIMARY KEY (payment_hash)` AND `UNIQUE (receipt_event_id)` on both engines |
| 5 | `sovereign_export.rs:978` | `blossom_blobs` | `INSERT INTO blossom_blobs (...) VALUES (...) ON CONFLICT (sha256) DO NOTHING` | Preserves Class B-2 `CHECK` constraint |
| 6 | `sovereign_export.rs:1000` | `moderation_audit_log` | `INSERT INTO moderation_audit_log (...) VALUES (...) ON CONFLICT (seq) DO NOTHING` | Idempotent audit-chain import |
| 7 | `ws_transport/mod.rs:1529` | `blossom_denylist` | `INSERT INTO blossom_denylist (...) VALUES (...) ON CONFLICT (sha256) DO NOTHING` | Inside atomic purge tx |
| 8 | `ws_transport/mod.rs:3207` | `nostr_events` | `INSERT INTO nostr_events (...) VALUES (...) ON CONFLICT (id) DO NOTHING` | Bind `kind` as `i32` |
| 9 | `ws_transport/mod.rs:3752` | `blossom_blobs` | `INSERT INTO blossom_blobs (...) VALUES (...) ON CONFLICT (sha256) DO NOTHING` | Preserves `rows_affected() == 0` -> `409 Conflict` (`SEC-P4S1-07`) on both engines |
| 10 | `ws_transport/mod.rs:4458` | `nostr_events` | `INSERT INTO nostr_events (...) VALUES (...) ON CONFLICT (id) DO NOTHING` | Bind `kind` as `i32` (`9735`) |
| 11 | `ws_transport/mod.rs:4916` | `nostr_events` | `INSERT INTO nostr_events (...) VALUES (...) ON CONFLICT (id) DO NOTHING` | Preserves `rows_affected() == 0` dedup on `kind:30402` without `d` tag |

#### B. All 4 `INSERT OR REPLACE` Sites -> ANSI Upsert / Atomic Replace

| # | Location (`file:line`) | Table | Exact ANSI Replacement Strategy |
|---|---|---|---|
| 1 | `sovereign_export.rs:872` | `community_members` | `INSERT INTO community_members (pubkey_hex64, roles_json, enrolled_cohorts_json, pinned_payout_target, payout_target_updated_at_unix, delegated_shop_pubkey, admitted_at_unix, updated_at_unix, is_banned) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT (pubkey_hex64) DO UPDATE SET roles_json = excluded.roles_json, enrolled_cohorts_json = excluded.enrolled_cohorts_json, pinned_payout_target = excluded.pinned_payout_target, payout_target_updated_at_unix = excluded.payout_target_updated_at_unix, delegated_shop_pubkey = excluded.delegated_shop_pubkey, admitted_at_unix = excluded.admitted_at_unix, updated_at_unix = excluded.updated_at_unix, is_banned = excluded.is_banned` |
| 2 | `sovereign_export.rs:915` | `community_handles` | **Subtle 3-Unique-Key Catch + Mandatory Pre-Tx Bundle Validation (`SEC-P5S2-SPEC-04`):** `community_handles` has THREE unique constraints: `PRIMARY KEY (handle_normalized)`, `UNIQUE (handle_skeleton)`, and `UNIQUE (pubkey_hex64, profile_slot)`. PostgreSQL `ON CONFLICT (handle_normalized) DO UPDATE` handles only ONE conflict target and errors if an existing row conflicts on `handle_skeleton` or `(pubkey_hex64, profile_slot)`.<br>**Step 1 — Pre-Transaction Validation (`import_community_bundle_into_fresh_db`, BEFORE `pool.begin()`):**<br>Reject the bundle fail-closed (`ErrorCode::ExportBundleIntegrityFailed`) if:<br>• `bundle.payload.community_handles` contains any intra-bundle duplicate on `handle_normalized`, `handle_skeleton`, or `(pubkey_hex64, profile_slot)`;<br>• any handle has `rename_count_30d < 0` or fails `i32::try_from(h.rename_count_30d)`;<br>• any handle has `Some(ref pk) = h.lnurl_nostr_pubkey` that fails `is_canonical_lower_hex(pk, 64)`;<br>• `bundle.payload.zap_receipt_payments` contains any intra-bundle duplicate `receipt_event_id` (canonical lowercase) or duplicate `payment_hash`.<br>**Step 2 — Atomic Import Transaction:** Execute:<br>1. `DELETE FROM community_handles WHERE handle_normalized = ?1 OR handle_skeleton = ?2 OR (pubkey_hex64 = ?3 AND profile_slot = ?4)`<br>2. Plain `INSERT INTO community_handles (...) VALUES (?1.. ?13)`<br>This yields 100% identical SQLite and PostgreSQL semantics while preventing tampered intra-bundle collisions from silently overwriting earlier handles or masking duplicate zap receipts. |
| 3 | `sovereign_export.rs:941` | `released_handle_cooldowns` | `INSERT INTO released_handle_cooldowns (handle_skeleton, confusable_skeleton, prior_pubkey_hex64, cooldown_until_unix) VALUES (?1, ?2, ?3, ?4) ON CONFLICT (handle_skeleton) DO UPDATE SET confusable_skeleton = excluded.confusable_skeleton, prior_pubkey_hex64 = excluded.prior_pubkey_hex64, cooldown_until_unix = excluded.cooldown_until_unix` |
| 4 | `ws_transport/mod.rs:5513` | `released_handle_cooldowns` | Same `ON CONFLICT (handle_skeleton) DO UPDATE SET ...` upsert as #3 above. |

#### C. Existing ANSI `ON CONFLICT` & Reused Positional Placeholders (Verified Safe)
- `ws_transport/mod.rs:1010-1019` (`upsert_member_full`): Already ANSI `ON CONFLICT(pubkey_hex64) DO UPDATE SET ...`; reuses `?6` twice (`VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)` -> rewrites cleanly to `$6, $6` in Postgres!). Update `L1027` to `BindParam::I32`.
- `ws_transport/mod.rs:1096-1103` (`revoke_member_access_live`): Already ANSI `ON CONFLICT(pubkey_hex64) DO UPDATE SET ...`; reuses `?4` twice (`$4, $4`). Update `L1109` to `BindParam::I32`.
- `ws_transport/mod.rs:4717` & `5614`: Reuses `?2` twice (`$2` in Postgres).

#### D. Full SQL Lexical Placeholder Rewriter (`rewrite_sqlite_placeholders_for_pg` — `SEC-P5S2-SPEC-03`)
In `services/relay-server/src/db.rs`, implement a pure, zero-regex SQL lexical scanner:
```rust
#[must_use]
pub fn rewrite_sqlite_placeholders_for_pg(sql: &str) -> String
```
- Tracks **ALL FIVE** SQL lexical states (never rewriting `?` inside any of them):
  1. Single-quoted string literals `'...'` (handling escaped `''` without leaving literal state).
  2. Double-quoted identifiers `"..."` (handling escaped `""` without leaving identifier state).
  3. Line comments `-- ... \n` (through newline or EOF).
  4. Nested block comments `/* ... /* ... */ ... */` (tracking nesting depth per PostgreSQL SQL lexer rules).
  5. Dollar-quoted string literals `$$...$$` and `$tag$...$tag$` (where `tag` matches `[A-Za-z_][A-Za-z0-9_]*`, matching the exact closing `$tag$` delimiter).
- Outside all 5 lexical states, rewrites **ONLY** `?` immediately followed by `[1-9][0-9]*` (emitting `$` + those exact digits, e.g., `?1` -> `$1`, `?13` -> `$13`, `?6, ?6` -> `$6, $6`).
- **NEVER rewrites** `?0`, bare `?`, or PostgreSQL JSONB `?` operators (`data ? 'key'`).
- **Mandatory unit tests in `db.rs`:**
  - Single-digit (`?1`) vs. multi-digit (`?10`..`?13`) placeholders and repeated placeholder reuse (`?2, ?2` and `?6, ?6`)
  - `?0` and bare `?` / JSON `?` operator left untouched
  - Single-quoted `'...'` / escaped `''?1''` left untouched
  - Double-quoted `"?1"` / escaped `""?2""` left untouched
  - Line comment `-- ?3\nWHERE id = ?1` rewrites only `?1`
  - Nested block comment `/* outer /* ?2 */ ?3 */ WHERE id = ?1` rewrites only `?1`
  - Dollar-quoted `$$?1$$` and `$fn$?2 $not_end$ ?3$fn$ WHERE id = ?1` rewrites only the trailing `?1`.

#### E. Dynamic `QueryBuilder` NIP-01 `REQ` Filter Dual-Dispatch (`ws_transport/mod.rs:2604-2695`)
Because `sqlx::QueryBuilder<'_, DB>` emits `?` natively for `Sqlite` and `$1, $2, ...` natively for `Postgres`, extract a small helper dispatching on `&state.pool`:
```rust
async fn fetch_req_candidate_events(
    pool: &RelayDbPool,
    now: i64,
    filter: &Nip01Filter,
) -> Result<Vec<RelayRow>, sqlx::Error>
```
- Internally shares one generic helper `async fn build_req_query_and_fetch<DB>(...)` (or calls two tiny typed arms for `QueryBuilder<'_, Sqlite>` and `QueryBuilder<'_, Postgres>`) that pushes:
  - `now: i64`
  - `filter.kinds`: **`i32::from(k)`** (CRITICAL: NOT `i64::from(k)`!)
  - `filter.authors`: `&String`
  - `filter.ids`: `&String`
  - `filter.since` / `filter.until`: `i64`
  - `ORDER BY created_at DESC, id ASC`
- Wraps rows into `Vec<RelayRow>` (`RelayRow::Sqlite` / `RelayRow::Postgres`), and decodes `kind` via `row.try_get_i32("kind")` -> `u16::try_from(...)`.

#### F. Direct-Observation Bug Catch: Idempotent SQLite File-DB Reopen (`ws_transport/mod.rs:1779-1811`)
Direct inspection of `ws_transport/mod.rs:1779-1811` and `migrations/relay_sqlite/0002_handles_profiles_and_zaps.sql:1-6` uncovered an existing Latent SQLite Reopen Bug:
- Lines `1-4` of `0002_handles_profiles_and_zaps.sql` are `-- ...` comments preceding `ALTER TABLE community_members ADD COLUMN payout_target_updated_at_unix INTEGER;`.
- Consequently, `raw_stmt.trim()` at `ws_transport/mod.rs:1794` begins with `"-- Project_Communty_App..."`, making `stmt.to_ascii_uppercase().starts_with("ALTER TABLE ")` at `L1800` evaluate to **`false`**! Re-initializing `init_sqlite_pool` on an already-migrated file-backed SQLite DB (e.g. container restart) currently fails closed with `duplicate column name: payout_target_updated_at_unix`.
- Similarly, `0001_initial_schema.sql:1-5` has `-- ...` comments before `PRAGMA journal_mode = WAL;`, bypassing the `starts_with("PRAGMA ")` guard at `L1781`.
- **Mandatory Slice 5.2 Fix in `db.rs::init_sqlite_pool`:**
  1. Strip leading blank and `--` comment lines from every semicolon-split DDL statement before inspecting its leading SQL verb (`PRAGMA`, `ALTER TABLE`).
  2. Before running `ALTER TABLE community_members ADD COLUMN payout_target_updated_at_unix INTEGER`, query `PRAGMA table_info(community_members)` (or gracefully ignore `duplicate column` on the comment-stripped `ALTER TABLE`) so reopening any file-backed SQLite WAL database is **100% idempotent**.
  3. Add an explicit reopen-idempotency test for BOTH file-backed SQLite WAL and live PostgreSQL 16+ in `storage_parity_tests.rs`.

---

### 2.4 External Caller Backwards-Compatibility Matrix (100% of Workspace Audited)

`Cargo.lock` confirms **ONLY three workspace crates** depend on `relay-server`: `relay-server` itself, `neg-suites`, and `adapter-relay-sync`.

| Public API | Slice 5.2 Signature | Caller Compatibility Impact |
|---|---|---|
| `init_sqlite_pool(&str)` | Unchanged: `pub async fn init_sqlite_pool(database_url: &str) -> Result<SqlitePool, DomainError>` (defined in `db.rs`, re-exported from `ws_transport`) | **0 breaking changes** across all callers (`relay_sync_tests.rs`, `relay_sync_bridge_tests.rs`, `market_listings_30402_e2e.rs`, `slice6_live_boundaries_and_r3.rs`, `relay_integration_tests.rs`, `neg_15_handles_profiles_and_zaps.rs`). |
| `init_postgres_pool(&str)` *(new)* | `pub async fn init_postgres_pool(database_url: &str) -> Result<PgPool, DomainError>` | Additive. |
| `init_relay_db_pool(&str)` *(new)* | `pub async fn init_relay_db_pool(database_url: &str) -> Result<RelayDbPool, DomainError>` | Used by `main.rs` and dual-backend parity tests. |
| `RelayAppState::try_new`, `try_new_with_flags`, `try_new_with_flags_and_redaction`, `try_new_with_ops` | `pool: impl Into<RelayDbPool>` (with `From<SqlitePool>` and `From<PgPool>`) | **0 breaking changes** for every constructor caller across the entire workspace. |
| `tombstone_ledger::{record_tombstone, is_tombstoned, list_tombstones}` | `pool: impl Into<RelayDbPoolRef<'_>>` | **0 breaking changes** for callers passing `&SqlitePool` (`relay_integration_tests.rs:462,1307,1396,1399,1407,1416,1487`, `neg_15:1163,1181,1219,1252`) OR `&state.pool` (`relay_integration_tests.rs:1824`) OR `&PgPool`! |
| `tombstone_ledger::record_tombstone_in_tx` | `tx: &mut RelayDbTx<'_>` | Internal to `relay-server` (`tombstone_ledger.rs`, `sovereign_export.rs`, `ws_transport/mod.rs`); **0 external callers**. |
| `sovereign_export::{export_community_bundle, import_community_bundle_into_fresh_db}` | `pool: impl Into<RelayDbPoolRef<'_>>` | **0 breaking changes** AND directly enables cross-engine calls: `export_community_bundle(&pg_pool, ...)` -> `import_community_bundle_into_fresh_db(&sqlite_pool, ...)`! |
| `RelayAppState.pool` direct SQLite query | `pub pool: RelayDbPool` | **Exact 1 external test site requires a 3-line adjustment:** `tests/neg_suites/tests/neg_15_handles_profiles_and_zaps.rs:213, 359, 379` runs `sqlx::query_scalar(...).fetch_one(&state.pool)`. Pass `pool.clone()` at `L213` and query `&pool` at `L359` & `L379` (or query `state.pool.as_sqlite().unwrap()`). |

### 2.5 Dynamic `/readyz` & `/metrics` `db_backend` Reporting
Update `services/relay-server/src/ws_transport/mod.rs`:
- `render_prometheus_metrics` (`L776`):
  ```rust
  let db_backend = self.pool.backend_label();
  let _ = writeln!(out, "pca_build_info{{db_backend=\"{db_backend}\"}} 1");
  ```
- `health_ready` (`L1949`, `L1956`, `L1972`, `L1990`):
  - Replace `sqlx::query_scalar::<_, i64>("SELECT 1")` with `state.pool.fetch_scalar_i32("SELECT 1", &[]).await.is_ok()`.
  - Replace `sqlx::query_scalar::<_, i64>("SELECT 1 FROM blossom_blobs LIMIT 1")` with `state.pool.fetch_optional_scalar_i32("SELECT 1 FROM blossom_blobs LIMIT 1", &[]).await.is_ok()`.
  - Emit `"db_backend": state.pool.backend_label()` on both `200 OK` (`L1972`) and `503 Service Unavailable` (`L1990`).
  - Zero PII, zero DSN/hostname leakage — label cardinality remains strictly static (`"sqlite"` | `"postgres"`).

---

## 3. Fail-Closed `PCA_DATABASE_URL` Scheme & PostgreSQL TLS Boot Gate

### 3.1 Pure Pre-Bind Validator (`services/relay-server/src/startup_preflight.rs` + `db.rs`)
Move all `PCA_DATABASE_URL` validation into a pure, unit-testable validator invoked in `main.rs` **BEFORE** opening any DB connection or binding `TcpListener` (replacing `main.rs:228-245`):

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseBackendKind {
    Sqlite,
    Postgres,
}

pub fn validate_database_url_policy(
    raw_url: &str,
    trace_id: &str,
) -> Result<DatabaseBackendKind, DomainError>
```

#### Exact Fail-Closed Rules (`SEC-P5S2-SPEC-01`, Zero Raw URL / Password / `sqlx::Error` Echo!)
1. **Strict Raw String Hygiene (NO Silent `.trim()`):**
   - Missing (`None` from `get_env_fail_closed("PCA_DATABASE_URL")`), empty `raw_url`, `\u{FFFD}` (non-UTF-8 OS env var), leading or trailing whitespace, backslash `\`, OR any byte `b <= 0x20 || b == 0x7f` (ASCII control chars, space, DEL) -> `Err(RelayFailClosedMisconfigured)` with static detail `"PCA_DATABASE_URL missing or malformed"`.
2. **`sqlite://...` Scheme (case-insensitive prefix `sqlite://`):**
   - Require a **non-empty path** immediately following `sqlite://` (before any `?` query or `#` fragment; reject bare `sqlite://`, `sqlite://?mode=ro`, or bare `sqlite:` without `//` in production `main.rs` and `init_relay_db_pool`).
   - Reject `:memory:` and `mode=memory` **BOTH raw AND percent-decoded** (case-insensitive — e.g., `%3Amemory%3A`, `mode=%6demory`, `mode%3Dmemory`, `SEC-P4S1-12`, `CR-P4S1-09`, `SEC-P5S2-SPEC-01`). *(Note: `init_sqlite_pool("sqlite::memory:")` remains allowed strictly for direct library unit tests; `main.rs` and `init_relay_db_pool` enforce `validate_database_url_policy` unconditionally.)*
   - Returns `Ok(DatabaseBackendKind::Sqlite)`.
3. **`postgres://...` / `postgresql://...` Scheme (case-insensitive prefix):**
   - **Step A — Independent Strict URI Authority & Query Pre-Parse (BEFORE/alongside `PgConnectOptions::from_str`):**
     - Split scheme (`postgres://` / `postgresql://`), authority (`[userinfo@]host[:port]`), path, and optional query (`?k=v&...`; reject `#` fragment).
     - Extract explicit URI `host` (stripping `[...]` ONLY around literal IPv6 brackets and optional `:port`):
       - Require **explicit non-empty URI host** (reject `postgres:///db`, `postgres://user:pass@/db`, `postgres://:5432/db`).
       - Reject `,` in host (blocks libpq multi-host fallback bypasses such as `127.0.0.1,attacker.example`).
       - Reject `%` in host (blocks percent-encoded host smuggling AND IPv6 zone IDs such as `[::1%25eth0]` or `[::1%eth0]`).
     - Parse all `&`-separated query parameters (decoding both key and value for comparison, rejecting malformed percent-escapes):
       - **Unconditionally reject** any query parameter named `host` or `hostaddr` (case-insensitive, raw or percent-decoded) — defeats libpq/sqlx host-override & socket smuggling!
       - **Reject duplicate `sslmode` query parameters** (strictly `0` or `1` occurrence allowed; `>= 2` fails closed!).
       - Record `explicit_uri_sslmode: Option<String>` (lowercased).
     - **Strict Loopback Classification:**
       - `is_loopback` is `true` **ONLY** when the explicit URI host is:
         - Parsed `IpAddr::V4(v4)` where `v4 == Ipv4Addr::new(127, 0, 0, 1)` (exact `127.0.0.1`), OR
         - Parsed `IpAddr::V6(v6)` where `v6 == Ipv6Addr::LOCALHOST` (exact `::1`, explicitly treating IPv4-mapped `::ffff:0:0/96` such as `::ffff:127.0.0.1`, `0.0.0.0`, `::`, `127.0.0.1.evil.example`, and `localhost.evil.example` as **non-loopback**!), OR
         - Exact lowercase `"localhost"` (no trailing dot, no subdomains).
   - **Step B — `PgConnectOptions::from_str(raw_url)` Cross-Check (Blocks Ambient `PGHOST` / `PGSSLMODE` & Socket Smuggling!):**
     - Parse via `sqlx::postgres::PgConnectOptions::from_str(raw_url)`.
     - **CRITICAL REDACTION RULE:** On parse error, discard `sqlx::Error` completely and return static `DomainError` (`ErrorCode::RelayFailClosedMisconfigured`, static detail `"invalid PostgreSQL PCA_DATABASE_URL"` — **NEVER** include `err.to_string()` or `raw_url`!).
     - Assert **`opts.get_socket().is_none()`** (blocks Unix domain socket paths regardless of `PGHOST` or query params).
     - Assert normalized `opts.get_host()` (case-insensitive, stripping optional IPv6 brackets) **equals** the explicit URI host parsed in Step A (blocks `PGHOST` or parser-differential smuggling!).
   - **Step C — Dual-Checked Fail-Closed PostgreSQL TLS Enforcement:**
     - If **`!is_loopback`**:
       - Require **BOTH**:
         1. `explicit_uri_sslmode.as_deref()` is `Some("require" | "verify-ca" | "verify-full")` (explicitly present in the URI query string — blocks ambient `PGSSLMODE=require` bypass!), **AND**
         2. `matches!(opts.get_ssl_mode(), PgSslMode::Require | PgSslMode::VerifyCa | PgSslMode::VerifyFull)`.
       - Reject omitted `sslmode`, `disable`, `allow`, and `prefer` fail-closed!
     - If **`is_loopback`**:
       - Permits `PgSslMode::Disable` strictly for local ephemeral loopback parity/staging containers (`127.0.0.1`, `::1`, `localhost`).
     - Custom internal CA certificates (`?sslmode=verify-ca&sslrootcert=/etc/pca/certs/pg-ca.crt` or `?sslmode=verify-full&sslrootcert=...`) are natively parsed by `PgConnectOptions::from_str` and supported cleanly with `tls-rustls-ring-webpki`.
   - Returns `Ok(DatabaseBackendKind::Postgres)`.
4. **Any Other Scheme (`mysql://`, `http://`, bare path, etc.):**
   - Fail closed (`ErrorCode::RelayFailClosedMisconfigured`, static detail `"unsupported PCA_DATABASE_URL scheme"`, **zero raw echo**).

### 3.2 `init_postgres_pool` & `init_relay_db_pool` Bounds, Statement-Log Silence & Multi-Statement DDL (`services/relay-server/src/db.rs`)
1. Enforce `validate_database_url_policy(database_url, ...)?` inside **BOTH** `init_relay_db_pool` AND `init_postgres_pool` (with `init_sqlite_pool("sqlite::memory:")` remaining available strictly for direct library unit tests), so no production or dual-pool caller can bypass the SQLite `:memory:` or non-loopback PostgreSQL TLS policy!
2. Parse `PgConnectOptions::from_str(database_url)` (mapping any error to a static `DomainError` with **zero raw DSN/password/`sqlx::Error` echo**) and call **`.disable_statement_logging()`** (`sqlx::ConnectOptions`) on **BOTH** `PgConnectOptions` and `SqliteConnectOptions` (`SEC-P5S2-SPEC-03`)!
3. Configure bounded pool (`PHASE_5_EXECUTION_PLAN.md:130`):
   ```rust
   use sqlx::ConnectOptions;

   let opts = PgConnectOptions::from_str(database_url)
       .map_err(|_| {
           DomainError::new(
               ErrorCode::RelayFailClosedMisconfigured,
               "relay-server::postgres",
               "init-pg-opts",
           )
           .with_detail("invalid PostgreSQL database URL")
       })?
       .disable_statement_logging();

   let pool = PgPoolOptions::new()
       .max_connections(16)
       .acquire_timeout(Duration::from_secs(5))
       .test_before_acquire(true)
       .connect_with(opts)
       .await
       .map_err(|_| {
           DomainError::new(
               ErrorCode::RelayFailClosedMisconfigured,
               "relay-server::postgres",
               "init-pg-pool",
           )
           .with_detail("failed connecting PostgreSQL pool")
       })?;
   ```
4. **Idempotent Multi-Statement DDL Application via `sqlx::raw_sql`:**
   - **Why NOT `sqlx::query(PG_INITIAL_SCHEMA_SQL)`:** PostgreSQL rejects multi-statement SQL over the extended query (prepared statement) protocol (`cannot insert multiple commands into a prepared statement`).
   - **Required Mechanism (Verified directly in `sqlx-core-0.8.6/src/raw_sql.rs`):** Embed both migrations at compile time via `include_str!("../../../migrations/relay_postgres/0001_initial_schema.sql")` and `include_str!("../../../migrations/relay_postgres/0002_handles_profiles_and_zaps.sql")` and execute each via **`sqlx::raw_sql(...).execute(&pool).await`**, which uses PostgreSQL's simple-query protocol cleanly!
   - Both `0001` (`CREATE TABLE/INDEX IF NOT EXISTS`) and `0002` (`ALTER TABLE community_members ADD COLUMN IF NOT EXISTS payout_target_updated_at_unix BIGINT;` + `CREATE TABLE/INDEX IF NOT EXISTS`) are 100% natively idempotent in PostgreSQL 16+.
5. **`main.rs` Integration (`main.rs:335-341`):**
   - Validate `PCA_DATABASE_URL` via `validate_database_url_policy` right after `PCA_BIND_ADDR` (pre-DB, pre-bind, zero raw echo).
   - Replace `init_sqlite_pool(&db_url).await` with `init_relay_db_pool(&db_url).await`.
   - Static boot error message: `"failed initializing relay database pool"` (zero DSN echo).

---

## 4. Reversible Expand-and-Contract Migrations (`migrations/relay_{postgres,sqlite}/`, Tier 1)

### 4.1 Operational Policy (Expand-and-Contract, `R3.6`, `SEC-P5S2-SPEC-05`)
- `.down.sql` scripts are **STRICTLY FOR STAGE 6 CI & STAGING ROLLBACK DRILLS**.
- Production binaries **MUST NEVER** embed or invoke `.down.sql` files. Routine `< 60 s` binary rollback (`R3.6`) rolls back binary `N` -> `N-1` cleanly against the expanded schema `N` (zero data loss).
- **Mandatory Static Guard Test (`SEC-P5S2-SPEC-05`):** `storage_parity_tests.rs` includes a static workspace scan asserting **`0` occurrences of `.down.sql`** anywhere under `services/relay-server/src/**`.

### 4.2 Exact Verbatim `.down.sql` Specifications

#### 1. `migrations/relay_postgres/0002_handles_profiles_and_zaps.down.sql`
```sql
-- Project_Communty_App — Phase 5 Slice 5.2 Reversible Rollback Drill (PostgreSQL 0002 -> 0001)
-- Tier 1 Immutable Migration Drill Script: NEVER auto-executed in production (R3.6 expand-and-contract).

DROP INDEX IF EXISTS idx_zap_receipt_payments_target;
DROP TABLE IF EXISTS zap_receipt_payments;

DROP INDEX IF EXISTS idx_released_cooldowns_confusable;
DROP TABLE IF EXISTS released_handle_cooldowns;

DROP INDEX IF EXISTS idx_community_handles_pubkey;
DROP INDEX IF EXISTS idx_community_handles_confusable;
DROP TABLE IF EXISTS community_handles;

ALTER TABLE community_members DROP COLUMN IF EXISTS payout_target_updated_at_unix;
```

#### 2. `migrations/relay_postgres/0001_initial_schema.down.sql`
```sql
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
```

#### 3. `migrations/relay_sqlite/0002_handles_profiles_and_zaps.down.sql`
> **SQLite `3.46.0` Syntax Nuance:** Bundled SQLite (`libsqlite3-sys 0.30.1` -> SQLite `3.46.0`) natively supports `ALTER TABLE ... DROP COLUMN` (since `3.35.0`), **NOT** `DROP COLUMN IF EXISTS`. Therefore the SQLite script omits `IF EXISTS` on `DROP COLUMN`, and the drill runner checks column presence via `PRAGMA table_info(community_members)` if invoked repeatedly.

```sql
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
```

#### 4. `migrations/relay_sqlite/0001_initial_schema.down.sql`
```sql
-- Project_Communty_App — Phase 5 Slice 5.2 Reversible Rollback Drill (SQLite WAL 0001 -> empty)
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
```

### 4.3 `N-1` Expand-and-Contract Safety & Existing Test Guard
- **Existing Test Compatibility:** `ws_transport/mod.rs:6478-6607` (`cr_p4s5_09_...`) and `tests/neg_suites/tests/slice6_live_boundaries_and_r3.rs:1374-1393` read strictly the named `0001_initial_schema.sql` and `0002_handles_profiles_and_zaps.sql` files, so adding `.down.sql` files breaks **zero** existing tests.
- **`N-1` Compatibility Proof:** On BOTH SQLite WAL and live PostgreSQL 16+, after applying `0001` + `0002`, prove that `0001`-era queries:
  - `INSERT INTO community_members (pubkey_hex64, roles_json, enrolled_cohorts_json, pinned_payout_target, delegated_shop_pubkey, admitted_at_unix, updated_at_unix, is_banned) VALUES (...)` (omitting `payout_target_updated_at_unix`), and
  - `SELECT pubkey_hex64, roles_json, enrolled_cohorts_json, pinned_payout_target, delegated_shop_pubkey, admitted_at_unix, updated_at_unix, is_banned FROM community_members`
  succeed with `payout_target_updated_at_unix IS NULL` and `0` errors.

---

## 5. Stage 6 Dual-Storage Parity, Rollback Drill & Managed Compose Alignment

### 5.1 Stage 3 (Offline) vs. Stage 6 (Live PostgreSQL 16+) Isolation Contract

| Execution Gate | Command | Environment Variables | Behavior |
|---|---|---|---|
| **Stage 3 (Default PR / R3 Gate)** | `just verify-r3-gate` / `SQLX_OFFLINE=true cargo test --workspace --offline` | `PCA_TEST_POSTGRES_URL` unset, `PCA_REQUIRE_LIVE_POSTGRES` unset | `storage_parity_tests.rs` runs **100% of SQLite WAL parity tests** (including file-backed reopen idempotency, migration `0001->0002->N-1->down->up` drill, Tombstone non-resurrection, Sovereign Export round-trip, and `validate_database_url_policy` TLS fail-closed tests) completely offline. Live-Postgres test helpers detect unset `PCA_TEST_POSTGRES_URL` (with `PCA_REQUIRE_LIVE_POSTGRES != "1"`) and return early cleanly (`0` failures, `0` flakes, `0` Postgres daemon needed!). |
| **Stage 6 (Dual-Storage Parity Gate)** | `just test-storage-parity` | `PCA_TEST_POSTGRES_URL=postgres://...` **AND** `PCA_REQUIRE_LIVE_POSTGRES=1` | Live-Postgres tests **MUST NOT SKIP**: if `PCA_REQUIRE_LIVE_POSTGRES=1` and `PCA_TEST_POSTGRES_URL` is unset or unreachable, every live-Postgres test panics/fails immediately (fail-closed — prevents silent CI greenwash!). |

### 5.2 Portable Cross-Platform Orchestrator (`scripts/test_storage_parity.mjs` + `just test-storage-parity`, `SEC-P5S2-SPEC-05`)
Add recipe `test-storage-parity` to Tier-1 `justfile` invoking `node scripts/test_storage_parity.mjs` (portable across Windows, macOS, and Linux — zero bash-only assumptions):
1. **PostgreSQL Resolution (Two Modes):**
   - **Pre-provisioned CI Service Mode:** If `process.env.PCA_TEST_POSTGRES_URL` is already set (e.g., GitHub Actions `services: postgres:16.8-alpine` bound to `127.0.0.1`), use it directly without spawning Docker.
   - **Local / Ephemeral Docker Mode:** Otherwise check `docker info`, generate a random ephemeral password (`crypto.randomBytes(24).toString('hex')` — **never printed to stdout/stderr and NEVER passed via CLI `argv`!**), and launch an ephemeral loopback-only container passing **`-e POSTGRES_PASSWORD`** (key name ONLY in `argv`, with value supplied strictly through the child process `env` object!):
     ```text
     spawnSync("docker", [
       "run", "-d", "--rm", "--name", containerName,
       "-p", "127.0.0.1:0:5432",
       "-e", "POSTGRES_DB=pca_relay_parity",
       "-e", "POSTGRES_USER=pca_parity",
       "-e", "POSTGRES_PASSWORD",   // value read from child-process env ONLY — zero argv exposure!
       postgresImage,
     ], { env: { ...process.env, POSTGRES_PASSWORD: ephemeralPassword } })
     ```
     *(Respect optional `PCA_POSTGRES_IMAGE` env var so CI can pin `postgres:16.8-alpine@sha256:<RESOLVED_DIGEST>`!)*
   - Discover the assigned host port via `docker port <name> 5432/tcp`, poll `docker exec <name> pg_isready -U pca_parity -d pca_relay_parity` (bounded 30s timeout), and construct `PCA_TEST_POSTGRES_URL=postgres://pca_parity:<ephemeral>@127.0.0.1:<port>/pca_relay_parity?sslmode=disable` strictly in memory.
   - **Zero DSN / Credential Logging (`SEC-P5S2-SPEC-05`):** NEVER log `PCA_TEST_POSTGRES_URL` or `POSTGRES_PASSWORD` on startup, success, OR error/failure paths!
2. **Execution:** Spawn `cargo test -p relay-server --test storage_parity_tests -- --nocapture` with `{ ...process.env, PCA_TEST_POSTGRES_URL, PCA_REQUIRE_LIVE_POSTGRES: "1" }`.
3. **Guaranteed Cleanup:** Wrap execution in `try { ... } finally { ... }` that runs `docker rm -f <name>` whenever the script spawned the container, and propagates the exact `cargo test` exit code.

### 5.3 Per-Test Schema Isolation on Live PostgreSQL (`SEC-P5S2-SPEC-05`)
To keep `storage_parity_tests.rs` safe under Rust's parallel test harness (`cargo test` multi-threaded default):
- Each Postgres test helper generates a unique schema name, **strictly validates it against `^test_[a-z0-9_]+$`** (`SEC-P5S2-SPEC-05`, rejecting any non-matching identifier before DDL execution), executes `CREATE SCHEMA <schema_name>;`, connects via `PgConnectOptions::options([("search_path", schema_name)])`, executes the full test inside that schema, and drops it (`DROP SCHEMA <schema_name> CASCADE`) at teardown.
- All 9 tables and 9 indexes in `migrations/relay_postgres/{0001,0002}.sql` use unqualified object names (directly verified), so per-test `CREATE SCHEMA` + `search_path` executes in `< 20 ms`, requires zero `CREATE DATABASE` superuser locks, and guarantees 100% parallel test isolation on both local Docker and GitHub Actions Postgres services.

### 5.4 Mandatory 5-Pillar Verification Suite (`services/relay-server/tests/storage_parity_tests.rs`)

Every parity test executes the **exact same parameterized assertion harness** against BOTH a fresh file-backed **SQLite WAL** database AND an isolated **live PostgreSQL 16+** schema:

1. **Pillar 1 — Full Wire, Security & Ops Parity (`NEG-01`–`NEG-18`):**
   - `NIP-42` `±300s` auth gate (`NEG-02`), closed membership enforcement, `NIP-29` `h`+`d`-tag channel ACLs + live `CLOSED`-before-`EVENT` revocation (`NEG-13`), `NIP-70` protected-event handling, `NIP-04` legacy DM ban, `NIP-40` expiration filtering, `QueryBuilder` dynamic `REQ` filters (`kinds`, `authors`, `ids`, `since`, `until`, `limit`), and `kind:0` / `kind:30402` replaceable semantics.
   - `NIP-99` Decision A1/A5 caps (`verified_merchant_discount` active & 24h promo limits, delegated `ShopManager` pin enforcement).
   - Embedded Blossom Class A / B-1 / B-2 uploads (`409 Conflict` on SHA collision), `delete_token_hash` capability deletion, `90d` Class B-2 Hard-TTL GC, `blossom_denylist` purge, and raw PDF quarantine + sanitized promotion.
   - **Direct Live PostgreSQL DB-Constraint Enforcement Proof:** Execute raw `INSERT INTO blossom_blobs (... storage_class='B-2', uploader_pubkey='<hex64>' ...)` on BOTH SQLite WAL and live PostgreSQL 16+ and assert **DB-level `CHECK (storage_class != 'B-2' OR uploader_pubkey IS NULL)` REJECTION**! Also prove DB-level `CHECK (kind NOT IN (22242, 27235))` rejection on `nostr_events` and `CHECK (amount_msat > 0)` rejection on `zap_receipt_payments`.
   - Mode A Handles (`PUT /api/v1/handles/{personal,shop}`), `reserved_pending_backup` anti-downgrade, `rename_count_30d` (`INT4`) cap & `30d` privileged cooldown upsert, `/.well-known/nostr.json` & `/.well-known/lnurlp/{handle}`, `kind:9735` NIP-57 zap receipt + `payment_hash` anti-inflation dedup, and 2nd-screen POS display sessions.
   - `/readyz` & `/metrics` assertions proving `db_backend == "sqlite"` and `pca_build_info{db_backend="sqlite"} 1` on SQLite WAL vs. `db_backend == "postgres"` and `pca_build_info{db_backend="postgres"} 1` on live PostgreSQL 16+.
   - File-backed DB reopen idempotency (calling `init_sqlite_pool` twice on the same SQLite file AND `init_postgres_pool` twice on the same Postgres schema succeeds with `0` errors).
   - **Fail-Closed `validate_database_url_policy` Bypass & Zero-Echo Suite (`SEC-P5S2-SPEC-01`, 11+ Vectors):**
     1. Empty `""`, leading/trailing whitespace (`" sqlite:///tmp/a.db"`, `"postgres://u:<REDACTED_SECRET>@127.0.0.1/db "`), `\u{FFFD}`, backslash `\`, and control/DEL bytes (`\r`, `\n`, `\0`, `0x1f`, `0x7f`) -> REJECT.
     2. Unrecognized schemes (`mysql://...`, `http://...`, bare `/var/lib/pca/relay.db`) -> REJECT.
     3. SQLite bypasses: `sqlite://` (empty path), `sqlite::memory:`, `sqlite://:memory:`, `sqlite:///tmp/a.db?mode=memory`, percent-encoded `sqlite://%3Amemory%3A`, `sqlite:///tmp/a.db?mode=%6demory` -> REJECT.
     4. Empty Postgres URI host / Unix-socket smuggling (`postgres:///pca_relay`, `postgres://u:<REDACTED_SECRET>@/pca_relay`, `postgres://:5432/pca_relay`) -> REJECT.
     5. Multi-host comma bypass (`postgres://u:<REDACTED_SECRET>@127.0.0.1,db.evil.example:5432/pca_relay?sslmode=disable`) -> REJECT.
     6. Percent-encoded host & IPv6 zone ID (`postgres://u:<REDACTED_SECRET>@[::1%25eth0]:5432/db?sslmode=disable`, `postgres://u:<REDACTED_SECRET>@127.0.0.%31:5432/db?sslmode=disable`) -> REJECT.
     7. Query-param host override (`?host=evil.example`, `?HOST=/tmp`, `?hostaddr=198.51.100.1`, `?%68ost=evil.example`) -> REJECT.
     8. Duplicate `sslmode` ambiguity (`?sslmode=disable&sslmode=require`, `?sslmode=require&sslmode=disable`) -> REJECT.
     9. Non-loopback TLS downgrade / omission (`postgres://u:<REDACTED_SECRET>@postgres:5432/pca_relay` with omitted `sslmode` — even when ambient `PGSSLMODE=require` is set! — plus `sslmode=disable`, `sslmode=allow`, `sslmode=prefer`) -> REJECT.
     10. Loopback lookalikes treated strictly as non-loopback (`::ffff:127.0.0.1`, `0.0.0.0`, `::`, `127.0.0.1.evil.example`, `localhost.evil.example` with `sslmode=disable`) -> REJECT.
     11. **Zero-Password-Echo Assertion:** Embed a unique sentinel password in every rejected DSN and assert that the sentinel NEVER appears in `DomainError::to_string()` or `detail`!
     12. Positive allowlist: `sqlite:///var/lib/pca/relay.db`, non-loopback `postgres://...` with explicit `sslmode=require|verify-ca|verify-full`, and exact loopback (`127.0.0.1`, `[::1]`, `localhost`) with `sslmode=disable` -> ACCEPT.
   - **Static `.down.sql` Isolation Guard (`SEC-P5S2-SPEC-05`):** Assert `0` references to `.down.sql` exist anywhere under `services/relay-server/src/**`.
2. **Pillar 2 — Reversible Migration Up / `N-1` Compat / Down / Up Drill:**
   - Start from an empty DB/schema -> apply `0001_initial_schema.sql` -> seed `0001` rows -> apply `0002_handles_profiles_and_zaps.sql` -> run `N-1` expand-and-contract `0001`-era `SELECT` & `INSERT` queries (omitting `payout_target_updated_at_unix`) -> seed `0002` rows -> execute `0002_handles_profiles_and_zaps.down.sql` -> assert `0002` tables/indexes and `payout_target_updated_at_unix` column are gone while `0001` rows remain intact -> re-apply `0002_handles_profiles_and_zaps.sql` -> execute `0001_initial_schema.down.sql` (after `0002.down`) -> assert all 9 tables/9 indexes are gone -> re-apply `0001` + `0002` -> re-verify live `CHECK (storage_class != 'B-2' OR uploader_pubkey IS NULL)` constraint survived `down -> up` with `0` schema drift!
3. **Pillar 3 — Immutable Tombstone Non-Resurrection Drill (`NEG-11`):**
   - On BOTH SQLite WAL and live PostgreSQL 16+: seed an event + Blossom blob, capture pre-purge signed `SovereignExportBundle` snapshot, purge the event + blob and record Tombstones in `backup_tombstone_ledger`, import the pre-purge snapshot (simulating backup restore + tombstone ledger replay), and assert **`0` resurrected events and `0` resurrected blobs**, plus subsequent WS `EVENT` / Blossom `PUT` re-upload of those IDs is rejected.
4. **Pillar 4 — Cross-Engine Sovereign Exit Round-Trip (`PostgreSQL 16+ -> Fresh BYOR SQLite WAL`):**
   - Populate a live **PostgreSQL 16+** node with members (including `is_banned = 1`, `payout_target_updated_at_unix`), events across multiple channels/kinds (including `kind:0`, `kind:30402`, `kind:9735`), Class A / B-1 / B-2 Blossom blobs (`uploader_pubkey: null` on Class B-2), `blossom_denylist`, `backup_tombstone_ledger`, `moderation_audit_log` hash chain, `community_handles` (`rename_count_30d > 0`), `released_handle_cooldowns`, and `zap_receipt_payments`.
   - Call `export_community_bundle(&pg_pool, ...)` -> `import_community_bundle_into_fresh_db(&fresh_sqlite_pool, ...)`.
   - Assert:
     - `100%` BIP-340 Schnorr event signatures + `manifest.sig` verified
     - `audit_log_chain` hash continuity intact
     - Class B-2 blobs preserve `uploader_pubkey == None`
     - `0` Tombstone/denylist resurrections
     - Re-exporting from the imported SQLite WAL node produces **byte-for-byte identical canonical payload state** (same members, events, blobs, handles, cooldowns, zap receipts, denylist, tombstones, audit log)!
   - Also execute reverse sanity import (`SQLite WAL -> fresh PostgreSQL 16+`) to prove full bidirectional portability!
5. **Pillar 5 — Composition with Stage 6 Real-Engine Sandbox & BYOR Benchmark (`PHASE_5_EXECUTION_PLAN.md` §3.3 #5):**
   - `just test-storage-parity` cleanly owns the dual-storage parity & rollback drill (Pillars 1–4 above).
   - Stage 6 real-engine PDF sandbox (`pdf-sanitizer-worker`), live `clamd` EICAR detection, and `500`-WS `1 vCPU / 1 GB RAM` BYOR load benchmark (`PHASE_5_EXECUTION_PLAN.md` §3.3 #5) compose alongside `just test-storage-parity` as dedicated Stage 6 recipes/scripts in Slice 5.2 before closing the Slice 5.2 Exit Gate.

### 5.5 Managed Compose (`docker-compose.managed.yml`) & `.env.managed.example` TLS Alignment Note
Direct inspection of `infra/compose/docker-compose.managed.yml:45-46,89-125` and `infra/compose/.env.managed.example:29-31` identified an important deployment seam that Slice 5.2 (`implementer` + `deploy-ops`) MUST align cleanly:
- `infra/compose/.env.managed.example:31` already documents:
  `PCA_DATABASE_URL=postgres://pca_relay:<REDACTED_SECRET>@postgres:5432/pca_relay?sslmode=require`
- Hostname `postgres` on internal `db_net` is **non-loopback**, so Slice 5.2's fail-closed TLS boot gate (`Section 3.1`) **MANDATES** `sslmode=require` / `verify-ca` / `verify-full`.
- **Current Gap:** `infra/compose/docker-compose.managed.yml:89-125` launches `postgres:16.8-alpine` without PostgreSQL SSL configured (`ssl=off` by default in upstream Postgres Docker image). Attempting `?sslmode=require` against an SSL-disabled Postgres container will fail the TLS handshake!
- **Required Slice 5.2 Alignment for Managed Compose (`deploy-ops` + `implementer`, `SEC-P5S2-SPEC-05`):**
  1. **`.gitignore` Secret Exclusion (Tier-1 HITL):** Add `infra/compose/certs/` to root `.gitignore` so locally generated TLS certificates, private keys, and CA serials can NEVER be committed to Git.
  2. **Hardened PostgreSQL TLS (`docker-compose.managed.yml`):** Enable TLS 1.2+ on the Managed `postgres` service with:
     `command: ["postgres", "-c", "ssl=on", "-c", "ssl_min_protocol_version=TLSv1.2", "-c", "ssl_cert_file=/etc/postgresql/ssl/server.crt", "-c", "ssl_key_file=/etc/postgresql/ssl/server.key"]`
     preserving strict **`0600` UID `70`** (`postgres` user on Alpine) private key ownership — either via pre-provisioned host `0600` UID `70` bind mount OR a `:ro` mount copied at container start into a `0700` `tmpfs` owned by UID `70` (never world-readable `0644` keys!).
  3. **Strict Certificate Verification Mount on `relay-server`:** Mount `./certs/postgres/pg-ca.crt:/etc/pca/certs/pg-ca.crt:ro` into `relay-server` so staging and production Managed nodes can enforce `sslmode=verify-full&sslrootcert=/etc/pca/certs/pg-ca.crt` (with `sslmode=require` as the minimum floor in `.env.managed.example`).
  4. **Server-Side `pg_hba.conf` Hardening:** Document `hostssl` / `hostnossl all all all reject` enforcement for `db_net` inside `docs/ops/STAGING_AND_BYOR_DEPLOYMENT_RUNBOOK.md`.
  5. Update `docker-compose.managed.yml:46` and `.env.managed.example:29-31` so Managed Path B targets `postgres://pca_relay:<REDACTED_SECRET>@postgres:5432/pca_relay?sslmode=require` (or `verify-full&sslrootcert=/etc/pca/certs/pg-ca.crt`), while BYOR Path A (`docker-compose.byor.yml`) remains `sqlite:///var/lib/pca/relay.db`.
  6. Meanwhile, `scripts/test_storage_parity.mjs` binds ephemeral Postgres strictly to loopback `127.0.0.1:<port>` using `sslmode=disable` (permitted ONLY for loopback hosts by Section 3.1), passes `POSTGRES_PASSWORD` strictly via child-process `env` (never `argv`), never logs `PCA_TEST_POSTGRES_URL`, and keeps Stage 6 parity execution deterministic while unit/parity tests independently verify all 11+ non-loopback TLS & URI bypass rejections!

---

## 6. Slice 5.2 Implementation & Gate Verification Checklist

### Explicit Tier-1 HITL Governance Files Requiring Human Operator Sign-Off Before Edit
In addition to the Slice 5.2 Rust/migration/harness Tier-1 paths (`services/relay-server/Cargo.toml`, `Cargo.lock`, `services/relay-server/src/{db,lib,main,startup_preflight,tombstone_ledger,sovereign_export}.rs`, `migrations/relay_{postgres,sqlite}/*.down.sql`, `justfile`, `scripts/test_storage_parity.mjs`, `services/relay-server/tests/storage_parity_tests.rs`, `tests/neg_suites/tests/neg_15_handles_profiles_and_zaps.rs`), the following **4 Tier-1 policy/governance files** require explicit Human Operator HITL sign-off per `SEC-P5S2-SPEC-02`, `SEC-P5S2-SPEC-05`, and `SEC-P5S2-SPEC-06`:
1. **`deny.toml`** — scoped `[licenses].exceptions` for `webpki-roots` (`CDLA-Permissive-2.0`) and `ring` (`OpenSSL`), `[[licenses.clarify]]` for `ring`, and `[bans].deny` `{ name = "openssl-sys", wrappers = [] }` (`0` `[advisories].ignore`).
2. **`.gitignore`** — add `infra/compose/certs/` (zero committed certs/keys/serials).
3. **`.agents/hooks/guard.mjs`** — add `"services/relay-server/src/db.rs"` to `TIER_1_EXPLICIT_GLOBS` (`L118-121`).
4. **`docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`** — add `services/relay-server/src/db.rs` to Tier-1 protected paths (§4).

### Gate Verification Checklist
Before declaring Slice 5.2 ready for independent `security-auditor`, `qa-strategist`, `code-reviewer`, and `deploy-ops` gate reviews:
- [ ] `services/relay-server/Cargo.toml:17` updated to `features = ["runtime-tokio", "sqlite", "postgres", "tls-rustls-ring-webpki"]` (`default-features = false`) and `Cargo.lock` refreshed with patched TLS floors (`webpki-roots >= 0.26.11` / re-exporting `>= 1.0.10`, non-vulnerable `rustls-webpki`, `ring >= 0.17.12` closing `RUSTSEC-2026-0381`, `RUSTSEC-2026-0382`, `RUSTSEC-2025-0009`).
- [ ] Tier-1 `deny.toml` updated with scoped `[licenses].exceptions` ONLY for `webpki-roots` (`CDLA-Permissive-2.0`) and `ring` (`OpenSSL`), `[[licenses.clarify]]` for `ring` (verified hash), `[bans].deny` for `openssl-sys`, and **`0` `[advisories].ignore`** waivers; `cargo deny check advisories licenses bans sources --locked` exits `0`.
- [ ] Tier-1 `.agents/hooks/guard.mjs` (`TIER_1_EXPLICIT_GLOBS`), `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`, and `.gitignore` (`infra/compose/certs/`) updated with Human HITL approval.
- [ ] `just check-zero-lopdf` exits `0` (`0` `lopdf` dependencies in `relay-server` or client crates).
- [ ] `services/relay-server/src/db.rs` implemented with explicit `RelayDbPool` / `RelayDbPoolRef` / `RelayDbTx` / `RelayRow` (strictly non-panicking `try_get_*`) / `BindParam`, **`sql: &'static str`** on all execution methods, full 5-state SQL lexical `rewrite_sqlite_placeholders_for_pg` (rewriting ONLY `?` + `[1-9][0-9]*`), **`.disable_statement_logging()`** on BOTH SQLite & Postgres, `init_sqlite_pool` (with comment-stripping reopen-idempotency fix!), `init_postgres_pool` (`sqlx::raw_sql`, `max_connections = 16`, `acquire_timeout = 5s`), and `init_relay_db_pool` (enforcing `validate_database_url_policy`).
- [ ] All 3 `INTEGER` (`INT4`) columns (`is_banned`, `kind`, `rename_count_30d`) AND all 5 `SELECT 1` sites migrated to `i32`; all 11 `INSERT OR IGNORE` and 4 `INSERT OR REPLACE` sites normalized to ANSI SQL; pre-tx `sovereign_export` intra-bundle handle & zap uniqueness + hex/range validation enforced (`SEC-P5S2-SPEC-04`); `QueryBuilder` NIP-01 `REQ` dual-dispatched.
- [ ] Fail-closed `validate_database_url_policy` (`SEC-P5S2-SPEC-01`) passes all 11+ bypass & zero-password-echo tests (no `.trim()`, percent-decoded SQLite `:memory:`/`mode=memory` reject, explicit Postgres URI host + `opts.get_socket().is_none()` + `opts.get_host()` match, `,`/`%`/zone-ID/`host`/`hostaddr`/duplicate-`sslmode` reject, exact `127.0.0.1`/`::1`/`localhost` loopback only, dual-checked non-loopback `sslmode`).
- [ ] `/readyz` and `/metrics` dynamically emit `db_backend="sqlite"` or `db_backend="postgres"`.
- [ ] All 4 reversible `.down.sql` scripts added under `migrations/relay_postgres/` and `migrations/relay_sqlite/`, AND static test confirms `0` `.down.sql` references under `services/relay-server/src/**`.
- [ ] `tests/neg_suites/tests/neg_15_handles_profiles_and_zaps.rs` 3-line pool query update applied cleanly; 100% of existing tests pass unmodified.
- [ ] **`SQLX_OFFLINE=true cargo test --workspace --offline`** and `just verify-r3-gate` remain 100% offline-green (`0` running Postgres daemon, `0` skipped failures, `0` warnings under `cargo clippy --workspace --all-targets -- -D warnings`).
- [ ] **`just test-storage-parity`** (`scripts/test_storage_parity.mjs` passing `-e POSTGRES_PASSWORD` via child `env` only & zero DSN logging + `services/relay-server/tests/storage_parity_tests.rs` with `PCA_REQUIRE_LIVE_POSTGRES=1` and `^test_[a-z0-9_]+$` schema validation) passes all 4 parity pillars across SQLite WAL and live PostgreSQL 16+.
- [ ] `infra/compose/docker-compose.managed.yml` (`ssl=on`, `ssl_min_protocol_version=TLSv1.2`, `0600` UID `70` key handling, `/etc/pca/certs/pg-ca.crt:ro` mount on `relay-server`), `.env.managed.example`, and `docs/ops/STAGING_AND_BYOR_DEPLOYMENT_RUNBOOK.md` (`pg_hba.conf` `hostssl`/`hostnossl ... reject`) aligned.
