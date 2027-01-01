# ADR-0004: Community Relay, Dual Persistence (BYOR / Managed) & Embedded Blossom Stack

- **Status:** `Accepted` *(Option B Rust Selected; Phase 3 Gate Unanimous PASS; Approved by Human Operator Ramon Korpel — 2026-12-10; Partially superseded on commercial Managed Relay-in-a-Box framing by [`ADR-0008`](ADR-0008-pure-foss-self-hosting-and-local-ai-scope.md) — 2027-01-01)*
- **Date:** `2026-12-10`
- **Authors:** `architect`
- **Reviewers:** `security-auditor`, `qa-strategist`, `deploy-ops`, `code-reviewer`
- **Phase:** `Phase 3 (Architecture & Tech-Stack Decision Gates)`

> **Partial Superseding Note ([`ADR-0008`](ADR-0008-pure-foss-self-hosting-and-local-ai-scope.md), `2027-01-01`):** Historical `Accepted` prose below is preserved verbatim per `docs/workflow/COORDINATION_AND_GATES.md` §4.5. All commercial **Path B — Managed Relay-in-a-Box** / managed hosting provisions in §1 and §4 are formally superseded by **`ADR-0008`** (100% free pure MIT FOSS, dual self-hosted persistence: **Self-Hosted SQLite WAL [BYOR]** & **Self-Hosted PostgreSQL 16.8 TLS + Observability** [`docker-compose.postgres-observability.yml`], permanent removal of `FF_MANAGED_TENANT_PROVISIONING`, and `1-Click Sovereign Exit` reframed strictly for hardware-/VPS-migration & disaster recovery). All Rust/`Axum`/`sqlx`/Blossom/jailed-PDF/security invariants remain `100%` active.

---

## 1. Context

Every local community operates as an autonomous, host-authoritative **Closed Circular-Economy Relay + Embedded Blossom Media Server** obeying identical wire semantics across two parity deployment modes (`FR-009`, `INT-08`):
1. **Path A — Bring-Your-Own-Relay (BYOR):** Runs cleanly inside a `$5–$10/mo` VPS (`1–2 vCPU`, `1–2 GB RAM`, `20–40 GB SSD`), Start9, or Umbrel node supporting `50–5,000` members, `>= 500` concurrent WebSockets, and `>= 200` Verified Merchants.
2. **Path B — Managed Relay-in-a-Box:** Host-authoritative multi-tenant deployment (`<slug>.communities.<host>`, zero custom tenant wire tags) supporting `>= 100` strictly isolated communities with **1-click Sovereign Exit Export** (`events.jsonl`, `blossom/<sha256>`, `blossom_index.json`, `denylist_sha256.json`, `governance_state.json`, `audit_log_chain.jsonl`, `manifest.json` + `manifest.sig`).

Unlike a generic public Nostr relay, our Community Relay enforces extensive domain-specific security gates: 7-point fail-closed boot (`REQUIRE_RELAY_MEMBERSHIP=true`), `NIP-42` `±300s` on BOTH `REQ` & `EVENT`, `NIP-43` QR/WoT admission, Decision A1 `shop_manager`/`cashier_pos` delegation & Owner override, Decision A3 Hybrid Blossom (`Class A` / `B-1` / `B-2` with `uploader_pubkey: null`), Decision A5 merchant quotas, `FE-01` `NIP-52`/`23` gates, `FE-03` role-gated `NIP-29` channels (`SEC-EXP-01`), and `OQ-EXP-01` Homework quotas. This ADR scores Go (`Khatru`/`Khatru29`) vs. Rust (`Axum` + shared `CoreProtocolEngine`) vs. Node (`Fastify`) objectively ([`PHASE_3_STACK_EVALUATION_MATRIX.md`](../planning/PHASE_3_STACK_EVALUATION_MATRIX.md) §4.3), closing `SEC-P3-01`, `SEC-P3-03`, `CR-P3-02`, `CR-P3-03`, `CR-P3-07`, `QA-P3-01`, and `QA-P3-02`.

> **Precedence Note (`PHASE_2_INTEGRATION_CONTRACTS.md` §5):** Upon acceptance, **`ADR-0003` and `ADR-0004` formally supersede earlier pre-Phase-3 wording in [`PHASE_2_INTEGRATION_CONTRACTS.md`](../architecture/PHASE_2_INTEGRATION_CONTRACTS.md) §5** wherever Phase 3 security closures (`SEC-EXP-01`–`SEC-EXP-05`, including `OQ-EXP-01` canonical `HOMEWORK_*` quotas and zero-correlation Class B-2 capability-token deletion) tighten or refine the pre-Phase-3 Feature Expansion Addendum.

---

## 2. Decision Drivers

- **Core Values (Open-Source, Decentralization & Sovereignty):** Permissive FOSS/public-domain licensing, single static low-RAM binary running on `$5/mo` BYOR Linux/ARM64 nodes, zero proprietary cloud database dependencies (`SQLite` BYOR + `PostgreSQL` Managed parity), and verified 1-click sovereign exit.
- **Zero Security Policy Drift (`SEC-P2-004`, `SEC-EXP-01`):** Identical validation rules on Client and Relay across 14 negative security suites (`NEG-01`–`NEG-14`) without cross-language drift.
- **Security Conditions Closed (`SEC-EXP-01`, `SEC-EXP-05`, `OQ-EXP-01`, `P3-CARRY-03`, `SEC-P3-01`, `SEC-P3-03`):**
  - `SEC-EXP-01`: `NIP-29` ACL filtering on **BOTH** `h`-tags **AND** `d`-tagged addressable group events (`kind:39000–39003`), plus cohort-tagged `NIP-52` (`kind:31922–31925`), `#board-private` (`owner`/`board_admin`/`moderator`) coverage, and **immediate live WebSocket `CLOSED` (`RELAY_CHANNEL_ACL_DENIED`) teardown on role revocation**.
  - `SEC-EXP-05` / `OQ-EXP-01` / `SEC-P3-01`: Per-learner Class B-2 Homework canonical `HOMEWORK_*` quotas, zero-correlation `delete_token_hash = SHA256(random_256bit_token)` post-`"PASS"` purge preserving `uploader_pubkey: null`, and `HOMEWORK_CLASS_B2_HARD_TTL_DAYS = 90` server-side hard-TTL GC backstop; `#merchants` `shop_manager` policy reconciliation; `kind:31924` calendar write-gating & `NIP-52` `g`-tag/coordinate-URL rejection.
  - `SEC-P3-03`: Zero in-process `lopdf` / untrusted PDF parsing inside `services/relay-server`; BOTH `lopdf` inspection AND `qpdf` static rewrite execute strictly inside the jailed `--network=none` `services/pdf-sanitizer-worker`.
- **R3 Readiness (`QA-P3-02`):** Single-command offline workspace testing (`SQLX_OFFLINE=true` dual SQLite/PostgreSQL `.sqlx/` caches), compile-time parameterized SQL, reversible expand-and-contract migrations, and shared 16-class R3.3 redaction.

---

## 3. Options Considered

Evaluated transparently in [`PHASE_3_STACK_EVALUATION_MATRIX.md`](../planning/PHASE_3_STACK_EVALUATION_MATRIX.md) §4.3:

- **Option A — Go (`Khatru` / `Khatru29` [`The Unlicense`] + `eventstore` [SQLite BYOR / PostgreSQL Managed] + `khatru/blossom`): `4.38 / 5.00`** *(Strong Pre-Validated Fallback)*
  - *Pros:* Purpose-built, battle-tested Nostr relay framework with native `NIP-42`, `relay29`, `NIP-11`, `NIP-77`, `NIP-86`, `khatru/blossom`, and `eventstore` SQLite/PostgreSQL drivers; public-domain license (`The Unlicense`); ultra-fast `go build` & tiny static binary (`~30–80 MB` RAM).
  - *Cons:* **Splits protocol validation across two languages (Rust Client vs. Go Relay)** — forcing duplicate implementations and duplicate test suites (`NEG-01`–`NEG-14`) of 15+ custom circular-economy security policies (`NIP-43`, A1 `shop_manager` delegation, A5 quotas, `SEC-EXP-01` `d`-tag ACL + live `CLOSED` revocation, `uploader_pubkey: null` Class B-2, flattened static PDF, 16-class R3.3 redactor), introducing cross-language drift risk and adding a 3rd language (`Go`) to the monorepo.
- **Option B — Rust (`Axum` + `Tokio` + `rust-nostr` + `sqlx` [SQLite BYOR / PostgreSQL Managed] + Embedded Blossom, MIT/Apache-2.0) Sharing `CoreProtocolEngine` Crates Directly: `4.78 / 5.00`**
  - *Pros:* **Single Source of Truth — zero cross-language policy drift!** The exact same `crates/core-protocol-engine`, `crates/core-redaction`, and `crates/adapter-relay-policy` crates execute on **BOTH Client and Relay**; single static MUSL binary (`~15–25 MB`, `~20–50 MB` RAM on `$5/mo` VPS / ARM64 Start9/Umbrel); compile-time parameterized `sqlx` queries (`SQLX_OFFLINE=true` dual SQLite/PostgreSQL `.sqlx/` caches) across SQLite WAL (BYOR) and PostgreSQL (Managed); pure-Rust EXIF stripping (`img-parts`/`image`) while offloading ALL untrusted PDF parsing (`lopdf` + `qpdf`) strictly to the jailed `--network=none` `services/pdf-sanitizer-worker` (`SEC-P3-03`); keeps the entire repository strictly **2 languages (`Rust` + `Dart`)**; single `SQLX_OFFLINE=true cargo test --workspace --offline` proves `NEG-01`–`NEG-14` directly against the real relay policy engine!
  - *Cons:* **Honest Implementation Cost:** Unlike `Khatru`/`Khatru29`, Rust has no drop-in composable NIP-29/43/Blossom relay shell — the team must author & maintain ~1,500–2,500 LOC of clean `Axum` WebSocket loop, subscription registry, `NIP-86` RPC, and dual SQLite/PostgreSQL `sqlx` filter SQL compilation in Phase 4, and clean Rust CI builds are slower than Go (mitigated via `sccache`/`cargo-chef`).
- **Option C — TypeScript / Node.js (`Fastify` + `nostr-tools` + PostgreSQL): `3.58 / 5.00`**
  - *Pros:* Familiar JS ergonomics.
  - *Cons:* High V8 + mandatory PostgreSQL memory footprint violates `$5/mo` `1 GB` RAM BYOR target; slow JS Schnorr verification; cross-language policy drift + npm supply-chain exposure.

---

## 4. Decision

**Adopt Option B: Rust (`Axum` + `Tokio` + `rust-nostr` + `sqlx` dual SQLite WAL [BYOR] / PostgreSQL [Managed] + Embedded Blossom) packaged as a single static binary (`services/relay-server`) directly reusing `crates/core-protocol-engine` and `crates/core-redaction`.**

> **Objective Human Decision Note (Pre-Validated Fallback):** Option A (**Go `Khatru`/`Khatru29`**, `4.38 / 5.00`) is a highly credible runner-up. If the Human Operator prefers inheriting `Khatru29`'s battle-tested Nostr relay shell over eliminating cross-language Rust/Go policy duplication, selecting Option A is cleanly supported **provided** CI enforces shared cross-language golden JSON contract vectors (`NEG-01`–`NEG-14`) across both Rust and Go.

### 4.1 Persistence, Offline `sqlx` Caches & Hosting Parity (`INT-08`, `CR-P3-07`, `QA-P3-02`)
- **Dual Storage Trait (`EventStorePort`) & Offline Build Caches (`QA-P3-02`):** Implemented cleanly over `sqlx` with **`SQLX_OFFLINE=true`** and committed dual **SQLite + PostgreSQL `.sqlx/` offline query caches** so `--network=none` hermetic CI and agent sandboxes compile cleanly without any live database daemon:
  - **BYOR Mode:** Embedded **SQLite (WAL mode, `synchronous=NORMAL`, FTS5 for `NIP-50`)** + local filesystem Blossom storage (`blossom/<sha256>`) — zero external database daemon required on `$5/mo` VPS, Start9, or Umbrel!
  - **Managed Relay-in-a-Box Mode:** **PostgreSQL 16+** (row/schema-level `tenant_id` derived strictly from validated TLS SNI / `Host` header, zero custom tenant wire tags) + FOSS S3-compatible object storage standardized on **Garage (`AGPLv3`)** / **local NVMe volume** / **commodity S3-compatible providers** behind `MediaBlobPort` *(archived `MinIO` CE explicitly dropped per `CR-P3-07`)*.
  - **Staged Dual-Backend Verification Split:** **Stage 3 (Zero-Network CI / R3 Sandbox)** executes `InMemoryEventStore` + `sqlite::memory:` (`SQLX_OFFLINE=true cargo test --workspace --offline`); **Stage 6 (Parity Integration CI)** executes loopback ephemeral **PostgreSQL 16+** alongside **SQLite WAL** (`just test-storage-parity`) verifying identical wire, ACL, Tombstone, and Sovereign Export behavior.
- **Reversible Migrations (`R3.6`):** All `migrations/relay_sqlite/` and `migrations/relay_postgres/` follow strict expand-and-contract reversible SQL migrations verified against the **Immutable Backup Purge Tombstone Ledger** (`tombstone_ledger.rs`).
- **7-Point Fail-Closed Boot Preflight (`startup_preflight.rs`):** Process exits non-zero if `REQUIRE_RELAY_MEMBERSHIP != true`, `NIP42_ENFORCE_READ/WRITE != true`, `REJECT_LEGACY_NIP04 != true`, canonical `wss://` URL unset, rate-limiter unset, or bootstrap `OWNER_PUBKEY` / tenant routing invalid.

### 4.2 Security Closures (`SEC-EXP-01`, `SEC-EXP-05`, `OQ-EXP-01`, `SEC-P3-01`, `SEC-P3-03`, `CR-P3-02`, `CR-P3-03`)
1. **Complete `NIP-29` `h`-Tag + `d`-Tag ACL Filtering & Live Revocation (`SEC-EXP-01`):**
   - Relay `REQ` filter engine (`crates/adapter-relay-policy`) enforces per-channel role ACLs on **BOTH**:
     - `h`-tagged channel events (`kind:1/7/9/10/11/12/1111/30402/30403/...`), **AND**
     - **`d`-tagged addressable `NIP-29` metadata/admin/member/role events (`kind:39000`, `39001`, `39002`, `39003`)**, **AND**
     - **cohort-tagged `NIP-52` calendar events & RSVPs (`kind:31922`, `31923`, `31924`, `31925`)**!
   - Broad/wildcard `REQ`s without `#h` or `#d` filters deterministically strip every restricted channel event and `kind:39000–39003` metadata/roster record the caller lacks permission to view (`0` leaks of `#program-mothers`, `#merchants`, `#board-private`, or cohort Classrooms).
   - **`live_revocation.rs` Active Subscription Teardown:** Maintains an in-memory index `(tenant_id, pubkey) -> Vec<(conn_id, sub_id, channel_scope)>`. Whenever a `NIP-43`/`NIP-29` role revocation, ban, or cohort removal commits, the relay synchronously enqueues `["CLOSED", "<sub_id>", "restricted: RELAY_CHANNEL_ACL_DENIED"]` **strictly prior to any subsequent `EVENT`** on all affected live WebSockets and tears down those subscriptions (meeting `p99 < 100 ms` @ `500` concurrent WS under load).
   - **`#board-private` Explicit ACL:** Restricted strictly to `owner`, `board_admin`, and `moderator` on BOTH `REQ` and `EVENT` (explicitly asserted in `NEG-13`).
2. **`#merchants` `shop_manager` Role Reconciliation (`SEC-EXP-05`):**
   - `#merchants` grants `REQ`+`EVENT` to `verified_merchant` (`merchant_owner`), `owner`, and `board_admin`, and permits active delegated `shop_manager` **`REQ`+`EVENT`** when Board channel policy `allow_shop_manager_in_merchants = true` (default `true` for shop coordination; `cashier_pos` and `neighbor` strictly denied `REQ`+`EVENT`).
3. **`NIP-52` `kind:31924` Write Gate & Zero-GPS Enforcement (`SEC-EXP-05`):**
   - Relay `EVENT` policy restricts `kind:31924` calendars to `owner`, `board_admin`, and `educator`, and rejects any `NIP-52` event carrying `["g", ...]` geohash tags or coordinate URLs (`ZERO_GPS_VIOLATION`).
4. **Class B-2 Homework Zero-Correlation Capability Deletion & Canonical Quotas (`SEC-P3-01` / `CR-P3-02` / `OQ-EXP-01`):**
   - Embedded Blossom enforces aggregate per-learner Homework Class B-2 quotas while strictly preserving **`uploader_pubkey: null`** in blob metadata and `blossom_index.json` (`SEC-P2-002` — zero persisted `sha256 -> uploader_pubkey` link):
     - **`HOMEWORK_PHOTO_MAX_BYTES = 2 MB` target (`5 MB` hard cap)**
     - **`HOMEWORK_AUDIO_MAX_BYTES = 5 MB` (`~20 min` at `<= 32 kbps`)** *(correcting the earlier `5 min` bitrate math mismatch)*
     - **`HOMEWORK_MAX_ATTACHMENTS_PER_SUBMISSION = 3` (`<= 7 MB` combined)**
     - **`HOMEWORK_LEARNER_ACTIVE_CAP_BYTES = 25 MB`**
     - **`HOMEWORK_UPLOAD_RATE_CAP = 5 / 24h`**
   - **Zero-Correlation Deletion Protocol (`SEC-P3-01`):** Because Class B-2 Homework omits `uploader_pubkey` AND grading occurs strictly inside E2EE `NIP-17` messages (opaque to the relay/Blossom host), **pubkey-matched `NIP-09` blob deletion is replaced by a zero-correlation capability token**:
     - On Class B-2 upload, the client generates a fresh `random_256bit_token` via `EntropyPort`, retains the secret token solely in local encrypted device storage, and submits **`delete_token_hash = SHA256(random_256bit_token)`** alongside the opaque ciphertext blob (`uploader_pubkey: null` preserved 100%).
     - For **client-triggered `30-day` post-`"PASS"` purge** (or immediate learner self-delete), the client presents the raw `random_256bit_token` over authenticated `BUD-11`; Blossom verifies `SHA256(presented_token) == delete_token_hash` in constant time and physically purges the blob with **zero pubkey lookup or `sha256 -> uploader_pubkey` correlation**.
     - **Server-Side Hard-TTL Backstop (`HOMEWORK_CLASS_B2_HARD_TTL_DAYS = 90`):** Independent of client action or device loss, Blossom GC deterministically reclaims any Class B-2 Homework blob `90 days` post-upload (`ClockPort`), protecting `$5/mo` BYOR storage budgets and minimizing sensitive maternal media retention without ever inspecting E2EE `NIP-17` grading state.
5. **Embedded Blossom Isolation & Jailed PDF Sanitizer Worker (`INT-03`, `SEC-P3-03`, `CR-P3-03`):**
   - Served from a dedicated isolated media host/origin (`media.<community-host>`) with `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, `Cache-Control: private, no-store` on Class B-1/B-2, and `Content-Disposition: attachment` on Educator-only flattened static Classroom PDFs (`<= 15 MB`).
   - **Zero In-Process PDF Parsing Inside `services/relay-server` (`SEC-P3-03` / `CR-P3-03`):** `services/relay-server` performs ONLY fast role (`educator` Classroom-only), `%PDF-` magic-byte, and `<= 15 MB` size pre-checks, and **NEVER runs `lopdf` or parses untrusted PDF object trees in-process**. Instead, **BOTH `lopdf` active-object inspection AND `qpdf` static rewrite execute strictly inside the Tier-1 jailed `--network=none` unprivileged PDF Sanitizer Worker (`services/pdf-sanitizer-worker`)** confined with `uid=65534`, `readOnlyRootFilesystem`, `cap_drop: ALL`, `seccomp-bpf`, **`<= 200` pages cap**, **`FlateDecode` decompression-bomb guard**, **`256 MB` RAM cgroup cap**, **`30 s` hard kill timeout**, and a **`1`-job BYOR concurrency semaphore** (`ADR-0005`).

---

## 5. Consequences

- **Positive:** Eliminates cross-language security policy drift between Client and Relay; single static binary runs effortlessly on `$5/mo` BYOR VPS, Start9, and Umbrel; 2-language monorepo (`Rust` + `Dart`) maximizes R3 agent accuracy; full `NEG-01`–`NEG-14` runs against real relay policy in seconds.
- **Negative / Trade-Offs:** Upfront Phase 4 engineering effort (~1,500–2,500 LOC) to build & harden the Axum WebSocket frame loop, live subscription registry, and dual `sqlx` SQLite/PostgreSQL filter compiler; slower cold Rust CI builds (mitigated via `sccache`/`cargo-chef`).
- **Follow-Up Actions:** Phase 4 Walking Skeleton must benchmark `>= 500` concurrent WebSockets & `5,000`-member dataset inside a strict `1 vCPU / 1 GB RAM` Docker cgroup limit (`BYOR_REFERENCE_NODE_ENVELOPE`) and run `just test-storage-parity` across both SQLite and PostgreSQL on every PR.

---

## 6. Security, Privacy & Operational Impact

- **Security & Privacy (`security-auditor`):** Closes `SEC-EXP-01` (`d`-tag `kind:39000–39003` + cohort `NIP-52` + `#board-private` + live `CLOSED` revocation), `SEC-EXP-05` (`OQ-EXP-01`, `#merchants`, `kind:31924`, Zero-GPS), `SEC-P3-01` (zero-correlation `delete_token_hash` capability purge + `90d` server hard-TTL preserving `uploader_pubkey: null`), and `SEC-P3-03` (zero in-process PDF parsing inside `relay-server`; BOTH `lopdf` + `qpdf` strictly confined to jailed `--network=none` worker). Enforces `SEC-P2-001` (zero host Steward key custody), `SEC-P2-002` (`uploader_pubkey: null` on Class B-2), volatile `<= 24h` anti-DoS IP tables & blind HMAC report buckets (`0` disk persistence), and fail-closed startup.
- **Operational Impact (`deploy-ops`):** Identical binary & wire contract for BYOR and Managed (Garage / local NVMe / commodity S3-compat; archived `MinIO` CE removed); `<= 15 min` RPO / `<= 4h` RTO via WAL/PG encrypted backups + Tombstone Ledger replay; 1-click Sovereign Exit Export verified round-trip; single-action binary rollback + expand-and-contract migrations.
- **Blast-Radius Tier Impact (`R3.4`):** `crates/adapter-relay-policy`, `crates/adapter-blossom-security`, `migrations/**`, `services/pdf-sanitizer-worker/**`, `services/relay-server/src/startup_preflight.rs`, `tombstone_ledger.rs`, `sovereign_export.rs`, and `live_revocation.rs` are **Tier 1 (Immutable)**; `ws_transport/**` is **Tier 2**.

---

## 7. Verification Criteria

1. **Extended `NEG-13` Staged Live Revocation (`SEC-EXP-01` / `QA-P3-02` #4):**
   - **Stage 3 (Zero-Network Deterministic Ordering Proof):** Offline `SQLX_OFFLINE=true cargo test --workspace --offline` proves unauthorized `neighbor` / cross-role `REQ` (explicit AND wildcard) leaks **`0`** events from `#program-mothers`, `#merchants`, `#board-private`, cohort Classroom Q&A, `d`-tagged `kind:39000–39003`, and cohort `NIP-52` events/RSVPs (`RELAY_CHANNEL_ACL_DENIED`), AND proves revoking an active subscriber synchronously emits `CLOSED` (`RELAY_CHANNEL_ACL_DENIED`) **strictly prior to any subsequent `EVENT`** with **`0` real sleeps** across **`N >= 3` consecutive zero-flake runs**.
   - **Stage 6 / Load Benchmark:** Benchmarks active revocation latency at **`p99 < 100 ms` @ `500` concurrent `NIP-42` WebSockets** inside `BYOR_REFERENCE_NODE_ENVELOPE`.
2. **Staged Dual-Backend Parity, Offline `sqlx` & Sovereign Export Round-Trip (`NEG-11` / `QA-P3-02` #1):**
   - **Stage 3 (`--network=none`):** `SQLX_OFFLINE=true cargo test --workspace --offline` compiles against committed dual SQLite/PostgreSQL `.sqlx/` query caches and runs `NEG-01`–`NEG-14` over `InMemoryEventStore` + `sqlite::memory:`.
   - **Stage 6 (`just test-storage-parity`):** Executes identical `NEG-01`–`NEG-14` and 1-click export -> fresh SQLite BYOR re-import suites against loopback ephemeral **PostgreSQL 16+** and **SQLite WAL**, verifying `100%` Schnorr signatures, `manifest.sig`, `audit_log_chain.jsonl`, `uploader_pubkey: null` on Class B-2, and `0` Tombstone resurrections.
3. **BYOR Resource Envelope Proof (`FR-009`):** Load test inside `1 vCPU / 1 GB RAM` container passes `>= 500` concurrent `NIP-42` WebSockets with `EVENT -> OK <= 150 ms` and `REQ -> EOSE <= 300 ms` server p95 without OOM, with `1`-job BYOR PDF worker semaphore active.
4. **Fail-Closed Boot, Jailed PDF Isolation & CGNAT Tests (`NEG-02` / `SEC-P3-03`):** Starting `relay-server` with any of the 7 preflight checks disabled exits non-zero (`RELAY_FAIL_CLOSED_MISCONFIGURED`); `cargo-tree` asserts `services/relay-server` has **`0` direct or transitive dependency on `lopdf`** (all untrusted PDF parsing runs exclusively inside jailed `services/pdf-sanitizer-worker`); CGNAT test verifies `100` distinct admitted pubkeys behind `1` shared IP connect cleanly while a single pubkey is capped at `5` sockets.
5. **Class B-2 Homework Zero-Correlation Deletion & Canonical Quotas (`SEC-P3-01` / `CR-P3-02` / `OQ-EXP-01`):** Offline tests verify `HOMEWORK_PHOTO_MAX_BYTES` (`2 MB` target / `5 MB` cap), `HOMEWORK_AUDIO_MAX_BYTES` (`5 MB`, `~20 min` @ `<= 32 kbps`), `HOMEWORK_MAX_ATTACHMENTS_PER_SUBMISSION = 3` (`<= 7 MB` combined), `HOMEWORK_LEARNER_ACTIVE_CAP_BYTES = 25 MB`, and `HOMEWORK_UPLOAD_RATE_CAP = 5 / 24h` return `BLOSSOM_QUOTA_EXCEEDED` while preserving `uploader_pubkey: null`; verify client-triggered `30-day` post-`"PASS"` purge succeeds ONLY with matching `random_256bit_token` (`SHA256(token) == delete_token_hash`, wrong token fails closed, `0` pubkey correlation); and verify advancing `VirtualClock` to `HOMEWORK_CLASS_B2_HARD_TTL_DAYS = 90` deterministically reclaims unclaimed Class B-2 Homework blobs server-side.
