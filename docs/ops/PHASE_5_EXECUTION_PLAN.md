# Phase 5 Execution Plan — Deployment, Live Cutover & Operations Readiness (`Project_Communty_App`)

- **Document Status:** `Phase 5 Lead Operational Plan — Ready for Cross-Role Review & Human Operator Decisions`
- **Owner / Lead Role:** `deploy-ops` *(Phase 5 Lead Role per [`docs/FOUNDATIONAL_PLAN.md`](../FOUNDATIONAL_PLAN.md) §2 & [`docs/workflow/ROLE_MATRIX.md`](../workflow/ROLE_MATRIX.md) §3; Exclusive Write Path: `docs/ops/**`)*
- **Date (UTC):** `2026-12-15`
- **Signed-Off Phase 4 Baseline Commit:** `08f84a6` (`feat(phase4-finetune-r3): calm expandable PublicProfileSheet, pubkey attribution & weather normalization`, Human Operator Ramon Korpel Phase 4 → Phase 5 sign-off recorded in [`docs/planning/PHASE_4_GATE_CHECKLIST.md`](../planning/PHASE_4_GATE_CHECKLIST.md) `L7,L39`)
- **Accepted ADRs Honored (`0` deviations):** `ADR-0001`, [`ADR-0002`](../adr/ADR-0002-client-platform-and-shared-core.md), [`ADR-0003`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md), [`ADR-0004`](../adr/ADR-0004-community-relay-and-blossom-stack.md), [`ADR-0005`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md)
- **Governing Baselines & Direct Verified Inputs:**
  - [`docs/ops/DEPLOYMENT_AND_ROLLBACK_BASELINE.md`](DEPLOYMENT_AND_ROLLBACK_BASELINE.md) *(Environment Promotion, R3.5, R3.6 & Prod Release Gate)*
  - [`docs/ops/PHASE_2_INTEGRATION_OPS_AND_SLAS.md`](PHASE_2_INTEGRATION_OPS_AND_SLAS.md) *(SLAs `INT-01`–`INT-09`, 8 `FF_*` Kill Switches, Health Probes, 7 Synthetic Canaries, Alerting Matrix & R3.3 Telemetry)*
  - [`docs/ops/PHASE_3_HOSTING_CICD_AND_SOVEREIGNTY_EVAL.md`](PHASE_3_HOSTING_CICD_AND_SOVEREIGNTY_EVAL.md) *(BYOR `$5–$10/mo` Envelope, 7-Stage Portable CI, `VictoriaLogs`/BYOR Zero-Tax Logging, Canary Rings & `< 60 s` Rollback)*
  - [`docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`](../architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md) *(§3–§4 Authoritative Blast-Radius Tier 1–3 & Default-Deny Map)*
  - [`docs/reviews/ops-phase4-slice6-gate.md`](../reviews/ops-phase4-slice6-gate.md) *(`OPS-P4S6-04` #1–#4)*, [`docs/reviews/sec-phase4-slice6-gate.md`](../reviews/sec-phase4-slice6-gate.md) *(`SEC-P4S6-CODE-04`)*, [`docs/reviews/cr-phase4-slice6-gate.md`](../reviews/cr-phase4-slice6-gate.md)
  - Live repo state verified directly on commit `08f84a6`: `.agents/hooks/guard.mjs`, `.github/workflows/ci.yml`, `justfile`, `deny.toml`, `Cargo.toml`, `infra/{pdf-sandbox,seccomp}/`, `services/relay-server/`, `services/pdf-sanitizer-worker/`, `crates/adapter-wallet-spark/`, `crates/adapter-relay-sync/`, `crates/core-protocol-engine/src/ssrf.rs`, `crates/app-runtime/src/lib.rs`, `migrations/relay_postgres/`, and `scripts/verify_web_sri_and_csp.mjs`.

---

## 0. Verified Current Repository State & Phase 5 Non-Negotiable Invariants

Direct inspection of `master` (`08f84a6`) establishes the exact operational starting line for Phase 5:

| Surface | Verified Current State (`file:line`) | Phase 5 Delta Required |
|---|---|---|
| **Git & CI Remote** | `master` @ `08f84a6`; `git remote -v` is currently empty; `.github/workflows/ci.yml` (`13/13` 40-char Action SHAs, `contents: read`, `SQLX_OFFLINE=true`, `0` secrets) has not yet executed on a live remote runner. | Configure Human-chosen remote, verify live 3-job CI + `cargo-deny-action` (`ubuntu-latest`), add Stage 6 parity job (**Slice 5.4**). |
| **Packaging & Edge (`infra/`)** | Only `infra/pdf-sandbox/Dockerfile` (`rust:1.85-alpine` -> `FROM scratch`, `uid=65534`) and `infra/seccomp/pdf-worker.json` exist. No `infra/relay/`, `infra/caddy/`, or `infra/compose/` yet. | Add `infra/relay/Dockerfile`, `infra/caddy/Caddyfile` (`OPS-P4S6-04` #1), `infra/compose/docker-compose.{byor,managed}.yml`, and align pinned `pdf-sandbox` (`lopdf`+`qpdf`) (**Slice 5.1**). |
| **Relay Boot, Health, Metrics & `FF_*`** | `services/relay-server/src/main.rs:50-165` binds single `PCA_BIND_ADDR`, hardcodes `init_sqlite_pool(&db_url)` (`L126`), refuses `:memory:`/`mode=memory` (`L69-79`), parses `PCA_LNURL_*` pre-bind (`L83-92`). `ws_transport/mod.rs:1420-1421,1517-1536` mounts `/health/live` & `/health/ready` (`SELECT 1`). No `/healthz`, `/readyz`, loopback `/metrics`, or runtime `FF_*` kill switches yet. | Add `/healthz`/`/readyz` aliases + deeper readiness assertions, separate loopback-only `/metrics` (zero PII, Prometheus text format, `0` new crates), and strict `FF_*` runtime kill switches (**Slice 5.1**). |
| **Dual Persistence (`SQLite` + `PostgreSQL`)** | `services/relay-server/Cargo.toml:17` enables `sqlx` `sqlite` only (`no postgres`). `migrations/relay_postgres/{0001,0002}.sql` has 100% 9-table/9-index parity with `relay_sqlite`, but `tombstone_ledger.rs:9`, `sovereign_export.rs:24`, and `ws_transport/mod.rs:73` bind directly to `SqlitePool`, and no `.down.sql` rollback scripts or `just test-storage-parity` exist. | Wire `sqlx::PgPool` + `sqlite://`/`postgres://` runtime selector, add reversible `.down.sql` drill scripts, and automate containerized `just test-storage-parity` (`OPS-P4S6-04` #3) (**Slice 5.2**). |
| **Live TLS & Spark SDK Stubs** | `crates/adapter-wallet-spark/Cargo.toml:14-15` declares empty `live-tls = []`, `live-spark-sdk = []` (`default = []`); `lnurl_http.rs:66-112` has clean `PinnedTlsConnector` + fail-closed `DisabledLiveTlsConnector`. `crates/adapter-relay-sync/Cargo.toml:11` declares `live-relay-tls = []` (`default = []`). | Wire `rustls`/`tokio-rustls`/`webpki-roots` (`live-tls`, `live-relay-tls`) and Bitcoin-only `breez-sdk-spark` (`live-spark-sdk`) strictly behind opt-in features via Tier-1 HITL PRs + Testnet/Signet staging first (**Slice 5.3**). |
| **Low Phase 4 Carry-Forwards** | `SEC-P4S6-CODE-04` (`scripts/verify_web_sri_and_csp.mjs:117-152` optional CSP directives), `CR-P4S6-06` (`crates/core-protocol-engine/src/ssrf.rs:20,99` `MAX_LNURL_URL_LEN = 2_048` vs. RFC 3986 percent-encoded `kind:9734` zap callback URL in `crates/app-runtime/src/lib.rs:3167-3177`). | Close both Low items cleanly with regression tests (**Slice 5.1**). |

### Five Non-Negotiable Phase 5 Operational Invariants
1. **Default Offline R3 Hermeticity Preserved:** `just verify-r3-gate` (3× Rust + 3× Flutter + FFI export-table + governance + zero-`lopdf`) MUST remain **100% offline (`SQLX_OFFLINE=true`, `--offline`, default features, `0` live network calls, `0` flakes)** throughout every Phase 5 slice.
2. **Strict Tier-1 HITL & Default-Deny Discipline:** Every Phase 5 change touching Tier-1 explicit OR Default-Deny paths (`.agents/hooks/guard.mjs:78-192`; see §6) requires explicit Human Operator authorization and independent `security-auditor` + `code-reviewer` + `qa-strategist` verification (`author != verifier`).
3. **Zero Cloud/Vendor Lock-In & Zero Secrets in Git:** All packaging, TLS, logging, and CI remains 100% FOSS/OCI-portable per `ADR-0004`–`ADR-0005`. Zero real API keys (`breez-sdk-spark` `config.apiKey`), DB passwords, TLS keys, or APK/OpenPGP/`minisign`/Nostr release signing keys ever enter Git or CI env vars (`10-security-invariants.md` #1, `SEC-P3-04`, `CR-P3-07`).
4. **Testnet/Signet Before Mainnet:** Live wallet integration (`live-spark-sdk`) deploys and soaks exclusively against **Bitcoin Testnet/Signet** in Staging; Mainnet binaries and production traffic remain gated until **Human Operator Go-Live Sign-Off** (`GC5-10`).
5. **No Unattended Production Cutover or Destructive DB Rollbacks:** `deploy-ops` holds a blocking veto over any release missing verified rollback steps, health probes, R3.3 redaction checks, or unanimous upstream `PASS` verdicts. Production promotion and destructive `migrate down` operations require explicit **Human Operator** execution approval.

---

## 1. Phase 5 Workstream Roadmap & Slice Dependency Graph

Phase 5 executes in **four gated vertical operational slices**, deliberately placing all zero-new-crate packaging, edge hardening, observability, and runbooks in **Slice 5.1** before unlocking Tier-1 Cargo dependency changes in **Slices 5.2–5.3** and live CI / Staging Soak / Go-Live in **Slice 5.4**:

```mermaid
flowchart LR
    S51["Slice 5.1: Packaging, Hardened Caddy Edge,\nHealth/Metrics, FF_* Kill Switches,\nRunbooks & Low Carry-Forwards\n(0 New External Crates)"]
    S52["Slice 5.2: Live PostgreSQL PgPool Wiring,\nReversible Migrations & Stage 6\nDual-Storage Parity + Rollback Drill\n(Tier-1 sqlx postgres HITL)"]
    S53["Slice 5.3: Opt-In Live TLS & Bitcoin-Only\nSpark Cutover (live-tls, live-relay-tls,\nlive-spark-sdk on Testnet/Signet)\n(Tier-1 Manifest HITL + cargo-deny)"]
    S54["Slice 5.4: Live Remote CI, Staging Soak,\n<60s Rollback Drill, --network=none\nReproducible FOSS APK Ceremony\n& Go-Live Gate (GC5-01..GC5-10)"]
    R3["Post-Launch Controlled R3\nTier-3-Only HITL Activation\n(After >=7d Clean Prod Soak)"]

    S51 -->|"Gate 5.1 PASS"| S52
    S52 -->|"Gate 5.2 PASS"| S53
    S53 -->|"Gate 5.3 PASS"| S54
    S54 -->|"Human Operator Prod Sign-Off"| R3
```

---

## 2. Slice 5.1 — Sovereign Packaging, Hardened Edge, Observability & Runbooks (`0` New External Crates)

**Objective:** Make the existing Phase 4 binaries (`services/relay-server`, `services/pdf-sanitizer-worker`, and static offline Web Companion) production-deployable across both BYOR (`$5–$10/mo` `1–2 GB` RAM) and Managed Relay-in-a-Box topologies with hardened TLS/CSP headers, loopback-only zero-PII observability, runtime kill switches, operational runbooks, and closure of Phase 4 Low carry-forwards—**introducing `0` new external Rust crates or Flutter packages**.

### 2.1 Container Packaging & Hardened Edge (`infra/` — Tier 1 HITL)

| Artifact | Tier | Concrete Specification & Security Invariants |
|---|---|---|
| **`infra/relay/Dockerfile`** | **Tier 1** *(Default-Deny)* | Multi-stage deterministic build (`rust:1.100.1-alpine@sha256:<PINNED>` + `musl-dev` -> `FROM scratch` or `distroless/static-debian12:nonroot@sha256:<PINNED>`). Compiles `services/relay-server` with `SQLX_OFFLINE=true`, `--release --locked`, static MUSL (`linux/amd64` + `linux/arm64`), runs strictly as **`USER 65534:65534`** (`nobody`), read-only rootfs, zero shell, and **`0` `lopdf` deps** (`just check-zero-lopdf`). Includes minimal static `/healthcheck` probe flag (e.g., `relay-server --healthcheck` hitting `127.0.0.1:8080/readyz`) so `FROM scratch` containers support native OCI `HEALTHCHECK` without shipping `curl`/`wget`! |
| **`infra/pdf-sandbox/Dockerfile`** | **Tier 1** *(Explicit)* | Align builder base digest to pinned Rust `1.100.1-alpine@sha256:<PINNED>` (replacing unpinned `rust:1.85-alpine` at `infra/pdf-sandbox/Dockerfile:7`), retain `USER 65534:65534`, single-threaded `lopdf` (`default-features = false`), and stage **`qpdf` static rewrite** execution strictly inside this jailed `--network=none` image alongside `infra/seccomp/pdf-worker.json` (`ADR-0004` §4.2 #5, `ADR-0005` §4 #2, `SEC-P3-03`). |
| **`infra/caddy/Caddyfile`** | **Tier 1** *(Explicit)* | Automated ACME TLS (`protocols tls1.2 tls1.3`, `Strict-Transport-Security: max-age=31536000; includeSubDomains`). Enforces **strict origin separation** & closes **`OPS-P4S6-04` #1**:<br>1. **Primary Relay + Web Companion (`{$PCA_RELAY_HOST}`):**<br>   - Proxies `/`, `/ws`, `/.well-known/nostr.json`, `/.well-known/lnurlp/*`, `/api/v1/*` to `relay-server:8080` (preserving `Upgrade`/`Connection` headers & forwarding client IP strictly to volatile in-memory rate-limiter).<br>   - Serves SRI-verified static Web Companion bundle (`/app/*` or dedicated `app.{$PCA_RELAY_HOST}`) with **HTTP response headers**:<br>     `Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self' wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`<br>     `Referrer-Policy: no-referrer`<br>     `X-Content-Type-Options: nosniff`<br>     `Permissions-Policy: geolocation=(), microphone=(), camera=(), interest-cohort=()`<br>   - **Hard-Blocks Public Probe/Metrics Exposure (`PHASE_2_INTEGRATION_OPS_AND_SLAS.md:327`):** Returns `404` on any external request to `/health/*`, `/healthz`, `/readyz`, `/metrics`, or `/blossom/*` (forcing all Blossom traffic onto the isolated media host!).<br>2. **Isolated Blossom Media Origin (`{$PCA_MEDIA_HOST}`, e.g., `media.<host>`):**<br>   - Proxies `/blossom/*` (and `BUD-01` `GET/PUT/DELETE /<sha256>`) to `relay-server:8080` while emitting `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, `Referrer-Policy: no-referrer`, and preserving `Cache-Control: private, no-store` (Class B-1/B-2) + `Content-Disposition: attachment` (Educator Classroom PDFs).<br>   - Rejects `/ws`, `/api/v1/*`, `/health*`, `/metrics` with `404`.<br>3. **Optional Self-Hosted UnifiedPush (`{$PCA_NTFY_HOST}`, profile-gated):** Proxies strictly when `--profile push` is enabled. |

### 2.2 Portable OCI Compose Bundles (`infra/compose/` — Tier 2)

| File | Target Footprint | Included Services, Profiles & Hardening |
|---|---|---|
| **`infra/compose/docker-compose.byor.yml`** | **Path A (BYOR):** `$5–$10/mo`, `1–2 vCPU`, `1–2 GB RAM`, `20–40 GB SSD` (`BYOR_REFERENCE_NODE_ENVELOPE`) | • `relay-server` (`mem_limit: 512m`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, SQLite WAL mounted at `/var/lib/pca/relay.db`, `PCA_METRICS_BIND_ADDR` disabled by default for zero-tax mode).<br>• `caddy` (`mem_limit: 128m`, TLS `443`/`80`, `infra/caddy/Caddyfile`, Web Companion static read-only volume).<br>• `pdf-sanitizer-worker` (`network_mode: none`, `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true, seccomp=../seccomp/pdf-worker.json]`, `mem_limit: 256m`, `cpus: 0.5`, `tmpfs: /tmp:size=64m,noexec,nosuid`, `1`-job concurrency semaphore, `0 MB` idle RAM).<br>• **BYOR Zero-Tax Logging (`ADR-0005` §4 #6):** `json-file` / `journald` driver capped strictly at `max-size: "20m"`, `max-file: "5"` (`<= 100 MB` total, `0 MB` extra observability RAM).<br>• **Opt-In Profiles:** `--profile push` (`binwiederhier/ntfy@sha256:<PINNED>`, `~20 MB` RAM) and `--profile scan-4gb` (`clamav/clamav@sha256:<PINNED>`, explicitly documented for `>= 4 GB` RAM BYOR nodes only).<br>• Ships `.env.byor.example` with explicit `<REDACTED_SECRET>` placeholders and all 7 fail-closed boot flags (`REQUIRE_RELAY_MEMBERSHIP=true`, `NIP42_ENFORCE_READ=true`, `NIP42_ENFORCE_WRITE=true`, `REJECT_LEGACY_NIP04=true`, `PCA_RATE_LIMITER_ENABLED=true`, etc.). |
| **`infra/compose/docker-compose.managed.yml`** | **Path B (Managed Relay-in-a-Box):** Multi-tenant cluster (`>= 100` communities) | • `relay-server` (PostgreSQL-backed starting Slice 5.2, loopback/internal-network `/metrics` enabled at `127.0.0.1:9090` / private ops network).<br>• `postgres` (`postgres:16-alpine@sha256:<PINNED>`, encrypted off-host backup sidecar hook, WAL archiving for `RPO <= 15 min`).<br>• `caddy` (SNI/Host-authoritative TLS termination + isolated `media.*` origin).<br>• `pdf-sanitizer-worker` (`--network=none`, seccomp-jailed).<br>• `clamav` + `scan-worker` hook (mandatory on Managed; triggers `FF_INT06_STRICT_QUARANTINE` on `MODERATION_SCAN_UNAVAILABLE`).<br>• **Sovereign Observability Stack (`ADR-0005` §4 #6):** `otel-collector` (Stage-2 16-class R3.3 redaction processor + `TELEMETRY_REDACTION_HALT` drop/alert rule), `victorialogs` (Apache-2.0, `30d` retention, OTLP-swappable to `Loki`), `prometheus` / `victoriametrics` + `alertmanager` scraping internal `/metrics` against committed SLO alert rules (`infra/compose/alerts/slo_rules.yml` mapping 1:1 to `PHASE_2_INTEGRATION_OPS_AND_SLAS.md` §5.3). |

### 2.3 `services/relay-server` Health Probes, Loopback `/metrics` & Runtime `FF_*` Kill Switches

1. **Deterministic Health & Readiness Probes (`services/relay-server/src/ws_transport/mod.rs`):**
   - Preserve existing `GET /health/live` (`L1420,1517`) and `GET /health/ready` (`L1421,1521`) AND mount standard OCI aliases **`GET /healthz`** (`-> health_live`) and **`GET /readyz`** (`-> health_ready`).
   - Upgrade `health_ready` to return `503 Service Unavailable` fail-closed if ANY of the following fail (`PHASE_2_INTEGRATION_OPS_AND_SLAS.md:331-332`):
     - DB connectivity canary (`SELECT 1`) fails;
     - Any 7-point fail-closed boot invariant (`require_relay_membership`, `nip42_enforce_read`, `nip42_enforce_write`, `reject_legacy_nip04`, `rate_limiter_enabled`) is `false`;
     - `RedactionGate::is_redaction_halt_tripped()` is `true` (surfacing `"redaction_halt": true` on internal probe only so operators/Alertmanager detect P0 breach immediately while Caddy blocks public access);
     - Blossom storage write/readiness check fails.
   - Response body contains **zero** DB URLs, zero pubkeys, zero member counts, zero versions (`status`, `redaction_halt`, `flags_active_count`, `db_backend`).
2. **Loopback-Only Zero-PII `/metrics` Listener (`services/relay-server/src/main.rs` + `ws_transport/mod.rs`):**
   - Configured via optional `PCA_METRICS_BIND_ADDR` (default **unset/disabled** for BYOR zero-tax mode; recommended `127.0.0.1:9090` or private ops interface).
   - **Fail-Closed Bind Guard:** Refuses to boot (`RelayFailClosedMisconfigured`) if `PCA_METRICS_BIND_ADDR` is set to a non-loopback address (`0.0.0.0` / public IP) unless `PCA_METRICS_ALLOW_PRIVATE_BIND=true` is explicitly set AND the address is RFC1918/ULA private-only (never public routable IP!).
   - Renders clean **Prometheus text format (`text/plain; version=0.0.4; charset=utf-8`)** with **`0` external metrics crates**:
     - `pca_telemetry_redaction_halt` (gauge `0|1` — bound directly to `crates/core-redaction` `RedactionGate`)
     - `pca_errors_total{module_boundary="<static>",error_code="<ErrorCode::as_str>"}` (counter — strictly static `&'static str` labels, **0 dynamic user/pubkey/IP/URL labels** preventing cardinality explosion and PII leaks!)
     - `pca_ws_active_connections`, `pca_ws_unauth_connections`, `pca_ws_active_subscriptions` (gauges)
     - `pca_pos_display_active_sessions` (gauge)
     - `pca_feature_flag_enabled{flag="<FF_NAME>"}` (gauge `0|1`)
     - `pca_build_info{db_backend="sqlite|postgres"}` (gauge `1`, zero secrets).
3. **Runtime `FF_*` Feature-Flag & Emergency Kill-Switch Engine (`startup_preflight.rs` + `ws_transport/mod.rs`):**
   - Strictly parsed at boot (`parse_strict_bool` `"true"`/`"false"` only, fail-closed on invalid values, zero raw env echo) and exposed via atomic runtime toggles in `RelayAppState` (`AtomicBool`) so internal circuit breakers (e.g., `MODERATION_SCAN_UNAVAILABLE` or `>= 95%` disk) can latch kill switches immediately without restart:
     - `FF_BLOSSOM_UPLOADS_ENABLED` (default `true`; when `false`, `PUT /blossom/upload` returns `503` while reads & Classroom playback remain `200`).
     - `FF_INT06_STRICT_QUARANTINE` (default `false`; when `true`, all new Class A & Class B-1 uploads persist with `scan_status = 'QUARANTINED'` and never serve `200` until verified `CLEAN`).
     - `FF_POS_DISPLAY_ENABLED` (default `true`; when `false`, `/api/v1/pos-display/**` returns `503` cleanly without affecting core wallet/POS checkout).
     - `FF_MERCHANT_DISCOUNT_PUBLISH` (default `true`; when `false`, rejects new `verified_merchant_discount` publishes while keeping existing listings & POS intact).
     - `FF_PUSH_BRIDGE_ENABLED` (default `true`), `FF_CLASSROOM_FEDERATED_SYNC` (default `true`), `FF_MANAGED_TENANT_PROVISIONING` (default `false` BYOR / `true` Managed), `FF_PUBLIC_NOSTR_SCOPE_ENABLED` (default `true`), `FF_FIAT_RATE_SECONDARY_ONLY` (default `false`).

### 2.4 Operational Runbooks & Low Carry-Forward Closures (Slice 5.1)

1. **`docs/ops/STAGING_AND_BYOR_DEPLOYMENT_RUNBOOK.md`** (`deploy-ops`): Step-by-step operator playbook for BYOR `$5–$10/mo` VPS & Start9/Umbrel bring-up, DNS (`relay.<host>` + isolated `media.<host>`), Caddy ACME TLS verification, encrypted off-host SQLite WAL / PostgreSQL backup + Tombstone Ledger replay restore drill, Sovereign Exit Export migration (`PHASE_2_INTEGRATION_OPS_AND_SLAS.md` §2.5), and the mandatory local release pre-flight running **both `just verify-r3-gate` and `just verify-web-build-sri`** (closing **`OPS-P4S6-04` #4**).
2. **`docs/ops/CANARY_SLO_AND_ROLLBACK_RUNBOOK.md`** (`deploy-ops`): Exact Ring 0/1/2 soak criteria, 7 continuous synthetic probes (`NEG-02`, `NIP-42` SLO, Class B-1 auth, 3-field blind push, fiat staleness, LNURL/Spark non-spending probe, TLS/backup), `P0`/`P1`/`P2` Alertmanager response runbooks, `FF_*` kill-switch trip procedures, and the timed **`< 60 s` single-action `@sha256:` rollback procedure** (`R3.6`).
3. **Close `SEC-P4S6-CODE-04` (Low — `scripts/verify_web_sri_and_csp.mjs:117-152`, Tier 1 HITL):** Extend `verifyStrictCsp()` to reject wildcard `*`, `http:`, `https:`, and `data:` (except strictly `img-src 'self' data:` matching `apps/client_flutter/web/index.html:8`) across **every** CSP directive including optional directives (`font-src`, `style-src`, `img-src`, `media-src`, `worker-src`, `manifest-src`), with dedicated Node unit tests.
4. **Close `CR-P4S6-06` (Low — `MAX_LNURL_URL_LEN`, Tier 1 HITL):** Raise `MAX_LNURL_URL_LEN` in `crates/core-protocol-engine/src/ssrf.rs:20` from `2_048` to **`4_096`** bytes so RFC 3986 percent-encoded multilingual/Urdu/Swahili `kind:9734` zap callback URLs built at `crates/app-runtime/src/lib.rs:3166-3178` do not false-reject at `crates/adapter-wallet-spark/src/lnurl_http.rs:842` while staying strictly bounded below standard `8 KiB` HTTP request-line limits; add deterministic `4_096`-pass / `4_097`-fail unit tests.

**Slice 5.1 Exit Gate:** `0` new external crates in `Cargo.lock`; `just verify-r3-gate` & `just verify-web-build-sri` exit `0`; `caddy validate --config infra/caddy/Caddyfile` passes; integration tests prove `/healthz`, `/readyz`, loopback-only `/metrics` (zero PII, `pca_telemetry_redaction_halt` flips `0 -> 1` on synthetic breach), all `FF_*` kill switches, `SEC-P4S6-CODE-04`, and `CR-P4S6-06`; independent `security-auditor`, `code-reviewer`, `qa-strategist`, and `deploy-ops` verdicts **`PASS`**.

---

## 3. Slice 5.2 — Live PostgreSQL `sqlx::PgPool` Wiring, Stage 6 Dual-Storage Parity & Rollback Drill (`OPS-P4S6-04` #3)

**Objective:** Wire live `PostgreSQL 16+` runtime persistence alongside BYOR `SQLite WAL` behind a single storage boundary inside `services/relay-server`, keep Stage 3 CI (`SQLX_OFFLINE=true`) 100% offline, and prove identical wire/security/tombstone/export/rollback behavior across both engines via containerized `just test-storage-parity`.

### 3.1 Tier-1 Manifest HITL Change (`sqlx` PostgreSQL Feature)
- **Tier-1 PR Scope:** Update `services/relay-server/Cargo.toml:17` from `features = ["runtime-tokio", "sqlite"]` to `features = ["runtime-tokio", "sqlite", "postgres", "tls-rustls"]` (with `default-features = false`, zero OpenSSL) and refresh `Cargo.lock`.
- **Gate Check:** Run `cargo deny check advisories licenses bans sources --locked` (`deny.toml`), `just check-zero-lopdf` (`0` `lopdf`), and confirm **`SQLX_OFFLINE=true cargo test --workspace --offline`** remains 100% offline with `0` running Postgres daemon required.

### 3.2 Runtime Backend Selector & Dual-Pool Architecture
- **Scheme-Driven Fail-Closed Selector (`services/relay-server/src/main.rs` + `ws_transport/mod.rs`):**
  - Introduce `RelayDbPool` (`enum RelayDbPool { Sqlite(SqlitePool), Postgres(PgPool) }`) with unified parameterized query execution across `ws_transport/mod.rs`, `tombstone_ledger.rs`, and `sovereign_export.rs`:
    - `sqlite://...` → BYOR **SQLite WAL** (`init_sqlite_pool`, still hard-banning `:memory:` / `mode=memory` case-insensitively in `main.rs:69-79`).
    - `postgres://...` / `postgresql://...` → Managed **PostgreSQL 16+** (`init_postgres_pool`, enforcing TLS `sslmode=require`/`verify-full` for any non-loopback host, bounded connection pool `max_connections = 16`, `acquire_timeout = 5s`, idempotently applying `migrations/relay_postgres/0001_initial_schema.sql` + `0002_handles_profiles_and_zaps.sql`).
    - Unrecognized scheme or empty URL → fail-closed pre-bind exit (`RelayFailClosedMisconfigured`, **zero raw `PCA_DATABASE_URL` echo to stderr**!).
- **Expand-and-Contract Reversible Migration Scripts (`migrations/relay_{postgres,sqlite}/`, Tier 1):**
  - Add paired rollback drill scripts (`0002_handles_profiles_and_zaps.down.sql`, `0001_initial_schema.down.sql`) under both `migrations/relay_postgres/` and `migrations/relay_sqlite/` strictly for Stage 6 CI & Staging rollback verification (never executed automatically in production; routine binary rollback runs `N-1` cleanly against expanded schema `N` per `R3.6`).

### 3.3 Containerized Stage 6 Parity Suite (`just test-storage-parity` — Tier 1 `justfile`)
Add portable `just test-storage-parity` recipe (`ADR-0004` §4.1 & §7 #2, `BOUNDED_CONTEXTS_AND_TIER_MAP.md:219`) executing against ephemeral loopback **`postgres:16-alpine@sha256:<PINNED>`** AND **SQLite WAL** containers:
1. **Full `NEG-01`–`NEG-18` Wire & Security Parity:** Identical `NIP-42` `±300s`, `NIP-29` `h`+`d`-tag ACLs, `NIP-70`, `NIP-04` ban, `NIP-99` A1/A5 caps, Class B-1/B-2 Blossom (`uploader_pubkey: null` CHECK constraint verified on live Postgres!), `delete_token_hash`, `90d` GC, Mode A LNURL/handles, and 2nd-screen POS sessions across both SQLite WAL and PostgreSQL 16+.
2. **Migration Up / N-1 Compat / Down / Up Rollback Drill:** Applies `0001` → `0002`, seeds fixture rows, proves `0001`-era query surface reads cleanly on `0002` schema (`N-1` expand-and-contract safety), executes `0002.down` → `0002.up`, and asserts `0` schema drift or constraint loss.
3. **Immutable Tombstone Non-Resurrection Drill (`NEG-11`):** Purges a test event + Blossom blob, records Tombstones in `backup_tombstone_ledger`, restores a pre-purge snapshot, replays the Tombstone Ledger, and asserts **`0` resurrected rows/blobs** on BOTH engines.
4. **Cross-Engine Sovereign Exit Round-Trip (Managed Postgres → Fresh BYOR SQLite):** Exports full signed Sovereign Exit bundle (`manifest.json` + `manifest.sig`, `events.jsonl`, `blossom/`, `blossom_index.json` with `uploader_pubkey: null` on Class B-2, `denylist_sha256.json`, `governance_state.json`, `audit_log_chain.jsonl`) from live **PostgreSQL 16+** and imports into a fresh **BYOR SQLite WAL** node, verifying `100%` Schnorr signatures, audit-chain continuity, and `0` Tombstone resurrections.
5. **Stage 6 Real-Engine Sandbox & BYOR Load Benchmark (`ADR-0004` §7 #1 & #3, `ADR-0005` §7 #3):**
   - Runs jailed `--network=none` `pdf-sanitizer-worker` container (`lopdf`+`qpdf` + `seccomp-bpf`) against active-JS, `> 200`-page, `FlateDecode`-bomb, and clean static PDF fixtures (`NEG-04B` Stage 6).
   - Runs live `clamd` EICAR test string detection -> auto-hide `<= 60s` + `SHA-256` deny-list.
   - Runs `>= 500` concurrent `NIP-42` WebSockets inside `1 vCPU / 1 GB RAM` container cgroup asserting `EVENT -> OK <= 150 ms` p95, `REQ -> EOSE <= 300 ms` p95, active revocation `CLOSED` **`p99 < 100 ms`**, and `0` OOM kills.

**Slice 5.2 Exit Gate:** `just verify-r3-gate` remains 100% offline-green (`SQLX_OFFLINE=true`); `just test-storage-parity` exits `0` across SQLite WAL + live PostgreSQL 16+; BYOR `1 vCPU / 1 GB RAM` benchmark & jailed PDF/EICAR Stage 6 checks pass; unanimous independent `security-auditor`, `code-reviewer`, `qa-strategist`, `architect`, and `deploy-ops` verdicts **`PASS`**.

---

## 4. Slice 5.3 — Opt-In Live Network & Bitcoin/Nostr Cutover (`live-tls`, `live-relay-tls`, `live-spark-sdk`)

**Objective:** Activate real internet TLS and non-custodial Bitcoin Spark/Lightning transport strictly behind the three prepared opt-in Cargo features—preserving 100% offline-hermetic default R3 CI, enforcing `SEC-P3-05` Bitcoin-only feature hygiene and `CR-P3-07` zero-committed-API-key rules, and targeting **Staging Testnet/Signet ONLY** prior to Go-Live.

### 4.1 Two-Stage Tier-1 Manifest HITL Cutover Plan

Splitting TLS crates and `breez-sdk-spark` into two sequential Tier-1 PRs keeps `cargo-deny` supply-chain diffs small, auditable, and independently rollbackable:

| Sub-PR | Opt-In Feature Gate (`default = []` Unchanged!) | Tier-1 Crates & Exact Implementation Scope | Security & Supply-Chain Verification Gate |
|---|---|---|---|
| **PR 5.3a — Pure-Rust TLS Cutover** | • `adapter-wallet-spark`: `live-tls`<br>• `adapter-relay-sync`: `live-relay-tls` | • `crates/adapter-wallet-spark/Cargo.toml`: add optional `rustls`, `tokio-rustls`, `webpki-roots` gated strictly behind `live-tls`. Implement `RustlsPinnedTlsConnector` for `PinnedTlsConnector` (`lnurl_http.rs:66-76`): connects TCP directly to pre-validated `pinned_addr` (`0` DNS re-resolution!), performs `rustls` TLS 1.3+ (min 1.2) handshake with SNI + X.509 certificate verification strictly bound to `verified_fqdn`, `0` OpenSSL, `0` `reqwest`.<br>• `crates/adapter-relay-sync/Cargo.toml`: wire `live-relay-tls = ["tokio-tungstenite/rustls-tls-webpki-roots"]` for real `wss://` relay connections. | • `cargo deny check advisories licenses bans sources --locked` on default AND `--features live-tls,live-relay-tls` (any new OSI license such as `CDLA-Permissive-2.0` from `webpki-roots` requires explicit Tier-1 `deny.toml` PR + `security-auditor` & Human sign-off).<br>• Staging HTTPS LNURL + `wss://` staging relay E2E test confirms SSRF pinning (`0` redirects, private-IP reject, invalid cert reject) and `NIP-42` auth over real TLS 1.3. |
| **PR 5.3b — Bitcoin-Only Spark SDK Cutover (Staging Testnet/Signet ONLY)** | • `adapter-wallet-spark`: `live-spark-sdk` | • `crates/adapter-wallet-spark/Cargo.toml`: add optional `breez-sdk-spark` with **`default-features = false`** + strictly Bitcoin/Spark/LN minimal features gated behind `live-spark-sdk`, cleanly encapsulated inside `WalletPaymentPort` (`ADR-0003` §4.1 #1).<br>• **Runtime-Only API Key (`CR-P3-07`):** Read `PCA_BREEZ_API_KEY` / runtime override strictly from environment or external build-time config (`0` committed keys in Git/CI/docs; builds without key remain reproducible with `100%` `NIP-47` NWC + `WalletPaymentPort` exit parity).<br>• **Strict Network Isolation:** Staging builds compile/configure **Testnet or Signet ONLY** (`BitcoinNetwork::Testnet` / `Signet`), enforcing `tb1` address validation and explicitly blocking Mainnet `bc1` sends on staging binaries; Production Mainnet builds (`bc1`/`1`/`3`) remain disabled until Slice 5.4 Human Go-Live Gate. | • **Mandatory `SEC-P3-05` CI Feature-Flag Gate (`scripts/check_spark_bitcoin_only.mjs` or `just check-spark-bitcoin-only`):** Parses `cargo metadata` & `cargo tree -e features -p adapter-wallet-spark --features live-spark-sdk` and **hard-fails** if any non-Bitcoin, stablecoin, token, or EVM feature/crate is enabled directly or transitively, OR if `breez-sdk-spark` leaks outside `crates/adapter-wallet-spark`.<br>• `cargo clippy --workspace --all-targets --features live-tls,live-relay-tls,live-spark-sdk -- -D warnings` clean (`0` warnings).<br>• Live **Testnet/Signet** E2E payment cycle (Decision A2 backup gate → Receive → Send → `PENDING_VERIFICATION` disconnect reconciliation → `NIP-57` Zap → 2nd-screen POS settle) verified with `0` real Mainnet sats! |

### 4.2 Offline R3 CI Preservation Guarantee
- Default Cargo workspace features remain `default = []` across `adapter-wallet-spark` and `adapter-relay-sync`.
- `just verify-r3-gate` continues executing **`100% --offline`** using `DisabledLiveTlsConnector` and `DeterministicMockWalletRail` with `0` internet calls and `0` flakes.
- Live feature compilation (`--features live-tls,live-relay-tls,live-spark-sdk`) is added as a **compile + Clippy + `cargo-deny` + `SEC-P3-05` feature-audit step** in CI Job 2 (`--locked`, zero live network calls during PR CI), while live Testnet/Signet E2E runs strictly against the Staging environment.

**Slice 5.3 Exit Gate:** `cargo-deny` passes with `0` unapproved licenses/CVEs; `SEC-P3-05` Bitcoin-only feature-flag assertion passes; `0` `config.apiKey` literals in Git (`gitleaks` / `check_governance_ci.mjs`); default `just verify-r3-gate` stays 100% offline-green (`3/3` zero-flake); live Testnet/Signet wallet + `wss://` staging E2E passes; unanimous independent `security-auditor`, `code-reviewer`, `qa-strategist`, `architect`, and `deploy-ops` verdicts **`PASS`**.

---

## 5. Slice 5.4 — Live CI Execution, Staging Soak, Reproducible FOSS APK Ceremony, Go-Live Gate & Controlled R3 Activation

**Objective:** Prove the full system end-to-end on live CI runners and a real TLS Staging host, rehearse `< 60 s` single-action rollback, verify bit-for-bit `--network=none` reproducible FOSS Android APKs with offline/hardware signing separation, obtain explicit **Human Operator Production Go-Live Approval**, and define the controlled post-launch R3 Tier-3 activation window.

### 5.1 Remote Git Push & Live CI Verification (`.github/workflows/ci.yml`)
1. Attach Human-designated Git remote (GitHub or self-hosted Forgejo/Woodpecker) and enable branch protection on `master` requiring Jobs 1–3 (+ Stage 6 parity job on `master`/PRs touching `services/` or `migrations/`).
2. Execute first live run of `.github/workflows/ci.yml`:
   - Confirm Job 1 (`governance-and-hooks`), Job 2 (`rust-lint-security-and-3x-test` incl. **first live Linux-only `EmbarkStudios/cargo-deny-action`** audit per `OPS-P4S6-04` #2), and Job 3 (`flutter-lint-and-3x-test` incl. `just verify-web-build-sri`) all exit `0`.
   - If a release-tag cross-OS FFI export matrix (`ubuntu-latest` ELF + `windows-latest` PE32+ + `macos-latest` Mach-O) is enabled, **strictly gate `EmbarkStudios/cargo-deny-action` to `if: runner.os == 'Linux'`** (`OPS-P4S6-04` #2).
   - Confirm `0` CI secrets in PR verification workflows (`permissions: contents: read`).

### 5.2 Staging Deployment, Soak Window & Timed `< 60 s` Single-Action Rollback Drill (`R3.6`)
1. **Staging Bring-Up:** Deploy digest-pinned (`@sha256:`) `relay-server`, `caddy`, `pdf-sanitizer-worker`, and observability containers onto the Staging host (`BYOR` SQLite profile + `Managed` PostgreSQL 16+ profile, synthetic community data only, **zero real member PII, zero Mainnet sats**).
2. **External Security Header & Origin Verification (Live HTTPS):**
   - `curl -sI https://<staging-host>/` confirms TLS `>= 1.2/1.3`, HSTS, HTTP `Content-Security-Policy` with `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff` (`OPS-P4S6-04` #1).
   - `curl -sI https://<staging-host>/metrics`, `/readyz`, `/health/ready`, `/blossom/upload` all return **`404`** externally.
   - `curl -sI https://media.<staging-host>/blossom/<synthetic-class-b1>` returns **`401/403`** unauthenticated (`0` bytes) and `CSP: default-src 'none'; sandbox` + `nosniff` + `Cache-Control: private, no-store` authenticated.
3. **Continuous Staging Soak (Target: `24–72 hours`, confirmed by Human Operator):**
   - All **7 synthetic canaries** (`PHASE_2_INTEGRATION_OPS_AND_SLAS.md` §5.2) run continuously with `0` `P0`/`P1` failures:
     1. `NEG-02` unauth `REQ` leak probe (`5m` — `0` events)
     2. Authenticated `NIP-42` `OK`/`EOSE` SLO (`60s` — `p95 <= 300 ms`)
     3. Class B-1 Blossom auth + hash + header probe (`5m`)
     4. Blind push 3-field allowlist probe (`5m` — `0` content leaks)
     5. Fiat rate staleness/divergence probe (`5m`)
     6. Testnet LNURL/Spark SSP non-spending probe (`2m`)
     7. TLS TTL (`> 21d`) + encrypted backup age (`<= 30m`) probe.
   - **Live Two-Stage R3.3 Redaction & Halt Verification:** Inject synthetic decoy secrets (Classes 1–16) into a staging test probe -> verify **`0` leaked bytes** in `VictoriaLogs` / BYOR `journald`, verify `pca_telemetry_redaction_halt == 1` fires `P0` Alertmanager page, and verify documented operator reset restores `0`.
4. **Timed Single-Action Rollback Drill (`R3.6`, Target `< 60 seconds`):**
   - Promote digest `N` (`@sha256:<NEW>`) with an additive expand-only schema state → trigger single-action rollback command re-pinning `N-1` (`@sha256:<PREV>`) → record wall-clock recovery time (`< 60 s`), `GET /readyz == 200`, `NEG-02 == 0` leaks, Class B-1 `401/403`, and Tombstone non-resurrection (`0` resurrected artifacts) in `docs/ops/PHASE_5_STAGING_SOAK_AND_ROLLBACK_EVIDENCE.md`.

### 5.3 Hermetic `--network=none` Reproducible FOSS APK Diff & Offline Signing Ceremony (`SEC-EXP-04`, `SEC-P3-04`)
1. **Hermetic Builder (`.ci/reproducible-apk/Dockerfile`, Tier 1 HITL):** Pinned `@sha256:` image pre-baking exact Flutter `3.50.2`, Rust `1.100.1` + Android NDK targets (`aarch64-linux-android`, `armv7-linux-androideabi`), vendored Cargo crates, pre-baked `PUB_CACHE` and Gradle caches, `SOURCE_DATE_EPOCH` pinned to Git commit timestamp, `--split-per-abi`, normalized ZIP ordering/permissions, **`0` GMS/FCM dependencies** (`foss` flavor).
2. **Clean-Room Reproducibility Diff:** Run two isolated **`--network=none`** containers (distinct hostnames, paths, and wall clocks) from the exact same release commit and assert:
   - `SHA-256(build_A/foss-arm64-v8a-unsigned.apk) == SHA-256(build_B/foss-arm64-v8a-unsigned.apk)`
   - `SHA-256(build_A/foss-armeabi-v7a-unsigned.apk) == SHA-256(build_B/foss-armeabi-v7a-unsigned.apk)`
   - `0` release signing keys in CI env vars or runner logs (`SEC-P3-04`).
3. **Offline / Hardware Release Signing Ceremony (`docs/ops/REPRODUCIBLE_RELEASE_AND_SIGNING_RUNBOOK.md`):** Maintainer/Human signs verified unsigned APKs and manifests strictly on an air-gapped/hardware-backed signing workstation producing:
   - **APK v2 + v3** signatures (`apksigner verify --verbose`)
   - **`SHA256SUMS.txt`** (APKs, Web SRI bundle, OCI image digests, Desktop binaries)
   - **OpenPGP (`.asc`)** + **`minisign` (`.minisig`)** + **Nostr-signed release event** (pinned Project Release `npub`) + optional **`Cosign`** OCI image signatures
   - Published across **Direct Releases / Community Relay Mirror / Obtainium / Zapstore / F-Droid** (plus Play Store `play` flavor, App Store iOS, Desktop, and self-hostable Web SRI bundle).

### 5.4 Binary Phase 5 Exit / Production Go-Live Gate (`GC5-01`–`GC5-10`)

Production deployment is **strictly blocked** unless **10/10** gates report verified **`PASS`** with direct command/artifact evidence:

| Gate ID | Mandatory Phase 5 Exit & Go-Live Criterion | Required Verifier(s) |
|---|---|---|
| **`GC5-01`** | All 4 Phase 5 slices (`5.1`–`5.4`) implemented with `0` open Critical/High/Medium findings and `0` unapproved ADR deviations (`SEC-P4S6-CODE-04`, `CR-P4S6-06`, `OPS-P4S6-04` #1–#4 all closed). | `security-auditor`, `code-reviewer`, `qa-strategist`, `deploy-ops` |
| **`GC5-02`** | Live remote CI (`.github/workflows/ci.yml`) green on `master` across Jobs 1–3 (`100%` 40-char Action SHAs, `contents: read`, `0` secrets, live Linux `cargo-deny` clean, 3× zero-flake offline `just verify-r3-gate` + `just verify-web-build-sri`). | `deploy-ops`, `qa-strategist`, `security-auditor` |
| **`GC5-03`** | Hardened Caddy edge verified live over TLS `>= 1.2/1.3`: HTTP `Content-Security-Policy` (`frame-ancestors 'none'`), `Referrer-Policy: no-referrer`, isolated `media.<host>` Blossom origin, and external `404` on `/health*`/`/readyz`/`/metrics`. | `security-auditor`, `deploy-ops` |
| **`GC5-04`** | Stage 6 `just test-storage-parity` green across live PostgreSQL 16+ & SQLite WAL (`NEG-01`–`NEG-18`, up/down rollback drill, Tombstone `0`-resurrection, Postgres → BYOR SQLite Sovereign Export round-trip, jailed PDF/EICAR `NEG-04B`, `>= 500` WS `1 vCPU/1 GB` BYOR bench with `p99 < 100 ms` live revocation). | `qa-strategist`, `architect`, `deploy-ops` |
| **`GC5-05`** | Opt-in `live-tls`, `live-relay-tls`, and Bitcoin-only `live-spark-sdk` verified on Staging Testnet/Signet (`SEC-P3-05` zero non-Bitcoin/EVM features, `CR-P3-07` zero committed `config.apiKey`, SSRF pinning & live `NIP-57`/POS flows green) while default R3 CI stays 100% offline. | `security-auditor`, `qa-strategist`, `code-reviewer` |
| **`GC5-06`** | Observability, Alertmanager SLO rules (`P0`/`P1`/`P2`), loopback `/metrics`, runtime `FF_*` kill switches, and two-stage R3.3 redaction + `TELEMETRY_REDACTION_HALT` breaker verified live in Staging (`0` leaked PII bytes). | `deploy-ops`, `security-auditor`, `bugfix-triage` |
| **`GC5-07`** | Staging soak (`24–72h`) passes all 7 continuous synthetic probes (`0` `P0`/`P1` breaches) AND encrypted backup/restore + Tombstone Ledger replay drill verified (`RPO <= 15 min`, `RTO <= 4 h`). | `deploy-ops`, `qa-strategist` |
| **`GC5-08`** | Single-action `@sha256:` rollback drill timed & verified **`< 60 seconds`** in Staging (`GET /readyz == 200`, `NEG-02 == 0` leaks, Class B-1 `401/403`, zero data corruption). | `deploy-ops`, `qa-strategist` |
| **`GC5-09`** | Clean-room `--network=none` dual-container FOSS APK diff proves **`SHA-256(A) == SHA-256(B)`**, `0` GMS/FCM blobs, `0` CI signing keys, and offline signing ceremony artifacts (`APK v2+v3`, `SHA256SUMS.txt`, `.asc`, `.minisig`, Nostr release event) verified. | `security-auditor`, `deploy-ops`, `qa-strategist` |
| **`GC5-10`** | Complete Release Readiness Report compiled (`READY_FOR_HUMAN_APPROVAL`), Ring 0/1/2 Canary plan armed, and **explicit Human Operator Production Go-Live Sign-Off** recorded. | `deploy-ops`, `coordinator` → **Human Operator** |

### 5.5 Controlled Post-Launch R3 Tier-3 Activation Policy (`R3.1`–`R3.8`)
Per [`docs/FOUNDATIONAL_PLAN.md`](../FOUNDATIONAL_PLAN.md) §2–§3 & [`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md), autonomous R3 bug-fix workflows activate **strictly in graduated HITL mode** and **ONLY AFTER** `GC5-01`–`GC5-10` pass AND production records **`>= 7 consecutive days`** of clean R3.3 redacted telemetry (`0` `TELEMETRY_REDACTION_BREACH` events):
1. **Eligible Scope (Tier 3 ONLY):** Strictly leaf paths in `.agents/hooks/guard.mjs:157-164` (`apps/client_flutter/lib/presentation/**`, `apps/client_flutter/l10n/**`, `tests/fixtures/**`, non-secret `docs/{design,qa,ops}/**`).
2. **Mechanical Tier-1 & Default-Deny Lock:** `PCA_AUTONOMOUS_R3=1` remains permanently active in agent sandboxes — any attempt to touch Tier 1, Tier 2, `.agents/**`, manifests, `infra/**`, `migrations/**`, or unmapped paths mechanically returns `{"decision":"deny"}`.
3. **Hard Per-PR Bounds:** Max **`5` files / `150` LOC**, max **`2–3` retry attempts**, isolated ephemeral `git worktree` (`r3-auto/*`), mandatory failing-then-passing regression test (`3×` zero-flake `just verify-r3-gate`), independent `qa-strategist` + `code-reviewer` **`PASS`**, and **mandatory Human Operator PR merge approval** (zero auto-merge to `master`).
4. **Immediate Automatic Suspension:** Any `TELEMETRY_REDACTION_HALT` (`P0`), Tier-1 boundary escape attempt, or Ring 0/1 canary rollback immediately suspends R3 triage until `security-auditor` + Human Operator re-authorize.

---

## 6. Authoritative Phase 5 Tier-1 (`HITL_REQUIRED`) Approval Matrix

Verified directly against [`.agents/hooks/guard.mjs`](../../.agents/hooks/guard.mjs) (`L78–L192`) and [`docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`](../architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md) (§4 `L199–L205`). Notice how **Default-Deny (`QA-P3-03`)** classifies several operational paths (`infra/relay/**`, `services/relay-server/src/main.rs`, `scripts/**`) as **Tier 1 (`HITL_REQUIRED`)** even when not in the explicit glob list:

| Target Path / Glob | Slice | Exact Tier (`guard.mjs`) | Classification Basis | Required Pre-Edit Approval & Gates |
|---|---|---|---|---|
| `infra/caddy/**` (`Caddyfile`) | 5.1 | **Tier 1** | Explicit (`guard.mjs:130`) | Human HITL + `security-auditor`, `code-reviewer`, `deploy-ops` |
| `infra/pdf-sandbox/**`, `infra/seccomp/**` | 5.1, 5.2 | **Tier 1** | Explicit (`guard.mjs:130`) | Human HITL + `security-auditor`, `qa-strategist`, `deploy-ops` |
| `infra/relay/**` (`Dockerfile`) | 5.1 | **Tier 1** | **Default-Deny** (`guard.mjs:188-191`) | Human HITL + `security-auditor`, `code-reviewer`, `deploy-ops` |
| `services/relay-server/src/main.rs`, `src/lib.rs` | 5.1, 5.2 | **Tier 1** | **Default-Deny** (`guard.mjs:147,188`) | Human HITL + `security-auditor`, `code-reviewer`, `qa-strategist` |
| `services/relay-server/src/startup_preflight.rs` | 5.1 | **Tier 1** | Explicit (`guard.mjs:118`) | Human HITL + `security-auditor`, `code-reviewer`, `qa-strategist` |
| `services/relay-server/src/{tombstone_ledger,sovereign_export}.rs` | 5.2 | **Tier 1** | Explicit (`guard.mjs:119-120`) | Human HITL + `security-auditor`, `code-reviewer`, `qa-strategist`, `architect` |
| `scripts/verify_web_sri_and_csp.mjs` (`SEC-P4S6-CODE-04`), `scripts/check_spark_bitcoin_only.mjs` | 5.1, 5.3 | **Tier 1** | **Default-Deny** (`guard.mjs:188-191`) | Human HITL + `security-auditor`, `code-reviewer`, `qa-strategist` |
| `crates/core-protocol-engine/src/ssrf.rs` (`CR-P4S6-06`) | 5.1 | **Tier 1** | Explicit (`guard.mjs:101`) | Human HITL + `security-auditor`, `code-reviewer`, `qa-strategist` |
| `services/relay-server/Cargo.toml`, `crates/adapter-wallet-spark/Cargo.toml`, `crates/adapter-relay-sync/Cargo.toml`, `Cargo.lock`, `deny.toml` | 5.2, 5.3 | **Tier 1** | Explicit (`guard.mjs:88-91`) | **Dedicated Human HITL Manifest PR** + `cargo-deny` + `security-auditor`, `architect`, `code-reviewer`, `qa-strategist` |
| `migrations/relay_postgres/**`, `migrations/relay_sqlite/**` | 5.2 | **Tier 1** | Explicit (`guard.mjs:116`) | Human HITL + `security-auditor`, `qa-strategist`, `deploy-ops`, `architect` |
| `crates/adapter-wallet-spark/**` (`RustlsPinnedTlsConnector`, `breez-sdk-spark` adapter) | 5.3 | **Tier 1** | Explicit (`guard.mjs:104`) | Human HITL + `SEC-P3-05`/`CR-P3-07` gate + `security-auditor`, `code-reviewer`, `qa-strategist`, `architect` |
| `tests/neg_suites/**` (Stage 6 parity / `CR-P4S6-06` tests) | 5.1–5.3 | **Tier 1** | Explicit (`guard.mjs:129`) | Human HITL + `qa-strategist`, `security-auditor`, `code-reviewer` |
| `justfile`, `.github/workflows/ci.yml`, `.ci/reproducible-apk/**` | 5.2, 5.3, 5.4 | **Tier 1** | Explicit (`guard.mjs:86-87,98`) | Human HITL + `security-auditor`, `deploy-ops`, `code-reviewer`, `qa-strategist` |
| `infra/compose/**` (`docker-compose.{byor,managed}.yml`, `.env.*.example`, `alerts/**`) | 5.1 | **Tier 2** | Explicit (`guard.mjs:153`) | Standard Tier-2 PR (`<= 8` files / `300` LOC or Human-directed slice) + `security-auditor`, `code-reviewer`, `deploy-ops` |
| `services/relay-server/src/ws_transport/**` (`/healthz`, `/readyz`, `/metrics`, `FF_*`, `RelayDbPool`) | 5.1, 5.2 | **Tier 2** | Explicit (`guard.mjs:147`) | `security-auditor`, `code-reviewer`, `qa-strategist`, `deploy-ops` |
| `crates/adapter-relay-sync/**` (`live-relay-tls` wiring) | 5.3 | **Tier 2** | Explicit (`guard.mjs:137`) | `security-auditor`, `code-reviewer`, `qa-strategist` |
| `docs/ops/**` (Execution Plan, Runbooks, Soak/Rollback Evidence) | 5.1, 5.4 | **Tier 3** | Explicit (`guard.mjs:163`, `deploy-ops` exclusive path) | `code-reviewer`, `security-auditor` (for operational hardening checks), `doc-steward` |

---

## 7. Multi-Role Gate & Verification Matrix per Slice (`author != verifier`)

Strict separation of duties applies at every slice gate (`00-core-governance.md` #4, `50-code-review-and-deploy.md` #1–#3): **no author may verify or approve their own code, manifest, container config, or runbook.**

| Slice | Authoring Role(s) | Mandatory Independent Verifiers (`PASS` Required) | Veto Holders | Human Operator Gate |
|---|---|---|---|---|
| **Slice 5.0 (This Plan)** | `deploy-ops` | `architect` (architecture/tier alignment), `security-auditor` (hardening/Tier-1 review), `qa-strategist` (Stage 6 & soak testability), `code-reviewer` (ADR/scope compliance) | `security-auditor`, `qa-strategist`, `code-reviewer`, `architect` | **Plan Approval + Open Decisions (§8)** |
| **Slice 5.1 (Packaging, Edge, Probes/Metrics, `FF_*`, Runbooks, Lows)** | `implementer` *(code, `infra/`, `scripts/`)* + `deploy-ops` *(`docs/ops/` runbooks)* | `security-auditor` (Caddy CSP/origin, loopback `/metrics`, `FF_*`, `SEC-P4S6-CODE-04`), `code-reviewer` (all diffs + runbooks), `qa-strategist` (3× offline gate + `FF_*`/probe tests), `deploy-ops` *(verifies `implementer`'s `infra/` & probes; does NOT self-approve own runbooks)* | `security-auditor`, `code-reviewer`, `qa-strategist`, `deploy-ops` | **Tier-1 HITL Sign-Off** (`infra/{caddy,relay,pdf-sandbox}`, `startup_preflight.rs`, `main.rs`, `ssrf.rs`, `scripts/`) |
| **Slice 5.2 (Live Postgres `PgPool` & Stage 6 Parity)** | `implementer` *(Rust, `migrations/`, `justfile`)* | `architect` (dual-storage boundary), `security-auditor` (TLS DB, zero raw URL echo, Tombstone/Class B-2 `CHECK`), `qa-strategist` (`just test-storage-parity` + load bench + 3× offline gate), `code-reviewer`, `deploy-ops` (rollback drill & BYOR envelope proof) | `security-auditor`, `code-reviewer`, `qa-strategist`, `architect`, `deploy-ops` | **Tier-1 HITL Sign-Off** (`Cargo.toml`/`Cargo.lock`, `migrations/**`, `tombstone_ledger.rs`, `sovereign_export.rs`, `justfile`) |
| **Slice 5.3 (Opt-In Live TLS & Bitcoin-Only Spark on Testnet/Signet)** | `implementer` *(PR 5.3a TLS, PR 5.3b Spark)* | `security-auditor` (`rustls` pinning, `SEC-P3-05` Bitcoin-only, `CR-P3-07` zero committed keys, `deny.toml`), `architect` (`WalletPaymentPort` isolation), `qa-strategist` (offline default 3× + live Testnet/Signet E2E), `code-reviewer`, `deploy-ops` | `security-auditor`, `code-reviewer`, `qa-strategist`, `architect` | **Tier-1 Manifest HITL Sign-Off** (PR 5.3a & PR 5.3b + any `deny.toml` license update) |
| **Slice 5.4 (Live CI, Staging Soak, `< 60 s` Rollback, Reproducible APK & Go-Live)** | `implementer` *(`.ci/reproducible-apk/`, CI updates)* + `deploy-ops` *(soak, rollback drill, signing runbook, Release Readiness Report)* | `security-auditor` (live TLS/CSP headers, live R3.3 redaction halt, APK reproducibility & offline signing), `qa-strategist` (staging E2E, soak & rollback verification), `code-reviewer` (final release diff), `bugfix-triage` (R3.3 telemetry intake & Tier-3 readiness), `doc-steward` (`/doc-audit` hygiene) | `security-auditor`, `qa-strategist`, `code-reviewer`, `deploy-ops`, `doc-steward` | **Final Production Go-Live Approval (`GC5-01`..`GC5-10`) + Offline Signing Ceremony Execution** |

---

## 8. Open Questions & Decisions Required from Human Operator

Before `coordinator` dispatches Slice 5.1 execution and provisions Staging infrastructure for Slices 5.2–5.4, please confirm the following five operational inputs:

| # | Decision Topic | Recommended Default (`deploy-ops`) | Operator Input Needed |
|---|---|---|---|
| **Q1** | **Staging Host & DNS Domains** | Commodity Linux VPS (e.g., Hetzner/regional KVM, `2 vCPU / 4 GB RAM` to host both `1 GB`-cgroup BYOR profile + Managed Postgres 16+ staging) with two DNS records: `staging.<domain>` (Relay + Web Companion) and **`media.staging.<domain>`** (isolated Blossom origin for ACME TLS). | Confirm staging VPS host/provider and staging FQDNs (and whether BYOR `$5/mo` `1–2 GB` node is tested on a separate small VPS or cgroup-capped container). |
| **Q2** | **Git Remote & Live CI Platform** | Push signed-off `master` (`08f84a6`+) to a private/public **GitHub** repository (activating `.github/workflows/ci.yml` immediately) OR self-hosted **Forgejo/Woodpecker CI** (portable `justfile` parity). | Provide target Git remote URL and confirm CI runner preference (GitHub Actions vs. Forgejo/Woodpecker). |
| **Q3** | **Bitcoin Staging Network, Breez Spark Runtime Key & LNURL Mode** | Run Slice 5.3 `live-spark-sdk` exclusively on **Bitcoin Testnet or Signet** with `PCA_BREEZ_API_KEY` injected strictly via staging host runtime env (`0` keys in Git); test **Mode C / Mode B** or **Mode A** staging LNURL domain per your pilot preference. | Confirm **Testnet vs. Signet** preference for Spark staging, confirm runtime API-key injection readiness, and confirm which LNURL mode (`Mode A`, `B`, or `C`) to exercise first on staging. |
| **Q4** | **Staging Soak Window & Initial Pilot Topology** | **`24h` minimum soak** for fast pilot iteration (or **`72h`** before broad public launch); launch initial grassroots pilot on **BYOR** (`SQLite WAL` + Layer-1 EXIF/MIME/`SHA-256` + `BUD-09`) while Managed Relay-in-a-Box completes **NCMEC/IWF ESP vetting** for local Meta PDQ HMA (`ADR-0005` §4 #2). | Confirm desired Staging soak duration (`24h` vs. `72h`) and confirm whether Pilot Launch #1 targets **BYOR** first or **Managed multi-tenant** simultaneously. |
| **Q5** | **Offline / Hardware Release Signing Ceremony (Slice 5.4)** | Maintainer holds offline/hardware-backed **Android release keystore**, **OpenPGP** key, **`minisign`** key, and **Project Release `npub`** (`0` keys in CI per `SEC-P3-04`). | Confirm whether you want to execute the Slice 5.4 offline signing ceremony for Android `foss` APK during Phase 5 or stage reproducible unsigned APK verification first and execute hardware signing at Release Candidate cut. |

---

## 9. `deploy-ops` Plan Author Exit Status

- **Author Role:** `deploy-ops` (Phase 5 Lead)
- **Artifact Authored:** [`docs/ops/PHASE_5_EXECUTION_PLAN.md`](PHASE_5_EXECUTION_PLAN.md)
- **Write-Boundary Verification:** Strictly inside exclusive write path `docs/ops/**`; `0` modifications to code, manifests, CI workflows, `.agents/**`, or docs outside `docs/ops/`.
- **Exit Status:** **`PASS` (`READY_FOR_COORDINATOR_AND_HUMAN_REVIEW`)**
- **Next Role:** `coordinator` -> fan out plan review (`security-auditor`, `architect`, `qa-strategist`, `code-reviewer`) and present §8 Open Decisions + Slice 5.1 Tier-1 HITL authorization request to **Human Operator (`Ramon Korpel`)**.
