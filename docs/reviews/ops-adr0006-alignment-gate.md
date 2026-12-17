# Kijiji Alignment Package (`ADR-0006` + Pilot Roadmap) — Independent Deploy-Ops Readiness Gate (`deploy-ops`)

- **Verifier Role:** `deploy-ops` (independent verifier `8c9387ef`; strictly read-only, `author != verifier`)
- **Date:** `2026-12-17`
- **Final Deploy-Ops Gate Verdict:** **`PASS_WITH_CONDITIONS`** (`ADR-0006`: **`PASS_WITH_CONDITIONS`**; `KIJIJI_PILOT_ROADMAP_AND_ALIGNMENT.md`: **`PASS`**; `0` Critical, `0` High, `0` Medium; `8/8` Round 1 findings **CLOSED**; `2` non-blocking Low Milestone 2/3 conditions; Phase 5 `GC5-10` remains **`HOLD`**)
- **Audited Scope:** Baseline commit `04d4928` — [`docs/adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md`](../adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md) (`Status: Proposed`, `382` lines) and [`docs/planning/KIJIJI_PILOT_ROADMAP_AND_ALIGNMENT.md`](../planning/KIJIJI_PILOT_ROADMAP_AND_ALIGNMENT.md) (`155` lines)

---

## 1. Round 1 -> Round 2 Finding Closure Ledger (`8/8 CLOSED`)

| Finding ID | Round 2 Status | Direct Verified Closure Evidence (`file:line`) |
|---|---|---|
| **`OPS-ADR6-01`** | **CLOSED** | Immutable `pca-edge-caddy@sha256:` baking `/app` + `/admin` (`~0 MB` extra steady-state daemon RAM) tracked in `.env.rollback` alongside `PCA_RELAY_IMAGE` for `< 60 s` atomic rollback (`ADR-0006:51,191-192,279,326`). |
| **`OPS-ADR6-02`** | **CLOSED** | Single canonical origin `https://{$PCA_RELAY_HOST}/admin/`, explicit `404` on `media.<host>` (`{$PCA_MEDIA_HOST}`), path-scoped CSP (`/app/*` unchanged `img-src 'self' data:`; `/admin/*` strict `script-src 'self'`), same-origin `POST /api/v1/admin/classroom/media` (`16MB`), and same-origin `GET /api/v1/pos-display/sessions/{token}/branding/{avatar|cover}` (`ADR-0006:193-198,219,258-260,368`). |
| **`OPS-ADR6-03`** | **CLOSED** | Pure-Rust `FROM scratch` `lopdf` `services/pdf-sanitizer-worker` (`services/pdf-sanitizer-worker/Cargo.toml:13`, `0` C++ `qpdf`), zero-Docker-socket `noexec,nosuid` tmpfs Unix-socket IPC (`1`-job BYOR semaphore, `uid=65534`, `cap_drop: ALL`, `256m`, `30 s`), fail-closed `PCA_ADMIN_EXTRA_ORIGINS` (`.local`/`.onion` admin access without weakening `ssrf.rs`), and native `/relay-server --backup <path>` online SQLite WAL `VACUUM INTO` + Tombstone export (`ADR-0006:32,279-283,380,382`). |
| **`OPS-ADR6-04`** | **CLOSED** | Server `RelayFeatureFlagsConfig` extended `9 -> 13` flags (`FF_ADMIN_API_WRITES_ENABLED`, `FF_PHYSICAL_QR_INVITES_ENABLED`, `FF_TOURIST_POP_ADMISSION_ENABLED`, `FF_ADMIN_AI_INTEGRATIONS_ENABLED = false`; `FF_RECEIPT_PRINTER_ENABLED` client-only) + fail-closed `startup_preflight.rs` `PCA_AI_ALLOWED_UPSTREAMS` boot preflight (`ADR-0006:224,226-232,370,372`). |
| **`OPS-ADR6-05`** | **CLOSED** | Embedded `include_str!` (`services/relay-server/src/db.rs:25-33`, `0` `.sqlx/` macro caches) `0003_*` expand-only + drill-only `.down.sql` 6-object SQLite WAL / PostgreSQL 16+ parity (`ADR-0006:32,327-334,380`). |
| **`OPS-ADR6-06`** | **CLOSED** | Two-stage OTel R3.3 redaction parity (`pqr_`/`pop_`/`adm_` + attribute keys across `crates/core-redaction` and `infra/compose/otel-collector.yaml`), bounded RAM maps + deterministic `ClockPort` pruning, static-label `/metrics`, and `slo_rules.yml` alerts (`ADR-0006:41,205,323,339-340,381`). |
| **`OPS-ADR6-07`** | **CLOSED** | Complete `SovereignExportPayload` (`community_runtime_policy`, `classroom_import_provenance`, extended `ExportedMemberRecord`) + transient table exclusions (`physical_qr_nonces`, `merchant_pop_redemptions`, `/admin` RAM sessions) + client-side Owner `kind:30078` `manifest.sig` signing + zero cross-tenant Managed AI prompt/KV caching (`ADR-0006:217,225,233-234,335-338,380`). |
| **`OPS-ROADMAP-01`** | **CLOSED** | Phase 5 `GC5-10` **`HOLD`** preserved, `GC5-07` probe parity clarified (7 probes with `--profile push` [`ntfy`] vs. 6 active probes + explicit `FF_PUSH_BRIDGE_ENABLED=false` verification; zero unverified `"7/7"` claims), and Milestone 3 Ring 0 `GC5-03`/`04`/`06`/`08` (`< 60 s` atomic rollback) re-verification required prior to Ring 1 promotion (`Roadmap:33,43,125,127,153`). |

---

## 2. Non-Blocking LOW Milestone 2/3 Conditions (Carry-Forward)

- **`OPS-ADR6-R2-01` [LOW — Milestone 3 Tier-1 Seccomp Alignment]:** `infra/seccomp/pdf-worker.json:9-58` currently allows 48 syscalls with `0` socket syscalls (`SCMP_ACT_ERRNO`). In the Milestone 3 Tier-1 PR, either add strictly `AF_UNIX`-argument-filtered (`index: 0 == 1`) `socket` + `bind`/`listen`/`accept4`/`shutdown`/`unlinkat` (preserving `0` `AF_INET`/`AF_INET6` + `--network=none` and re-verifying Stage 6 `NEG-04B` live), OR use a pre-created `noexec,nosuid` tmpfs FIFO/file-queue IPC channel compatible with the unmodified 48 syscalls.
- **`OPS-ADR6-R2-02` [LOW — Milestone 2/3 BYOR Storage Pruning & Alert Severity Calibration]:** (a) Add deterministic `ClockPort` pruning of expired DB rows in `physical_qr_nonces` (`> 30 * 86_400 s`) and `merchant_pop_redemptions` (`> 300 s`) to prevent unbounded growth on `20 GB` BYOR SSDs; (b) align `slo_rules.yml` alert severities with `CANARY_SLO_AND_ROLLBACK_RUNBOOK.md` (`P0` for security/availability breaches like `TelemetryRedactionHaltActive`, `RelayDown`, unauth `/api/v1/admin/* == 200`, `tourist` private leaks; `P1` for auth-rejection spikes, AI firewall blocks, and PDF worker socket timeouts).

- **Final Verdict:** **`PASS_WITH_CONDITIONS`** (`ADR-0006`: **`PASS_WITH_CONDITIONS`**; `KIJIJI_PILOT_ROADMAP_AND_ALIGNMENT.md`: **`PASS`**; `0` Critical/High/Medium blockers; Phase 5 `GC5-10` remains **`HOLD`**).
