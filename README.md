# Kijiji (`Project_Communty_App`)

**Status:** Phase 5 — Deployment & Operations Readiness (`master`, `ADR-0001`–`ADR-0007` + `ADR-0006 §16` Amendment 9 Accepted)  
**Official Brand & Docs:** **`getkijiji.com`** · Documentation Portal: **`https://docs.getkijiji.com`** (`docs-site/`)

> **Honest Go-Live Status (`GC5-10` — `HOLD`):** Production Spark Mainnet Go-Live remains strictly **`HOLD`**. `breez-sdk-spark` `0.29.0` is currently locked to `Network::Regtest` (`live-spark-mainnet` OFF) pending Fase B (`Sprint I-2` Complete Course Creator Studio), Fase C (`@getkijiji.com` fallback domain services), `24–72 h` continuous remote BYOR soak (`GC5-07`), `Q5` offline hardware release signing (`GC5-09`), and explicit Human Operator sign-off. See [`docs/ops/PHASE_5_RELEASE_READINESS_REPORT.md`](docs/ops/PHASE_5_RELEASE_READINESS_REPORT.md).

Kijiji is a neutral, self-hostable, non-custodial Bitcoin circular-economy community platform built on **Rust**, **Flutter/Dart**, **Spark (`breez-sdk-spark`)**, **Nostr (`rust-nostr`)**, **Axum/sqlx**, and FOSS self-hosting infrastructure. Each community runs its own closed sovereign relay, media origin, and optional Admin Dashboard on its own domain with zero vendor lock-in and 1-click sovereign exit.

---

## Architecture Overview

| Layer | Implementation Status (`master`) | Primary Paths |
| :--- | :--- | :--- |
| **Shared Rust Core (`13` workspace crates)** | **Live** — pure zero-I/O protocol engine, 16-class R3.3 redaction, key custody, Spark wallet adapter, merchant delegation, admission, Blossom security, blind-push allowlist, dual-scope relay sync, 17-export C-ABI FFI runtime (`app-runtime`), and deterministic `test-doubles` + `tests/neg_suites` | `crates/*`, `tests/neg_suites/` |
| **Rust Server Binaries (`2` services)** | **Live** — `relay-server` (closed `NIP-42`/`43`/`29` Axum relay, embedded Blossom, `/api/v1/admin/*`, `ADR-0007` Mercator tile proxy & pure OSM Overpass sync, 1-click sovereign export) and `pdf-sanitizer-worker` (jailed `--network=none` `FROM scratch` pure-Rust `lopdf` sanitizer with 48-syscall `seccomp`) | `services/relay-server/`, `services/pdf-sanitizer-worker/` |
| **Dual-Engine SQL Migrations (`7` relay migrations)** | **Live** — strict SQLite WAL + PostgreSQL 16+ parity (`0001`..`0007`) plus `migrations/client_sqlite/0001_init.sql` | `migrations/` |
| **Flutter FOSS Client (`org.kijiji.community`)** | **Live** — 7-tab neutral Kijiji shell, `0` GPS permissions, `0` GMS/Firebase blobs, `en`/`fr`/`sw`/`ur` (Urdu RTL), Local Merchant Map (`flutter_map`), 2nd-screen POS, Federated Classroom, and offline Web Companion (`/app/` with SHA-384 SRI & strict CSP) | `apps/client_flutter/` |
| **Self-Hosted Admin Dashboard (`/admin/`)** | **Live ("Operations Desk")** — immutable zero-`innerHTML` Tier-1 static SPA served same-origin with strict CSP (`img-src 'self' data:`), passwordless `NIP-07`/`46`/`98` auth, Profile, Townsquare, Chats, Merchants Inspector Drawer, Classroom Studio, same-origin `kind:0` avatars, and 1-tap Phone Signing (`srq_`/`gsq_`) | `apps/admin_web/` |
| **FOSS Infrastructure & Docs Portal** | **Live** — `FROM scratch` MUSL containers, Caddy dual-origin TLS/CSP, BYOR & Managed Compose, OTel 16-class R3.3 scrubber, reproducible `--network=none` FOSS APK builder, and Astro Starlight docs portal (`https://docs.getkijiji.com`) | `infra/`, `.ci/`, `design/`, `docs-site/` |

---

## Quick Local Verification (`just`)

All primary verification gates run deterministically and offline via [`justfile`](justfile):

```sh
# 1. Governance, hook tests, FFI export hygiene, SRI/CSP, Spark Bitcoin-only & secret checks
just check-governance

# 2. Offline Rust static analysis & test suite (SQLX_OFFLINE=true)
just lint-rust
just test-rust

# 3. Flutter static analysis & FFI-parity widget/unit tests (offline, --no-pub)
just lint-flutter
just test-flutter

# 4. Full 3x repeated zero-flake R3 verification gate (Pillar R3.5)
just verify-r3-gate

# 5. Documentation portal anti-poisoning lint (docs-site/)
node docs-site/scripts/lint-docs.mjs --source-only
```

---

## Key Documentation & Governance

- **Wiki / Self-Hosting Portal:** [`docs-site/`](docs-site/) (`https://docs.getkijiji.com`) — see [`docs-site/content/docs/overview/status.mdx`](docs-site/content/docs/overview/status.mdx) for the live vs. planned subsystem matrix.
- **Architecture & Blast-Radius Tiers:** [`docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`](docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md) & [`docs/adr/`](docs/adr/) (`ADR-0001`–`ADR-0007`).
- **Release Readiness & Ops Runbooks:** [`docs/ops/PHASE_5_RELEASE_READINESS_REPORT.md`](docs/ops/PHASE_5_RELEASE_READINESS_REPORT.md), [`docs/ops/STAGING_AND_BYOR_DEPLOYMENT_RUNBOOK.md`](docs/ops/STAGING_AND_BYOR_DEPLOYMENT_RUNBOOK.md), [`docs/ops/REPRODUCIBLE_RELEASE_AND_SIGNING_RUNBOOK.md`](docs/ops/REPRODUCIBLE_RELEASE_AND_SIGNING_RUNBOOK.md).
- **Roadmap & R3 Prerequisites:** [`docs/FOUNDATIONAL_PLAN.md`](docs/FOUNDATIONAL_PLAN.md) & [`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`](docs/AUTOMATED_BUGFIX_PREREQUISITES.md).
- **Antigravity Multi-Agent Governance:** [`AGENTS.md`](AGENTS.md), [`GEMINI.md`](GEMINI.md), [`docs/workflow/ROLE_MATRIX.md`](docs/workflow/ROLE_MATRIX.md), and slash skills in `.agents/skills/` (deprecated `.agents/workflows/*.md` remain strictly forbidden).
