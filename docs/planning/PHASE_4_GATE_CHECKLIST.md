# Phase 4 Exit Gate Checklist — Vertical-Slice Implementation & Walking Skeleton (`Project_Communty_App`)

- **Gate Transition:** **Phase 4 (Vertical-Slice Implementation & Walking Skeleton)** → **Phase 5 (Deployment & Operations Readiness)**
- **Date:** `2026-12-15`
- **Governing Roadmap:** [`docs/FOUNDATIONAL_PLAN.md`](../FOUNDATIONAL_PLAN.md) (§2 & §3), [`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md) (§3), [`docs/ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md`](../ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md) (§4)
- **Accepted ADRs Honored (`0` deviations):** `ADR-0001`, `ADR-0002`, `ADR-0003`, `ADR-0004`, `ADR-0005`
- **Overall Gate Status:** **`PASSED & SIGNED OFF (2026-12-15) — PHASE 5 (DEPLOYMENT & OPERATIONS READINESS) ACTIVE`** *(Unanimous `PASS` across all independent multi-agent verifier roles + Human Operator Sign-Off on commit `08f84a6`)*

---

## 1. Binary Exit Gate Verification Matrix (`GC4-01`–`GC4-10`)

| Gate ID | Exit Criterion (`FOUNDATIONAL_PLAN.md` & `PHASE_4_CI_AND_R3_DRYRUN_SPEC.md`) | Status | Direct Verified Evidence |
|---|---|---|---|
| **`GC4-01`** | Walking skeleton & all 6 Phase 4 vertical slices (+ Finetune R1 & R2) implemented with `0` open Critical/High/Medium findings across Security, Code Review, QA & Deploy-Ops | **`PASS`** | Commits `c3b84ff`..`924c245` + Slice 6 commit; unanimous **`PASS`** in [`sec-phase4-slice6-gate.md`](../reviews/sec-phase4-slice6-gate.md), [`cr-phase4-slice6-gate.md`](../reviews/cr-phase4-slice6-gate.md), [`qa-phase4-slice6-gate.md`](../reviews/qa-phase4-slice6-gate.md), [`ops-phase4-slice6-gate.md`](../reviews/ops-phase4-slice6-gate.md) |
| **`GC4-02`** | `SEC-P4S5-CODE-06 (a)–(d)` completely closed (`SendNip57Zap`, customer persistent 72h anti-swap, SSRF-pinned HTTPS LNURL client, `relay-server` `PCA_LNURL_*` boot parser) | **`PASS`** | Verified closed in [`sec-phase4-slice6-gate.md`](../reviews/sec-phase4-slice6-gate.md) §1 + `NEG-15`..`NEG-17` in [`slice6_live_boundaries_and_r3.rs`](../../tests/neg_suites/tests/slice6_live_boundaries_and_r3.rs) + live Rust FFI parity (`rust_ffi_parity_test.dart` 15/15) |
| **`GC4-03`** | `CR-P4S5-09` PostgreSQL `0001_initial_schema.sql` verbatim parity & pre-live 2nd-screen POS read-only session channel (`?inv=` removed) | **`PASS`** | [`migrations/relay_postgres/0001_initial_schema.sql`](../../migrations/relay_postgres/0001_initial_schema.sql) 9-table/9-index parity test + live loopback `NEG-18` POS session suite + Flutter token-only `?pos_display=pos_<32hex>` (`4 KiB` cap) |
| **`GC4-04`** | Production FFI binary export-table check (`QA-FT2-06`) proves genuine PE32+/ELF/Mach-O exports (`17` prod / `0` test-harness / `0` undeclared) & `0` `lopdf` in `relay-server` | **`PASS`** | `just check-prod-ffi-exports` (`10/10` unit tests `FFI-EXP-01..10` + live PE32+ `17/0/0` on `target/prod-verify/debug/app_runtime.dll`) + `just check-zero-lopdf` (`0` `lopdf`) |
| **`GC4-05`** | Portable CI/CD workflow (`.github/workflows/ci.yml`), `justfile` & governance scripts active with `contents: read`, `100%` 40-char Action SHA pinning, `0` secrets & `0` `DAG-03` violations | **`PASS`** | [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) (`13/13` verified 40-char SHAs incl. `flutter-action@v2.24.0`), `just check-governance` (`5/5` hook tests, `10/10` FFI parser tests, `6/6` governance checks) |
| **`GC4-06`** | Structured `trace_id` observability + 16-class R3.3 PII & secret redaction (`TELEMETRY_REDACTION_HALT`, incl. `pos_<16+hex>`) verified end-to-end | **`PASS`** | `core-redaction` `4/4 PASS`, `neg_12` `16/16` classes + breaker, `NEG-18` `pos_<32hex>` redaction, `BUG-DRYRUN-0003` R3.3 halt verified by `security-auditor` |
| **`GC4-07`** | Single-command 3× offline zero-flake gate (`just verify-r3-gate`) + offline Web Companion SHA-384 SRI/CSP sovereignty (`just verify-web-build-sri`) clean with `0` warnings & `0` new external deps | **`PASS`** | `just verify-r3-gate`: Exit `0` (`0` Clippy/Dart warnings, 3× Rust `108/108` + `17/17`, 3× Flutter `81/81`, `0` flakes); `just verify-web-build-sri`: Exit `0` (SHA-384 SRI, strict CSP, `useLocalCanvasKit=true`); `0` new external crates in `Cargo.lock`, `0` new pub packages |
| **`GC4-08`** | Synthetic R3 Automated Bug-Fixing Dry-Run Track 1 (`BUG-DRYRUN-0001`) proves full isolated `intake -> RED test -> bounded Tier-3 fix -> 3× GREEN -> independent QA/CR PASS -> R3.8 audit trail` with `0` `master` pollution | **`PASS`** | [`docs/qa/PHASE_4_R3_DRYRUN_REPORT.md`](../qa/PHASE_4_R3_DRYRUN_REPORT.md) §2 (commit `b845add2`, `1` file / `+8/-3 = 11 LOC`, RED `Exit 1` -> `3/3` GREEN, `code-reviewer` & `qa-strategist` **`PASS`**, ephemeral worktree cleanly disposed) |
| **`GC4-09`** | Negative R3 Guardrails (`BUG-DRYRUN-0002` Tier-1 / Default-Deny hook mechanical `deny` + `BUG-DRYRUN-0003` unredacted PII halt & security escalation) proven live | **`PASS`** | [`docs/qa/PHASE_4_R3_DRYRUN_REPORT.md`](../qa/PHASE_4_R3_DRYRUN_REPORT.md) §3–§4 (live `node .agents/hooks/guard.mjs` `PCA_AUTONOMOUS_R3=1` denies + `security-auditor` formal sign-off) |
| **`GC4-10`** | Strict `author != verifier` separation, budget hygiene (`< 24 KB` rules, `0` `.agents/workflows`), and immutable path integrity maintained | **`PASS`** | All independent verifiers read-only; max rule `2,867 B` / total `14,822 B < 24,000 B`; `.agents/**`, `deny.toml`, `core-custody`, `live_revocation.rs`, `pubspec.*` untouched |

---

## 2. Multi-Role Gate Sign-Off Matrix

| Role | Scope Verified | Verdict | Reference Artifact |
|---|---|---|---|
| **`security-auditor`** *(Veto Holder)* | Slice 6 controls, `SEC-P4S5-CODE-06 (a)–(d)`, `BUG-DRYRUN-0002/0003` | **`PASS`** | [`sec-phase4-slice6-gate.md`](../reviews/sec-phase4-slice6-gate.md) |
| **`code-reviewer`** *(Veto Holder)* | Slice 6 Rust/Flutter/CI/Postgres code quality & `BUG-DRYRUN-0001` diff | **`PASS`** | [`cr-phase4-slice6-gate.md`](../reviews/cr-phase4-slice6-gate.md) |
| **`qa-strategist`** *(Veto Holder)* | 3× offline zero-flake gate, non-tautological tests & `BUG-DRYRUN-0001..0003` | **`PASS`** | [`qa-phase4-slice6-gate.md`](../reviews/qa-phase4-slice6-gate.md) |
| **`deploy-ops`** | `.github/workflows/ci.yml`, `justfile`, live `relay-server` boot, Postgres `0001`+`0002`, Web SRI/CSP | **`PASS`** | [`ops-phase4-slice6-gate.md`](../reviews/ops-phase4-slice6-gate.md) |
| **`bugfix-triage`** | `BUG-DRYRUN-0001..0003` R3.1 packets, `guard.mjs` probes & R3.3 PII halt | **`PASS`** | [`PHASE_4_R3_DRYRUN_REPORT.md`](../qa/PHASE_4_R3_DRYRUN_REPORT.md) |
| **`architect`** | Slice 6 architecture contract (`ARCH-P4S6-001`) & ADR compliance | **`PASS`** | [`PHASE_4_SLICE_6_LIVE_BOUNDARIES_AND_R3_CONTRACT.md`](../architecture/PHASE_4_SLICE_6_LIVE_BOUNDARIES_AND_R3_CONTRACT.md) |
| **`coordinator`** | Cross-role gate aggregation, clean `master` baseline & Phase 5 readiness | **`PASS`** | This checklist |
| **Human Operator (`Ramon Korpel`)** | Final Phase 4 → Phase 5 Exit Sign-Off | **`APPROVED (2026-12-15)`** | Commit `08f84a6` (Phase 4 Slices 0–6 + Finetune R1–R3) |

---

## 3. Completed Post-Slice-6 Polish (Finetune Round 3)

Both items captured from Human Operator testing feedback (2026-12-14) were completed and independently verified (`PASS` across `security-auditor`, `code-reviewer`, and `qa-strategist` in [`sec-phase4-finetune-r3-gate.md`](../reviews/sec-phase4-finetune-r3-gate.md), [`cr-phase4-finetune-r3-gate.md`](../reviews/cr-phase4-finetune-r3-gate.md), and [`qa-phase4-finetune-r3-gate.md`](../reviews/qa-phase4-finetune-r3-gate.md)):
1. **Public Profile Sheet (`public_profile_sheet.dart`) Calm Layout & Slide-to-Full-Screen — DONE:**
   - Decluttered cover-to-white action strip right next to the avatar (`Follow` · circular `Message` · `#F7931A` `Zap`/`Pay` · `⋯` menu for `Copy Profile ID (npub)` & 2-tap confidential `Report Profile`), single calm location + `44dp` copyable Lightning Address meta line, redundant black `Pay Shop` button removed, and strict cryptographic pubkey attribution (`SEC-R3-01`/`SEC-R3-02`).
   - Expandable `DraggableScrollableSheet` (`0.82 ↔ 1.0`, `28px → 0px` top radius, dynamic safe-area bleed, top-left `←` Back button with `_profileHistory` & `PopScope` + 1-tap expand/collapse parity).
2. **`BUG-DRYRUN-0001` Weather Delimiter Fix (`master_chrome.dart`) — DONE:**
   - Promoted `_normalizeWeatherCode` (`RegExp(r'[\s_-]+')`) so hyphen/space/mixed weather codes (`'partly-cloudy'`, `'clear-night'`, `'partly _ cloudy'`) resolve cleanly.

---

## 4. Phase 5 Scope Boundary (Unlocked Upon Human Sign-Off)

Per [`docs/FOUNDATIONAL_PLAN.md`](../FOUNDATIONAL_PLAN.md) §2 & [`docs/ops/DEPLOYMENT_AND_ROLLBACK_BASELINE.md`](../ops/DEPLOYMENT_AND_ROLLBACK_BASELINE.md), **Phase 5 (Deployment & Operations Readiness)** covers:
1. Live staging bring-up: vendor/lock `rustls`/`tokio-rustls`/`webpki-roots` and Bitcoin-only `breez-sdk-spark` behind the prepared `live-tls`/`live-spark-sdk`/`live-relay-tls` Cargo features (via Human-approved Tier-1 manifest PR).
2. Live PostgreSQL `sqlx::PgPool` runtime wiring + containerized `0001`+`0002` migration & rollback drill (`OPS-P4S6-04`).
3. BYOR Docker Compose + Caddy reverse proxy emitting HTTP `Content-Security-Policy` (enforcing `frame-ancestors 'none'`) & `Referrer-Policy: no-referrer` headers, Prometheus/SLO alerts, canary check & single-action rollback drill.
4. Staging soak test, sanitized telemetry pipeline verification, reproducible FOSS Android APK build & offline signing runbook, and Go-Live Gate prior to controlled Tier-3-only HITL-gated R3 activation. *(Note: Finetune Round 3 UX polish was completed and verified prior to sign-off in §3 above.)*
