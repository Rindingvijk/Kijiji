# Phase 3 Exit Gate Checklist (`Phase 3 -> Phase 4: Vertical-Slice Implementation & Walking Skeleton`)

> **Governance Note:** Instantiated by `coordinator` from [`PHASE_GATE_CHECKLIST_TEMPLATE.md`](PHASE_GATE_CHECKLIST_TEMPLATE.md). All three independent verifiers (`security-auditor`, `qa-strategist`, `code-reviewer`) operated under strict `author != verifier` separation and achieved unanimous unconditional **`PASS`**. All four new ADRs (`ADR-0002`–`ADR-0005`) remain strictly **`Status: Proposed`** awaiting Human Operator approval to transition to `Accepted` and unlock Phase 4.

---

## Gate Metadata
- **Phase Transition:** `Phase 3 (Architecture & Tech-Stack Decision Gates) -> Phase 4 (Vertical-Slice Implementation & Walking Skeleton)`
- **Date (UTC):** `2026-12-10`
- **Coordinator:** `coordinator`
- **Baseline Commit:** `c3b84ff` (`docs(feature-expansion): lock 6-tab MVP 1.0, Release 1.1 Workshop, FE-01..FE-06 & security review`)

---

## 1. Entry & Deliverable Completeness Checks

| Check ID | Deliverable / Invariant | Target Artifact Path | Verified By | Status |
|---|---|---|---|---|
| `GC-01` | Phases 0–3 docs-only guardrail upheld (`0` application code, `0` manifests, `0` `.agents/hooks.json`, `0` real secrets) & all 4 new ADRs strictly `Status: Proposed` | Workspace `git status -s` (`docs/` & `AGENTS.md` only) | `code-reviewer` (`docs/reviews/cr-phase3-gate.md`) & `security-auditor` | **`PASS`** |
| `GC-02` | Objective 8-criterion Stack Evaluation Matrix (`100%` exact arithmetic, `12/12` Disqualifiers evaluated, OSI-approved open-source licensing audited) & `0` broken links | `docs/planning/PHASE_3_STACK_EVALUATION_MATRIX.md`, `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`, `docs/adr/ADR-0002..0005-*.md`, `docs/ops/PHASE_3_HOSTING_CICD_AND_SOVEREIGNTY_EVAL.md`, `docs/design/AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md` | `code-reviewer` | **`PASS`** |
| `GC-03` | Phase 3 R3 prerequisites satisfied (Bounded Contexts + acyclic DAG + Blast-Radius Tiers 1–3 with Default-Deny -> Tier 1, `SQLX_OFFLINE=true`, offline Flutter `--no-pub`, headless Chromium `kIsWeb`, `NEG-01`–`NEG-14`, 16-class R3.3 fuzz, 7-stage CI) | `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`, `docs/qa/PHASE_3_HARNESS_AND_ADR_REVIEW.md`, `docs/ops/PHASE_3_HOSTING_CICD_AND_SOVEREIGNTY_EVAL.md` | `qa-strategist` & `security-auditor` | **`PASS`** |
| `GC-04` | Antigravity rules, agents, and skill budgets compliant (`AGENTS.md` `2,811` B `< 3 KB`, combined always-on `7,405` B) | `.agents/`, `AGENTS.md`, `GEMINI.md` | `doc-steward` & `code-reviewer` | **`PASS`** |

---

## 2. Mandatory Multi-Role Sign-Offs

| Role | Scope Verified | Artifact / Evidence Ref | Verdict |
|---|---|---|---|
| `architect` *(Author)* | 8-criterion Stack Evaluation Matrix, Bounded Contexts & Blast-Radius Tier 1–3 Map, `Proposed` `ADR-0002`–`ADR-0005`, full closure of `SEC-P3-01`–`05`, `CR-P3-01`–`07`, `QA-P3-01`–`03` | [`PHASE_3_STACK_EVALUATION_MATRIX.md`](PHASE_3_STACK_EVALUATION_MATRIX.md), [`BOUNDED_CONTEXTS_AND_TIER_MAP.md`](../architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md), [`ADR-0002`](../adr/ADR-0002-client-platform-and-shared-core.md), [`ADR-0003`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md), [`ADR-0004`](../adr/ADR-0004-community-relay-and-blossom-stack.md), [`ADR-0005`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md) | **`PASS`** *(Author)* |
| `deploy-ops` *(Author)* | `$4.50–$10/mo` BYOR vs. Managed OCI+Caddy, Garage AGPLv3, dual `foss`/`play` reproducible APKs, UnifiedPush + opt-in blind FCM/APNs, jailed `--network=none` `lopdf`+`qpdf` worker, `VictoriaLogs` + BYOR zero-tax mode, 7-stage R3 CI/CD | [`PHASE_3_HOSTING_CICD_AND_SOVEREIGNTY_EVAL.md`](../ops/PHASE_3_HOSTING_CICD_AND_SOVEREIGNTY_EVAL.md) | **`PASS`** *(Author)* |
| `design` *(Author)* | Google Stitch MCP 5-stage workflow (zero secrets), Flutter/RN/Tauri/KMP design fit, `OQ-EXP-04` Fail-Closed Web Onboarding, `> 24h` sats-only suppression & chunked L1 address confirmation mirrored into `PHASE_1_UX_AND_FLOWS.md` | [`AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md`](../design/AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md), [`PHASE_1_UX_AND_FLOWS.md`](../design/PHASE_1_UX_AND_FLOWS.md) | **`PASS`** *(Author)* |
| `security-auditor` *(Independent Verifier — Veto Holder)* | Full re-verification confirming `SEC-P3-01`–`SEC-P3-05` & `SEC-EXP-01`–`05` closed (`0` Critical/High/Medium open; zero secrets; Spark sovereignty honest; Tier-1 default-deny verified) | [`docs/reviews/sec-phase3-gate.md`](../reviews/sec-phase3-gate.md) | **`PASS`** |
| `qa-strategist` *(Independent Verifier — Veto Holder)* | Full re-verification confirming `QA-P3-01`–`QA-P3-03` & `QA-P3-ADV-01` closed; `12/12` Mandatory Disqualifiers PASS; hermetic Rust+Flutter+Chromium harness ready for Phase 4 | [`docs/qa/PHASE_3_HARNESS_AND_ADR_REVIEW.md`](../qa/PHASE_3_HARNESS_AND_ADR_REVIEW.md) | **`PASS`** |
| `code-reviewer` *(Independent Verifier)* | Full re-verification lifting prior `BLOCKED` veto; `CR-P3-01`–`CR-P3-07` closed; `100%` exact matrix math; `100%` OSI open-source licenses; `0` broken links | [`docs/reviews/cr-phase3-gate.md`](../reviews/cr-phase3-gate.md) | **`PASS`** |

---

## 3. Proposed Tech Stack Summary (Awaiting Human Operator Decision)

| ADR | Decision Domain | Recommended Option (`Proposed`) | Score | Transparency / Sovereignty Notes |
|---|---|---|---|---|
| **`ADR-0002`** | Client Surface & Shared Core | **Flutter (Dart, BSD-3) + Shared Zero-I/O Rust Core (`flutter_rust_bridge` v2)** | `4.69/5.00` | Dual Android flavors (`foss` 100% GMS-free APK + `play`), iOS Secure Enclave, Desktop OS Keychain, Web Companion (`NIP-46`/`NIP-07` only, `0` `IndexedDB` seeds, SRI + WasmGC CSP). |
| **`ADR-0003`** | Non-Custodial Wallet & Nostr Core | **`breez-sdk-spark` (MIT, Rust) + `rust-nostr` (MIT, Rust)** behind strict `WalletPaymentPort` | `4.72/5.00` | Honestly flags Spark `1-of-N` operator model, L1 dust-exit ratio (`> 20%` warning), Bitcoin-only CI feature lock, FOSS runtime API key injection outside Git, and clean future swap seam to Ark/LDK/Cashu. |
| **`ADR-0004`** | Community Relay & Blossom | **Rust (`Axum` + `Tokio` + `rust-nostr` + `sqlx` [SQLite BYOR / Postgres Managed] + Embedded Blossom + Garage S3)** | `4.78/5.00` | Shares `CoreProtocolEngine` & `core-redaction` across Client & Relay (2-language repo: `Rust` + `Dart`!). **Pre-validated Fallback:** Go `Khatru`/`Khatru29` (`4.38/5.00`, Unlicense) selectable by Human Operator if desired. |
| **`ADR-0005`** | Supporting Services, Push, Scanning & CI/CD | **Sovereign FOSS-First Bundle** (Rust `push-bridge` -> UnifiedPush + opt-in blind FCM/APNs; local `ClamAV`+Meta `PDQ`+jailed `lopdf`/`qpdf`; `VictoriaLogs` + BYOR zero-tax; OCI+Caddy; reproducible offline-signed APKs; 7-stage R3 CI) | `4.76/5.00` | `$4.50–$10/mo` BYOR, zero cloud lock-in, reproducible `OpenPGP`+`minisign`+Nostr-signed `foss` APKs across Direct/Relay Mirror/Obtainium/Zapstore/F-Droid, Tier-1 UnifiedPush SSRF guard, and strict 3-field `INT-02` wakeups. |

---

## 4. Non-Blocking Phase 4 Implementation Hygiene Carry-Forwards
- Encode Tier-2 infra narrowly as `infra/compose/**` in Phase 4 `.agents/hooks.json` so any new security dir falls into Default-Deny -> Tier 1.
- Follow authoritative `ADR-0004:86` (learner-only `delete_token`, zero `(caller_pubkey, sha256)` delete logging).
- Include IPv4-mapped IPv6 (`::ffff:0:0/96`), unspecified, and multicast blocks in `crates/adapter-push-allowlist` SSRF validator and non-wildcard `connect-src`/`img-src`/`worker-src` in `infra/caddy/**`.
- Execute Phase 4 synthetic Tier-3 R3 Reproduction Packet dry-run (`QA-P3-ADV-02`) before Phase 4 Exit.
- Optional parallel Human Ops: harden currently live legacy `Bitcoin Babies Dashboard` (`OQ-010` / `SEC-P1-011`) and configure user-local Google Stitch MCP outside Git (`AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md` §1.1) before Stitch Screen Batch 1.

---

## 5. Final Gate Decision (Human-in-the-Loop)
- **Coordinator Recommendation:** **`GO` (Unanimous `PASS` across `security-auditor`, `qa-strategist`, and `code-reviewer` — Recommend Human Operator acceptance of `ADR-0002`, `ADR-0003`, `ADR-0004` [Option B Rust or Fallback Option A Go `Khatru`], and `ADR-0005` to unlock Phase 4: Vertical-Slice Implementation & Walking Skeleton)**
- **Human Operator Sign-Off:** `Approved by Ramon Korpel — 2026-12-10 (ADR-0002, ADR-0003, ADR-0004 [Option B Rust], ADR-0005 Accepted; Option A Selected -> Phase 4 Walking Skeleton + Parallel Stitch Batch 1 Opened)`
- **Next Phase Kickoff Actions Upon Sign-Off:**
  1. Transition approved ADRs (`ADR-0002`–`ADR-0005`) from `Status: Proposed` -> `Status: Accepted` (with sign-off date), update `AGENTS.md` to **Phase 4 (Vertical-Slice Implementation & Walking Skeleton)**, and commit the verified Phase 3 baseline in Git.
  2. Begin **Phase 4 — Slice 0 (Walking Skeleton & R3 Guardrails)**: scaffold the Cargo + Flutter monorepo (`BOUNDED_CONTEXTS_AND_TIER_MAP.md` §3), wire `.agents/hooks.json` Tier-1 protection, bring up CI Stages 0–6 with `NEG-01`–`NEG-14` & 16-class R3.3 redaction fuzzing, and (once local Google Stitch MCP is connected) run **Stitch Priority Screen Batch 1**!
