# Phase 2 Exit Gate Checklist (`Phase 2 -> Pre-Phase-3 Feature Expansion & Phase 3 Stack Decision Gates`)

> **Governance Note:** Instantiated by `coordinator` from [`PHASE_GATE_CHECKLIST_TEMPLATE.md`](PHASE_GATE_CHECKLIST_TEMPLATE.md). All three independent verifiers (`security-auditor`, `qa-strategist`, `code-reviewer`) operated under strict `author != verifier` separation and achieved unanimous unconditional **`PASS`** after remediating `SEC-P2-001`–`005`, `QA-P2-01`–`03`, and `CR-P2-01`–`03`.

---

## Gate Metadata
- **Phase Transition:** `Phase 2 (Integrations & External Services Discovery) -> Pre-Phase-3 Feature Expansion Backlog -> Phase 3 (Architecture & Tech-Stack Decision Gates)`
- **Date (UTC):** `2026-12-10`
- **Coordinator:** `coordinator`
- **Baseline Commit:** `a31ef50` (`docs(phase-1): complete community discovery, Nostr/Buzz research, UX flows, threat model, QA & Phase 1 gate sign-off`)

---

## 1. Entry & Deliverable Completeness Checks

| Check ID | Deliverable / Invariant | Target Artifact Path | Verified By | Status |
|---|---|---|---|---|
| `GC-01` | Docs-only & Tech-Stack-Open policy upheld (zero app code, zero manifests, zero premature language/framework/DB/cloud/push/scan vendor lock-in) | Full workspace (`docs/` only modified) | `code-reviewer` (`docs/reviews/cr-phase2-gate.md`) | **`PASS`** |
| `GC-02` | All Phase 2 deliverables created, reconciled 1:1 (`INT-01`–`INT-09`, Decisions A1–A5, 53/53 relative links valid) | `docs/architecture/PHASE_2_INTEGRATION_CONTRACTS.md`, `docs/ops/PHASE_2_INTEGRATION_OPS_AND_SLAS.md`, `docs/qa/PHASE_2_MOCKABILITY_REVIEW.md`, updated `docs/design/PHASE_1_UX_AND_FLOWS.md` & `docs/planning/PHASE_1_DISCOVERY.md` | `code-reviewer` & `qa-strategist` | **`PASS`** |
| `GC-03` | Phase 2 R3 prerequisites satisfied (4 cross-cutting determinism ports, 11 domain ports, 9/9 zero-network offline mocks, `NEG-01`–`NEG-12`, 16-class R3.3 redaction fuzz suite & Halt-on-Leak breaker) | `docs/architecture/PHASE_2_INTEGRATION_CONTRACTS.md` §4, `docs/qa/PHASE_2_MOCKABILITY_REVIEW.md` | `qa-strategist` & `security-auditor` | **`PASS`** |
| `GC-04` | Antigravity rules, agents, and skill budgets compliant | `.agents/`, `AGENTS.md` (`2,754` B) | `doc-steward` & `code-reviewer` | **`PASS`** |

---

## 2. Mandatory Multi-Role Sign-Offs

| Role | Scope Verified | Artifact / Evidence Ref | Verdict |
|---|---|---|---|
| `architect` *(Author)* | Canonical `INT-01`–`INT-09` contracts, Zero-Shared-Key Multi-Steward Fan-Out (`SEC-P2-001`), double-ephemeral `NIP-59` `kind:13` + Class B-2 `uploader_pubkey: null` (`SEC-P2-002`), `shop_manager` client cross-check & Owner override (`SEC-P2-004`), 15 ports, `NEG-01`–`NEG-12` | [`docs/architecture/PHASE_2_INTEGRATION_CONTRACTS.md`](../architecture/PHASE_2_INTEGRATION_CONTRACTS.md) | **`PASS`** *(Author)* |
| `deploy-ops` *(Author)* | 3G/CGNAT-safe SLAs (`100/IP` WS cap), 7-point fail-closed startup preflight, Managed Relay-in-a-Box vs. BYOR parity, Immutable Backup Tombstone Ledger, 1-click Sovereign Exit Export, 12-class Secret Isolation Matrix, `INT-06` scanner-outage fail-safe quarantine | [`docs/ops/PHASE_2_INTEGRATION_OPS_AND_SLAS.md`](../ops/PHASE_2_INTEGRATION_OPS_AND_SLAS.md) | **`PASS`** *(Author)* |
| `design` *(Author)* | Decision A1 (`cashier_pos` + `shop_manager`), Decision A2 (Default-Offered Onboarding Backup + Hard Receive+Send Wallet-Activation Gate), Decision A3 (Hybrid Blossom B-1/B-2, zero video), Decision A4 (`Upstream lesson updated`), Decision A5 quotas, `7-Field Public Directory Card`, 8 canonical `INT-06` categories, `OQ-UX-05` closed (`0` open UX questions) | [`docs/design/PHASE_1_UX_AND_FLOWS.md`](../design/PHASE_1_UX_AND_FLOWS.md) | **`PASS`** *(Author)* |
| `brainstorm` *(Author)* | Policy A1–A5 & `OQ-001/002/003/004/006/007` synced cleanly into `PHASE_1_DISCOVERY.md` | [`docs/planning/PHASE_1_DISCOVERY.md`](PHASE_1_DISCOVERY.md) | **`PASS`** *(Author)* |
| `security-auditor` *(Independent Verifier — Veto Holder)* | Full re-verification confirming `SEC-P2-001`–`SEC-P2-005` resolved (`0` Critical/High/Medium/Low open; prior `BLOCKED` veto formally lifted) | [`docs/reviews/sec-phase2-gate.md`](../reviews/sec-phase2-gate.md) | **`PASS`** |
| `qa-strategist` *(Independent Verifier — Veto Holder)* | Full closure verification of `QA-P1-01`–`04`, `QA-P2-01`–`03`, 9/9 zero-network mocks, `NEG-08` & `NEG-12` security tests, R3.2/R3.5 readiness | [`docs/qa/PHASE_2_MOCKABILITY_REVIEW.md`](../qa/PHASE_2_MOCKABILITY_REVIEW.md) | **`PASS`** |
| `code-reviewer` *(Independent Verifier)* | Full re-verification confirming `CR-P2-01`–`03` resolved, 100% docs-only & tech-stack-open, verbatim `INT-01`–`INT-09` & constants alignment, zero broken links | [`docs/reviews/cr-phase2-gate.md`](../reviews/cr-phase2-gate.md) | **`PASS`** |

---

## 3. Phase 3 Carry-Forward Evaluation Criteria (Non-Blocking for Phase 2)

Zero Phase 2 blockers or open findings remain. The following architectural/stack evaluation criteria carry forward cleanly into **Phase 3 (`PHASE_3_STACK_EVALUATION_MATRIX.md` & ADRs)**:

| Item ID | Description | Owner | Target Gate |
|---|---|---|---|
| `P3-CARRY-01` | **`OQ-008` / `COND-SEC-P1-03`:** Hardware-backed OS keystore baseline vs. Web/Desktop client key custody (pure browser `IndexedDB` remains `BLOCKED` for significant funds unless paired with external OS/hardware signer or Human-signed Risk-Acceptance ADR). | `architect` + `security-auditor` + Human | Phase 3 Stack ADR |
| `P3-CARRY-02` | **`OQ-009` / `SEC-P1-007`:** Spark L2 SDK, encrypted recovery-bundle durability, L1 dust-exit ratios, Operator diversity/auditability, and offline LNURL-pay/POS rail scoring. | `architect` + `security-auditor` + `deploy-ops` | Phase 3 Wallet ADR |
| `P3-CARRY-03` | **`OQ-005` / `ARCH-Q5` / `INT-06`:** Android-first Blind Push transport scoring (Android OS push vs. UnifiedPush), lightweight fail-closed Community Relay candidates, async CSAM/malware scanning provider zero-retention guarantees, PDF sanitizer isolation, and double-ephemeral `NIP-59` library support. | `architect` + `deploy-ops` + `security-auditor` + `qa-strategist` | Phase 3 Infra/Relay ADRs |
| `P3-CARRY-04` *(Pre-Phase-3 Product Step)* | **Feature Expansion & Roadmap Session (Human Operator Requested):** Inventory all additional community/product features beyond the MVP core BEFORE locking Phase 3 tech-stack ADRs so chosen technologies never block future Release 1.1 / 1.2 / 2.0 slices. | **Human Operator** + `brainstorm` + `architect` | Pre-Phase-3 (Immediate Next Step) |
| `P3-CARRY-05` *(Advisory Parallel Ops)* | **`OQ-010` / `SEC-P1-011`:** Urgent independent lockdown of currently live legacy `Bitcoin Babies Dashboard` (`firestore.rules` + key rotation; zero legacy keys migrated). | **Human Operator** | Independent Parallel Ops |

---

## 4. Final Gate Decision (Human-in-the-Loop)
- **Coordinator Recommendation:** **`GO` (Unanimous `PASS` across `security-auditor`, `qa-strategist`, and `code-reviewer` — Recommend Phase 2 Sign-Off, followed immediately by the Pre-Phase-3 Feature Expansion & Roadmap Session before locking Phase 3 Tech-Stack ADRs)**
- **Human Operator Sign-Off:** `Approved by Ramon Korpel — 2026-12-10 (Phase 2 Signed Off -> Pre-Phase-3 Feature Expansion Session Opened)`
- **Next Kickoff Actions Upon Sign-Off:**
  1. Commit the verified Phase 2 baseline in Git (`docs(phase-2): complete vendor-neutral integration contracts, ops SLAs, mockability & unanimous Phase 2 gate`).
  2. Run the **Pre-Phase-3 Feature Expansion & Roadmap Session** (`/brainstorm-session` + `/grill-me`) with Ramon to map all additional community features into MVP vs. Release 1.1 / 1.2 / 2.0 and check for any stack-impacting requirements.
  3. Open **Phase 3: Architecture & Tech-Stack Decision Gates** ([`PHASE_3_STACK_EVALUATION_MATRIX.md`](PHASE_3_STACK_EVALUATION_MATRIX.md) & formal ADRs).
