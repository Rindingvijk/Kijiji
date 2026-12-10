# Phase 3 Stack Evaluation Matrix (Open-Stack Decision Rubric)

> **Instructions:** Populate this matrix **only in Phase 3** after Phase 1 (Requirements) and Phase 2 (Integrations) Gates have passed. Candidate options (`Option A`, `Option B`, `Option C`) remain **completely open** during Phases 0–2. Final stack decisions MUST be recorded as `Proposed` ADRs in `docs/adr/` and signed off by the Human Operator.

---

## 1. Decision Layer Categories
Evaluate candidate options separately per architectural layer (or cohesive stack bundle) so trade-offs remain transparent:
1. Application Topology (Modular monolith vs. service split)
2. Backend Language, Runtime & Schema Validation Layer
3. Frontend / Client Surface & Accessibility Support
4. Primary Persistence, Search & Migration Tooling
5. AuthN / Session / Media & Notification Integration Adapters
6. Hosting, CI/CD & Observability Pipeline

---

## 2. Weighted Evaluation Criteria (Explicitly Weighting R3 Readiness)

| Criterion Category | Suggested Weight | What Reviewers Score (1 = Poor, 5 = Strong) | Primary Reviewer |
|---|---|---|---|
| **1. Phase 1–2 Fit (Functional & Scale NFRs)** | 20% | Meets community latency, concurrency, real-time, and search needs without over-engineering. | `architect` |
| **2. Security & Community Safety Posture** | 20% | Strong AuthN/AuthZ primitives, UGC sanitization defaults, CSRF/XSS defenses, dependency audit maturity, PII redaction hooks. | `security-auditor` |
| **3. R3: Static Typing & Contract Enforcement** | 15% | Strict compile-time/static type checking, schema-first API/DB contracts, acyclic module boundary enforcement. | `architect` / `code-reviewer` |
| **4. R3: Deterministic Testing & Fast Local Harness** | 15% | Single-command unit/integration/E2E runner, seeded ephemeral fixtures, zero-network mocking, fast targeted runs. | `qa-strategist` / `bugfix-triage` |
| **5. R3: Observability & Reversible Migrations** | 10% | Native `trace_id` propagation, structured JSON logs, typed error propagation, safe forward/backward schema migrations. | `deploy-ops` / `bugfix-triage` |
| **6. UX, Accessibility & Developer Ergonomics** | 10% | WCAG-compliant primitive support, predictable state handling, clear conventions for agent & human contributors. | `design` / `code-reviewer` |
| **7. Operational Simplicity, Cost & Exit Portability** | 10% | Low ops overhead, predictable cost curve, clean adapter boundaries avoiding vendor lock-in. | `deploy-ops` |

---

## 3. Candidate Comparison Sheet (Template)

**Layer Under Evaluation:** `<e.g., Backend Runtime & Persistence>`

| Criterion (Weight) | Option A (`<TBD in Phase 3>`) | Option B (`<TBD in Phase 3>`) | Option C (`<TBD in Phase 3>`) | Evidence / Risks |
|---|---|---|---|---|
| Phase 1–2 Fit (20%) | | | | |
| Security & Safety (20%) | | | | |
| R3 Static Typing & Boundaries (15%) | | | | |
| R3 Deterministic Test Harness (15%) | | | | |
| R3 Observability & Migrations (10%) | | | | |
| UX / Accessibility / Ergonomics (10%) | | | | |
| Ops Simplicity & Portability (10%) | | | | |
| **Weighted Total (100%)** | | | | |

---

## 4. Mandatory Disqualifiers (Automatic `BLOCKED`)
Reject any candidate option that:
- Lacks deterministic local test execution without live external cloud dependencies (violates R3.2).
- Cannot enforce automated schema/type checks in CI before merge (violates R3.5).
- Requires storing unredacted member PII in third-party telemetry without a redaction boundary (violates R3.3).
- Prevents single-action rollback or reversible schema migrations (violates R3.6).

---

## 5. Phase 3 Gate Sign-Off
- **Target ADR:** `docs/adr/ADR-XXXX-<stack-decision>.md`
- **`architect` Recommendation:** `Option <X>`
- **`security-auditor` Verdict:** `PASS / BLOCKED`
- **`qa-strategist` Verdict:** `PASS / BLOCKED`
- **`deploy-ops` Verdict:** `PASS / BLOCKED`
- **`code-reviewer` Verdict:** `PASS / BLOCKED`
- **Human Operator Decision:** `APPROVED / REVISED`
