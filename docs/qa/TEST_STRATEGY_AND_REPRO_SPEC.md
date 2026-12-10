# QA Test Strategy & Deterministic Reproduction Packet Spec

> **Stack-Neutral Baseline:** Owned by `qa-strategist` and `bugfix-triage`. Establishes verification standards across Phases 1–5 and specifies the R3 Reproduction Packet contract (`R3.1` / `R3.2`) without selecting a test runner prior to Phase 3.

---

## 1. Stack-Agnostic Test Pyramid & Coverage Strategy

| Layer | Scope & Purpose | Determinism Requirement (R3.2) | Target Phase |
|---|---|---|---|
| **Unit / Domain Logic** | Pure domain invariants, permissions, validation, error taxonomy, state transitions | Injected clocks/randomness/IDs; zero network/disk; millisecond execution | Phase 4+ |
| **Contract & Integration** | API schemas, DB boundary adapters, event payloads, Phase 2 integration mocks | Seeded ephemeral fixtures + offline deterministic mocks simulating failure/rate-limit modes | Phase 4+ |
| **End-to-End (E2E) Critical Journeys** | Onboarding, posting, moderation/reporting, RBAC denial, accessibility smoke checks | Isolated seeded test environment; zero shared state between specs | Phase 4–5 |
| **Security & Hygiene Checks** | Static typecheck, lint, SAST, dependency/secret scan, PII redaction verification | Single-command deterministic CI execution; zero flaky waivers | Phase 4–5 |

---

## 2. Phase 1–3 Testability Gate Rules
Before any code is written, `qa-strategist` audits Phase 1–2 requirements and Phase 3 ADRs to confirm:
1. Every functional requirement has **observable, binary pass/fail acceptance criteria** (boundary inputs and error states included).
2. Every external integration (`INT-XX`) specifies a **local offline mock** capable of deterministic fault injection.
3. Every Design flow specifies the 6 UI states (`default`, `loading`, `empty`, `error`, `permission-denied`, `rate-limited`).

---

## 3. Deterministic Reproduction Packet Schema (R3.1 & R3.2)
Every defect entering `bugfix-triage` (`/bugfix-triage-prep`) MUST populate this normalized packet before remediation begins (**"No reproduction test, no fix"**):

```text
Reproduction Packet
├── issue_id: "<BUG-XXXX>"
├── severity: "P0 | P1 | P2 | P3"
├── blast_radius_tier: "Tier 1 | Tier 2 | Tier 3"
├── auto_fix_eligibility: "ELIGIBLE | HITL_REQUIRED (<exclusion_reason>)"
├── module_boundary: "<bounded_context_or_module_id>"
├── build_commit_sha: "<git_sha>"
├── telemetry_refs:
│   ├── trace_id: "<correlation_id>"
│   ├── error_code: "<TYPED_ERROR_CODE>"
│   └── sanitized_excerpt: "<PII-redacted log/stack excerpt>"
├── seeded_fixture_state: "<minimal deterministic seed data / user role>"
├── reproduction_steps:
│   1. "<exact action / input>"
│   2. "<expected contract behavior>"
│   3. "<observed failing behavior>"
└── linked_regression_test_id: "<assigned when test is authored>"
```

---

## 4. Verification Independence & Flakiness Policy
- **Failing-Then-Passing Proof:** Every bug fix must show the linked regression test failing against the pre-fix commit and passing against the fix commit.
- **Anti-Flakiness Gate:** Newly added regression tests must pass repeated consecutive runs in CI without timing hacks or external network calls; flaky tests are immediately `BLOCKED` and escalated.
- **`author != verifier`:** `qa-strategist` and `code-reviewer` independently verify test evidence before `coordinator` advances any build or release gate.
