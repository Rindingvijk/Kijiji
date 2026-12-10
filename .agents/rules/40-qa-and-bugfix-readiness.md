---
trigger: model_decision
description: Load when defining test strategies, auditing acceptance criteria, triaging defects, or reviewing R3 automated bug-fixing prerequisites.
---
# QA Strategy & Automated Bug-Fix Readiness (R3) Rules

1. **Foundation-Only Boundary in Phase 0:** Specify R3 contracts, schemas, invariants, and readiness checklists in `docs/`—do **not** implement bug-fix bots, CI YAML workflows, telemetry collectors, or patch scripts during planning phases.
2. **No Reproduction, No Fix (R3.2):** Every defect entering future automated or manual triage must carry a deterministic Reproduction Packet (`docs/qa/TEST_STRATEGY_AND_REPRO_SPEC.md`) linking `issue_id`, `commit_sha`, sanitized telemetry refs, seeded fixture state, and expected-vs-actual assertions.
3. **Testable Acceptance Criteria:** `qa-strategist` must reject ambiguous requirements during Phase 1–2 reviews; every requirement needs observable pass/fail outcomes and boundary/error-path coverage.
4. **Eligibility & Blast-Radius Triage (R3.1 / R3.4):** Classify defects strictly into Tier 1 (Auth/AuthZ/Crypto/Migrations/Rules — Human-only), Tier 2 (Core Domain — multi-agent + Human review), or Tier 3 (Isolated Leaf/UI/Docs). Exclude P0 outages, security vulnerabilities, and data-corruption bugs from autonomous remediation.
5. **Mandatory Verification Loop:** Future automated fixes must demonstrate failing-then-passing regression tests, zero flakiness across repeated runs, and independent `code-reviewer` + `security-auditor` + `qa-strategist` verification.
