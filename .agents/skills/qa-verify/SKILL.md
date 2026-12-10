---
name: qa-verify
description: Audits requirements for testability, reviews deterministic test and repro-harness plans, and executes independent QA verification gates. Use during Phase 1-3 testability reviews and Phase 4-5 verification gates.
---
# QA Verification & Testability Gate

Standard operating procedure for `qa-strategist` to enforce testability, determinism, and independent verification across Phases 1–5.

## Required Inputs
- Requirements/design specs (`docs/planning/`, `docs/design/`), Integration contracts, ADRs, or future build/bug-fix PRs.
- `docs/qa/TEST_STRATEGY_AND_REPRO_SPEC.md` and `docs/AUTOMATED_BUGFIX_PREREQUISITES.md` (Pillars R3.2 & R3.5).

## Step-by-Step Procedure
1. **Audit Requirement Testability (Phases 1–2):**
   - Verify every functional requirement, NFR, and design flow has unambiguous, observable pass/fail acceptance criteria, boundary cases, and error-path behaviors. Reject vague terms ("fast", "user-friendly", "secure") lacking measurable thresholds.
2. **Audit Mockability & Determinism (Phases 2–3):**
   - Confirm every external integration contract defines a local mock/sandbox strategy and deterministic failure simulation.
   - Confirm architectural ADRs preserve dependency injection for clocks, randomness, and external I/O (R3.2).
3. **Execute Verification Gates (Phase 4–5):**
   - Run the single-command deterministic test/lint/typecheck suite (once implemented in Phase 4+).
   - For bug fixes, verify the regression test fails before the fix and passes after, across repeated runs (flakiness check).
4. **Issue QA Gate Verdict:**
   - Return `PASS`, `PASS_WITH_CONDITIONS`, or `BLOCKED` citing exact acceptance criteria, executed commands, and pass/fail counts.

## Outputs & Gate Criteria
- Testability audit notes (Phases 1–3) or QA Verification Report (Phases 4–5) handed to `coordinator`.
- **Gate Check:** 100% of in-scope requirements have testable acceptance criteria; zero unverified or flaky test passes accepted.
