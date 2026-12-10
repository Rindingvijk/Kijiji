---
name: architecture-adr
description: Authors, reviews, and manages Architecture Decision Records, bounded contexts, vendor-neutral integration contracts, and Phase 3 stack evaluation matrices. Use when defining system boundaries, evaluating tech stacks in Phase 3, or modifying docs/adr/ and docs/architecture/.
---
# Architecture & ADR Workflow

Standard operating procedure for `architect` to structure system boundaries, write ADRs, and preserve R3 architectural seams across Phases 0–5.

## Required Inputs
- Validated requirements/integrations (`docs/planning/`), `docs/adr/ADR-0000-template.md`, and `docs/AUTOMATED_BUGFIX_PREREQUISITES.md`.
- Active phase check (`Phase 0–2` requires `Deferred` status for stack choices; `Phase 3` enables `PHASE_3_STACK_EVALUATION_MATRIX.md`).

## Step-by-Step Procedure
1. **Enforce Phase & Stack-Openness Rules:**
   - In Phases 0–2, express boundaries and integrations as capability contracts (consistency, latency, idempotency, failure mode, PII class, mockability) and mark any stack-specific ADR `Deferred`.
   - In Phase 3, score candidate stacks transparently via `docs/planning/PHASE_3_STACK_EVALUATION_MATRIX.md` (explicitly weighting R3 readiness).
2. **Assign Sequential ADR Number & Draft Structure:**
   - Copy `docs/adr/ADR-0000-template.md` to `docs/adr/ADR-XXXX-short-kebab-title.md`.
   - Populate `Context`, `Decision Drivers` (including NFRs & R3 compatibility), `Options Considered` (minimum 2–3), `Decision`, `Consequences`, `Security & Ops Impact`, and `Verification Criteria`.
3. **Verify Mandatory R3 Architectural Seams:**
   - Confirm the design preserves acyclic module boundaries, Blast-Radius Tier 1–3 separation, mockable external/clock/randomness boundaries, typed error codes, and `trace_id` propagation.
4. **Route for Multi-Role Review:**
   - Hand off `Proposed` ADR to `coordinator` for parallel review by `security-auditor`, `qa-strategist`, `deploy-ops`, and `design` (if UX-impacting).
5. **Finalize Status & Escalate Stack/Boundary Sign-Off:**
   - Record reviewer verdicts. Escalate `Accepted` status transitions for foundational topology or Phase 3 stack ADRs to the Human Operator.

## Outputs & Gate Criteria
- Validated ADR (`docs/adr/ADR-XXXX-*.md`) or boundary contract specification.
- **Gate Check:** Minimum 2 options evaluated, R3 seams explicitly verified, `security-auditor` and `qa-strategist` reviews logged, and zero premature stack lock-in before Phase 3.
