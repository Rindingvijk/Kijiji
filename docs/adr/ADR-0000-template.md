# ADR-0000: Title in Short Noun Phrase

- **Status:** `Proposed` *(Allowed: `Proposed`, `Accepted`, `Deferred`, `Superseded by ADR-YYYY`, `Deprecated`)*
- **Date:** `<YYYY-MM-DD>`
- **Authors:** `architect` *(plus co-authors)*
- **Reviewers:** `security-auditor`, `qa-strategist`, `deploy-ops`, `code-reviewer` *(and `design` if UX-facing)*
- **Phase:** `<Phase 0–5>`

---

## 1. Context
Describe the architectural problem, domain forces, constraints, and why a decision is needed now (or why it must remain `Deferred` prior to Phase 3).

## 2. Decision Drivers
- Functional & community-domain requirements (`FR-XXX`)
- Non-functional requirements (scale, latency, accessibility, privacy/GDPR)
- Security & trust/safety invariants (`docs/security/SECURITY_BASELINES.md`)
- **R3 Automated Bug-Fixing Readiness:** static contracts, mockability, `trace_id` observability, Blast-Radius Tier 1–3 compatibility

## 3. Options Considered
List at least 2–3 concrete options neutrally.
- **Option 1 — `<Name>`:** Summary, pros, cons.
- **Option 2 — `<Name>`:** Summary, pros, cons.
- **Option 3 — `<Name>`:** Summary, pros, cons.

## 4. Decision
State the chosen option clearly (or state why it is `Deferred` to Phase 3).

## 5. Consequences
- **Positive:**
- **Negative / Trade-Offs:**
- **Follow-Up Actions:**

## 6. Security, Privacy & Operational Impact
- AuthN/AuthZ, PII/redaction, and community abuse impacts (`security-auditor` check).
- Deployment, rollback, and SLO/observability impacts (`deploy-ops` check).
- Blast-Radius Tier impact (`Tier 1`, `Tier 2`, or `Tier 3` per R3.4).

## 7. Verification Criteria
Objective criteria `qa-strategist` and `code-reviewer` can check to prove this decision is implemented and preserved correctly.
