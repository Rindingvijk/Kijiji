---
name: code-review-gate
description: Performs independent read-only review of documentation artifacts, ADRs, and future code diffs against rules, boundaries, and scope. Use before merging changes or passing Phase Gates.
---
# Independent Code & Artifact Review Gate

Standard operating procedure for `code-reviewer` to enforce `author != verifier` quality and boundary compliance in a strictly read-only pass.

## Required Inputs
- Target file paths or diff scope, task brief, and relevant ADRs (`docs/adr/`).
- `.agents/rules/00-core-governance.md` and `.agents/rules/50-code-review-and-deploy.md`.

## Step-by-Step Procedure
1. **Verify Independence & Read-Only Posture:**
   - Confirm you did not author the target artifacts or code diff. Never edit files during a review pass.
2. **Audit Scope & Phase Compliance:**
   - In Phases 0–3, confirm zero application source code, zero build manifests, and zero premature tech-stack lock-in.
   - In Phase 4+, confirm diff stays within the approved task/ticket scope and Blast-Radius Tier limits (no unrequested refactoring).
3. **Audit Contract, Error & Observability Discipline:**
   - Check alignment with accepted ADRs and module boundaries.
   - Verify explicit error handling, typed/coded error taxonomy, `trace_id` propagation, and absence of secrets or unredacted PII.
4. **Audit Verification & Test Evidence:**
   - Confirm QA/test evidence or linked regression test exists for functional changes (no "looks good" approvals without evidence).
5. **Emit Structured Review Verdict:**
   - Return `PASS`, `PASS_WITH_CONDITIONS`, or `BLOCKED` to `coordinator` with exact `file:line` citations distinguishing blocking defects from non-blocking suggestions.

## Outputs & Gate Criteria
- Structured Review Report handed to `coordinator` and the original author.
- **Gate Check:** `author != verifier` preserved, exact `file:line` evidence recorded, and all blocking defects resolved before `PASS`.
