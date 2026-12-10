# Phase Gate Checklist Template

> **Instructions:** `coordinator` instantiates this checklist at the end of every phase (`Phase 0` through `Phase 5`). A phase CANNOT advance if any mandatory gate check or veto-holder sign-off is `BLOCKED`.

---

## Gate Metadata
- **Phase Transition:** `Phase <N> -> Phase <N+1>`
- **Date (UTC):** `<YYYY-MM-DD>`
- **Coordinator:** `coordinator`
- **Baseline Commit / Snapshot:** `<commit SHA or Phase 0 docs snapshot>`

---

## 1. Entry & Deliverable Completeness Checks

| Check ID | Deliverable / Invariant | Target Artifact Path | Verified By | Status (`PASS/BLOCKED`) |
|---|---|---|---|---|
| `GC-01` | Scope invariant upheld (e.g., Phase 0–3 docs-only; Phase 0–2 stack-open) | Workspace scan | `doc-steward` / `code-reviewer` | |
| `GC-02` | All phase-required artifacts created & internally linked | `docs/...` | `doc-steward` | |
| `GC-03` | R3 prerequisites for this phase satisfied (`docs/AUTOMATED_BUGFIX_PREREQUISITES.md` §3) | Phase deliverables | `bugfix-triage` / `qa-strategist` | |
| `GC-04` | Antigravity rules & skill budgets compliant (`/doc-audit`) | `.agents/` | `doc-steward` | |

---

## 2. Mandatory Multi-Role Sign-Offs

| Role | Scope Verified | Artifact / Evidence Ref | Verdict (`PASS / PASS_WITH_CONDITIONS / BLOCKED`) |
|---|---|---|---|
| `architect` | System boundaries, ADRs, R3 seams | | |
| `design` | UX/IA, 6-state flows, WCAG, safety UX *(where applicable)* | | |
| `security-auditor` | Threat model, AuthN/AuthZ, UGC, PII/redaction, secrets | | |
| `qa-strategist` | Testability, mockability, deterministic test results | | |
| `code-reviewer` | Quality, contract compliance, `author != verifier` | | |
| `deploy-ops` | Operational SLAs, CI/CD, observability, rollback *(Phase 2+)* | | |
| `bugfix-triage` | R3 intake/repro/tier readiness *(Phase 3+)* | | |

---

## 3. Conditions, Open Risks & Accepted Waivers

| Item ID | Description | Severity | Owner | Target Resolution / ADR Waiver |
|---|---|---|---|---|
| `RISK-01` | | | | |

---

## 4. Final Gate Decision (Human-in-the-Loop)
- **Coordinator Recommendation:** `GO / HOLD / NO-GO`
- **Human Operator Sign-Off:** `<Approved / Rejected + Date>`
- **Next Phase Kickoff Action:** `<Exact command or playbook step>`
