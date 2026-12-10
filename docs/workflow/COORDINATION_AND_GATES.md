# Coordination Protocols, Handoffs & Phase Gates

This document defines the operational mechanics for routing work, running parallel vs. sequential Antigravity workflows, enforcing artifact handoffs, managing ADRs, resolving conflicts, and checking Human-in-the-Loop (HITL) gates.

---

## 1. Intake & Triage Routing Protocol

Every new task, feature request, defect, or phase transition enters through **`coordinator`** (`/orchestrate`):

1. **Phase Guard Check:** Confirm the current project phase (`Phase 0`–`Phase 5`). Reject any attempt to introduce application code before Phase 4 or lock in a tech stack before Phase 3.
2. **Work-Type Classification:**
   - `Discovery` -> Primary: `brainstorm` • Framing Reviewers: `architect`, `design`, `security-auditor`, `qa-strategist`
   - `Integrations` -> Primary: `architect` + `brainstorm` • Reviewers: `security-auditor`, `qa-strategist`, `deploy-ops`
   - `Architecture / ADR` -> Primary: `architect` • Reviewers: `security-auditor`, `qa-strategist`, `deploy-ops`, `design` (if UX-facing)
   - `UX / Design` -> Primary: `design` • Reviewers: `architect`, `security-auditor`, `qa-strategist`
   - `Security Audit` -> Primary: `security-auditor` • Consumer: `coordinator`, `architect`
   - `QA / Testability` -> Primary: `qa-strategist` • Consumer: `coordinator`, author
   - `Bug Triage (R3)` -> Primary: `bugfix-triage` • Escalation: `security-auditor` (if security/PII), `architect` (if boundary)
   - `Code / Artifact Review` -> Primary: `code-reviewer` • Consumer: `coordinator`, author
   - `Release / Deploy Ops` -> Primary: `deploy-ops` • Prerequisites: `code-reviewer`, `qa-strategist`, `security-auditor` -> **Human**
   - `Doc Governance` -> Primary: `doc-steward` • Consumer: `coordinator`
3. **Workspace Isolation Assignment (Antigravity Modes):**
   - **`workspace: "inherit"` (Read-Only Verifiers):** Mandatory for `security-auditor`, `code-reviewer`, and read-only audits (`doc-audit` inspect passes).
   - **Disjoint Paths or `workspace: "share"` / `"branch"` (Concurrent Writers, Phase 1+):** Mandatory whenever two or more agents write artifacts or code concurrently. Requires `git init` and a committed baseline first.

---

## 2. Parallel vs. Sequential Execution Patterns

### Parallel Fan-Out (`run_workflow` `parallel` or `swarm`)
Use parallel execution **only** when tasks have zero shared write files or are strictly read-only:
- **Discovery Framing Fan-Out:** `design` (writes `docs/design/`), `security-auditor` (read-only threat framing), and `qa-strategist` (writes `docs/qa/` testability notes) review a completed `brainstorm` brief simultaneously.
- **Verification Gate Fan-Out (Phase 3–5):** `code-reviewer`, `security-auditor`, and `qa-strategist` verify a completed ADR or future PR in parallel using `workspace: "inherit"`. *"A verifier reports and the author fixes; verifiers never edit author files."*

### Sequential Pipeline (`run_workflow` `pipeline` or Gated Stages)
Use sequential execution whenever downstream work depends on upstream decisions:
```text
Intake (coordinator)
  -> Discovery (brainstorm)
  -> Parallel Framing Review (architect + design + security-auditor + qa-strategist)
  -> Architecture & Contracts (architect)
  -> Gate Verification (code-reviewer + security-auditor + qa-strategist + deploy-ops)
  -> Human-in-the-Loop Gate Sign-Off (when required)
```

---

## 3. Structured Artifact Handoff Contract

Ephemeral chat summaries are never sufficient for phase or role transitions. Every agent completing a dispatched task MUST emit a structured Artifact Handoff containing all five fields:

1. **Scope & Target Artifact Paths:** Exact files read, created, or modified (or `"Read-only audit"`).
2. **Direct Observations & Evidence:** Verbatim `file:line` citations, ADR references, or command outputs observed directly.
3. **Decisions Made & Rationale:** Choices settled within the role's authority and open alternatives deferred.
4. **Open Questions, Risks & Assumptions:** Explicit caveats, unverified edges, and named owner for follow-up.
5. **Exit Gate Status & Next Role:**
   - `PASS` — Ready for next workflow stage.
   - `PASS_WITH_CONDITIONS` — Non-blocking items logged with owners and target gate.
   - `BLOCKED` — Veto active; lists exact blocking criteria and required remediation owner.

---

## 4. Architecture Decision Record (ADR) Lifecycle

All structural, boundary, integration, security-exception, and Phase 3 tech-stack decisions live in `docs/adr/`:

1. **Creation:** `architect` authors `docs/adr/ADR-XXXX-short-kebab-title.md` from `docs/adr/ADR-0000-template.md` (`Status: Proposed`).
2. **Pre-Phase 3 Stack Rule:** Any candidate technology ADR drafted before Phase 3 MUST remain `Status: Deferred` and compare options neutrally.
3. **Cross-Role Review:** `coordinator` dispatches `security-auditor`, `qa-strategist`, `deploy-ops`, and (if UI-facing) `design` to audit the ADR.
4. **Acceptance:** Foundational topology, Phase 3 stack selections, and security risk waivers transition to `Accepted` **only** after all mandatory reviewers pass and the **Human Operator** signs off.
5. **Superseding:** Never silently rewrite an `Accepted` ADR; create a new ADR that explicitly marks the prior record `Superseded by ADR-YYYY`.

---

## 5. Three-Level Conflict Resolution & Escalation Ladder

| Level | Trigger | Mechanism | Resolution Rule |
|---|---|---|---|
| **Level 1: Peer Evidence Exchange** | Technical disagreement between two specialists (e.g., `design` vs. `architect`, or author vs. `code-reviewer`) | Both roles record claims, `file:line` citations, and constraint references in the review/handoff record. | Resolved directly if objective evidence satisfies `.agents/rules/` and accepted ADRs. |
| **Level 2: Coordinator Mediation** | Unresolved Level 1 impasse or cross-boundary scope overlap | `coordinator` evaluates options against Phase Gate scope, `ROLE_MATRIX.md`, and accepted ADRs. | `coordinator` issues a binding routing/scope ruling **unless** it conflicts with a specialist veto. |
| **Level 3: Veto / Human Escalation** | Active specialist veto (`security-auditor`, `qa-strategist`, `code-reviewer`, etc.), UX-vs-Security trade-off, stack lock-in, or retry exhaustion | `coordinator` compiles a **Bounded Escalation Brief** with 2–3 concrete options, trade-offs, veto citations, and a Coordinator recommendation. | **Human Operator** decides and records an ADR or gate override. Agents never bypass Level 3 silently. |

---

## 6. Human-in-the-Loop (HITL) Checkpoints

The following actions **always** require explicit Human approval before proceeding:
1. **Phase Gate Transitions (Phase 0 -> 1 -> 2 -> 3 -> 4 -> 5).**
2. **Phase 3 Tech-Stack & Vendor Lock-In ADRs** (moving from stack-open to concrete choices).
3. **Security Risk Acceptance** (waiving any `High` or `Critical` `security-auditor` finding).
4. **Tier-1 Protected Changes & R3 Escalations** (Auth/AuthZ/Crypto/Migrations, `.agents/rules/`, P0 incidents, or exhausted auto-fix retry budgets).
5. **Production Deployments & Destructive Data Operations.**
