# Foundational Plan of Approach (R2)

This document defines the structured, gated roadmap for moving `Project_Communty_App` from **Phase 0 (Workflow & Governance Foundation)** into community requirements discovery, vendor-neutral integration design, open-stack architecture decisions, vertical-slice implementation, and production operations—while embedding **R3 (Automated Bug-Fixing Prerequisites)** at every stage.

---

## 1. Tech-Stack-Openness Policy (Non-Negotiable in Phases 0–2)

During **Phase 0**, **Phase 1**, and **Phase 2**, `Project_Communty_App` MUST NOT commit to or assume:
- Programming languages or runtimes
- Frontend, backend, or mobile frameworks
- Databases, ORMs, caches, or message brokers
- Cloud hosting providers, CI/CD vendors, or third-party SaaS SDKs

All specifications prior to **Phase 3** MUST describe capabilities structurally (e.g., *"strongly typed contract boundary"*, *"hermetic mockable test runner"*, *"idempotent async delivery"*, *"migration-versioned persistence"*). Candidate technologies may appear only in **Phase 3** as scored options inside [`docs/planning/PHASE_3_STACK_EVALUATION_MATRIX.md`](planning/PHASE_3_STACK_EVALUATION_MATRIX.md) and formal ADRs.

---

## 2. Gated Lifecycle Roadmap (Phase 0 -> Phase 5)

| Phase | Purpose | Core Deliverables | Lead & Gate Roles | Exit Gate Criteria |
|---|---|---|---|---|
| **Phase 0: Workflow & Governance Foundation** *(Current)* | Establish Antigravity multi-agent rules, custom agents, slash skills, R2 roadmap/templates, and R3 prerequisite specs | `AGENTS.md`, `GEMINI.md`, `.agents/rules/`, `.agents/agents/`, `.agents/skills/`, `docs/workflow/`, `docs/FOUNDATIONAL_PLAN.md`, `docs/AUTOMATED_BUGFIX_PREREQUISITES.md`, templates & baselines | **Lead:** `coordinator` + `doc-steward`<br>**Reviewers:** `code-reviewer`, `security-auditor`, `qa-strategist`, `architect` -> **Human** | 100% docs-only `.md`; zero app code; stack open; rule budgets < 24 KB; all 4 rubric checks `PASS`. |
| **Phase 1: Requirements & Community-Domain Discovery** | Define product scope, community domain model, user journeys, trust & safety posture, and NFRs without choosing tech | Populated Phase 1 Discovery doc (`docs/planning/PHASE_1_DISCOVERY_TEMPLATE.md` instance), UX/safety flows (`docs/design/`), Community Threat Model (`docs/security/`), NFR & testability baseline | **Lead:** `brainstorm` + `design`<br>**Gate:** `architect`, `security-auditor` (veto), `qa-strategist` (veto), `coordinator` -> **Human** | MVP vs. deferred scope locked; every requirement has testable acceptance criteria; threat model covers AuthN/AuthZ, UGC, moderation, spam, PII/GDPR. |
| **Phase 2: Integrations & External Services Discovery** | Inventory external capabilities and specify vendor-neutral integration contracts before selecting SDKs or SaaS vendors | Populated Phase 2 Integration Matrix (`docs/planning/PHASE_2_INTEGRATIONS_TEMPLATE.md` instance), PII Data-Flow Matrix, failure/fallback modes, local mockability specs | **Lead:** `architect` + `brainstorm`<br>**Gate:** `security-auditor` (veto), `qa-strategist` (veto), `deploy-ops`, `design` -> **Human** | Every external boundary has SLAs, idempotency, rate limits, failure degradation, PII classification, and deterministic local mock strategy. |
| **Phase 3: Architecture & Tech-Stack Decision Gates** | Evaluate candidate topologies and lock in technology choices transparently via ADRs weighted for NFRs and R3 readiness | Completed `PHASE_3_STACK_EVALUATION_MATRIX.md`, `Accepted` ADRs (`docs/adr/ADR-XXXX-*.md`), Bounded Context & Blast-Radius Tier 1–3 Map (`docs/architecture/`) | **Lead:** `architect`<br>**Gate:** `security-auditor`, `qa-strategist`, `deploy-ops`, `code-reviewer`, `design` -> **Human ADR Sign-Off** | Foundational topology & stack ADRs reach `Accepted`; Blast-Radius Tiers 1–3 mapped; R3 harness/typing/observability fit verified. |
| **Phase 4: Vertical-Slice Implementation & Walking Skeleton** | Stand up repo scaffolding, CI/CD gates, telemetry, deterministic test harness, and first end-to-end vertical slices | Walking skeleton (`src/`, `tests/`), CI gates (lint/type/test/SAST), structured logging + PII redaction, `.agents/hooks.json`, R3 synthetic dry-run | **Lead:** `coordinator` + `implementer` + `deploy-ops`<br>**Gate:** `code-reviewer`, `qa-strategist`, `security-auditor` (all veto) -> **Human** | Walking skeleton green in CI; `trace_id` + PII redaction verified; R3 dry-run proves repro->fix->test->review loop. |
| **Phase 5: Deployment & Operations Readiness** | Harden staging/production promotion, monitoring, DR/backups, canary/rollback, and controlled R3 activation | Environment promotion runbook, SLO dashboards/alerts, canary & single-action rollback drill, Go-Live Gate, staged R3 Tier-3 triage activation | **Lead:** `deploy-ops`<br>**Gate:** `security-auditor`, `qa-strategist`, `architect`, `coordinator` -> **Human Prod Approval** | Staging soak & E2E pass; rollback drill verified; zero Critical/High security findings; Human approves production launch. |

---

## 3. Cross-Phase R1 & R3 Integration Map

R3 (Automated Bug Fixing) is woven into Phases 1–5 rather than bolted on afterward:

| Phase | R1 Roles Driving Work | R3 Prerequisite Embedded |
|---|---|---|
| **Phase 0** | All 10 governance/specialist roles | Full 8-pillar R3 specification (`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`) + `bugfix-triage` role + `/bugfix-triage-prep` skill + `.agents/hooks.json` blueprint. |
| **Phase 1** | `brainstorm`, `design`, `security-auditor`, `qa-strategist` | NFRs mandate structured error taxonomy, `trace_id` observability, and PII redaction rules; UX states (`loading/empty/error/permission-denied/rate-limited`) become testable assertions. |
| **Phase 2** | `architect`, `security-auditor`, `qa-strategist`, `deploy-ops` | Every integration contract mandates deterministic local mocks/sandboxes and idempotent retry semantics so future bug-fix tests never call live vendors. |
| **Phase 3** | `architect`, `qa-strategist`, `security-auditor`, `deploy-ops` | `PHASE_3_STACK_EVALUATION_MATRIX.md` explicitly scores static type checking, deterministic test runners, acyclic module enforcement, and migration safety. |
| **Phase 4** | `implementer`, `qa-strategist`, `code-reviewer`, `security-auditor`, `bugfix-triage` | Walking skeleton activates CI gates, `PreToolUse`/`Stop` hooks (`.agents/hooks.json`), Blast-Radius Tier path locks, and runs a synthetic R3 Reproduction Packet dry-run. |
| **Phase 5** | `deploy-ops`, `bugfix-triage`, `security-auditor` | Canary/rollback triggers, sanitized telemetry pipelines, and strict Tier-3-only HITL-gated auto-fix eligibility go live only after readiness checklist passes. |

---

## 4. Phase 1 Kickoff Playbook (Immediate Next Steps)

When the Human Operator accepts **Phase 0** and is ready to begin **Phase 1**:

1. **Initialize Version Control (`git init`):**
   Run `git init` inside `b:\Vibecode_Projects\Project_Communty_App` and commit the Phase 0 documentation baseline. This enables Antigravity repository-root traversal and `workspace: "branch"` / `"share"` isolation for multi-agent runs.
2. **Start Discovery Session (`/orchestrate` + `/brainstorm-session`):**
   Invoke `coordinator` via `/orchestrate` to launch Phase 1 using [`docs/planning/PHASE_1_DISCOVERY_TEMPLATE.md`](planning/PHASE_1_DISCOVERY_TEMPLATE.md) as the working artifact.
3. **Run Parallel Framing Reviews:**
   Once `brainstorm` completes the initial community scope, `coordinator` fans out to:
   - `design` (`/design-critique`) for user journeys, 6-state flows, accessibility, and safety UX (`docs/design/`).
   - `security-auditor` (`/security-review`) for the Phase 1 Community Threat Model (`docs/security/SECURITY_BASELINES.md`).
   - `qa-strategist` (`/qa-verify`) to verify every requirement has measurable acceptance criteria.
   - `architect` (`/architecture-adr`) to draft stack-neutral domain boundaries.
4. **Pass Phase 1 Gate:**
   Complete an instance of [`docs/planning/PHASE_GATE_CHECKLIST_TEMPLATE.md`](planning/PHASE_GATE_CHECKLIST_TEMPLATE.md), resolve any `BLOCKED` verdicts, and obtain Human Operator sign-off before opening Phase 2.
