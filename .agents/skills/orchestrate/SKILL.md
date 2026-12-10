---
name: orchestrate
description: Routes multi-role requests, assigns Antigravity workspace isolation and parallel/sequential gates, and coordinates handoffs across Project_Communty_App phases. Use when coordinating multi-agent workflows, running a phase gate, or resolving cross-role dependencies.
---
# Orchestrate Multi-Agent Workflow

Standard operating procedure for `coordinator` to intake, route, synchronize, and gate multi-agent work in `Project_Communty_App`.

## Required Inputs
- Incoming request, Phase context (`Phase 0`–`Phase 5`), and target deliverables.
- Current state of `docs/FOUNDATIONAL_PLAN.md`, `docs/workflow/ROLE_MATRIX.md`, and `docs/workflow/COORDINATION_AND_GATES.md`.

## Step-by-Step Procedure
1. **Check Phase & Workspace Preconditions:**
   - Verify current active Phase (`Phase 0`–`Phase 5`). Enforce Phase 0–3 docs-only and stack-open invariants unless a Human-approved Phase 3/4 gate has passed.
   - If parallel write execution is planned (`workspace: "branch"` or `"share"`), confirm `.git` is initialized (`git init` + committed baseline). If missing, halt parallel writes and instruct the operator.
2. **Classify Work Type & Assign Roles:**
   - Map request to canonical work type: `Discovery`, `Integrations`, `Architecture/ADR`, `Design`, `Security Audit`, `QA Verification`, `Bug Triage [R3]`, `Code Review`, `Deploy/Ops`, `Doc Governance`, or future `Implementation`.
   - Select **one Primary Owner** and **Mandatory Verifiers** from `.agents/agents/`. Never assign the same agent as both author and verifier.
3. **Select Antigravity Execution Pattern:**
   - **Sequential Pipeline (`run_workflow` `pipeline` or sequential subagents):** Use for dependent gates (`Discovery -> Architecture/ADR -> Design & Security Review -> Gate Sign-off`).
   - **Parallel Fan-Out (`run_workflow` `parallel` or `swarm`):** Use for independent read-only verifiers (`security-auditor` + `code-reviewer` + `qa-strategist` using `workspace: "inherit"`) or disjoint discovery tracks with non-overlapping write paths.
   - Assign `workspace: "branch"` or `"share"` for any concurrent writers in Phase 1+.
4. **Enforce Artifact Handoff Contract:**
   - Require every participating role to deliver a structured handoff containing: Scope & Target Paths, Direct Observations (`file:line` / command output), Decisions & ADRs, Open Risks, and Exit Status (`PASS`, `PASS_WITH_CONDITIONS`, `BLOCKED`) + Next Role.
5. **Mediate Conflicts & Evaluate Gate Criteria:**
   - Apply the 3-level escalation ladder (`docs/workflow/COORDINATION_AND_GATES.md`).
   - Do not mark a Phase Gate `PASS` if any mandatory verifier reports `BLOCKED`.
   - Escalate Level 3 conflicts, tech-stack lock-in proposals, risk-acceptance waivers, and production deploy approvals to the Human Operator with 2–3 bounded options.

## Outputs & Handoff Checks
- Routed task brief with explicit write-path ownership and workspace mode.
- Completed Phase Gate Checklist (`docs/planning/PHASE_GATE_CHECKLIST_TEMPLATE.md` instance) or bounded Human escalation brief.
