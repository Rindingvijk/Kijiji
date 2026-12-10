# Planning Templates Index

This directory contains reusable, **technology-stack-neutral** planning templates used by the multi-agent team as `Project_Communty_App` progresses from Phase 0 into Phases 1–3.

## Template Catalog

| Template | Target Phase | Primary Author Roles | Mandatory Gate Reviewers | Purpose |
|---|---|---|---|---|
| [`PHASE_1_DISCOVERY_TEMPLATE.md`](PHASE_1_DISCOVERY_TEMPLATE.md) | Phase 1 | `brainstorm`, `design` | `architect`, `security-auditor`, `qa-strategist`, `coordinator` | Capture community domain model, personas, core loops, MVP scope, NFRs, and trust/safety posture without picking tech. |
| [`PHASE_2_INTEGRATIONS_TEMPLATE.md`](PHASE_2_INTEGRATIONS_TEMPLATE.md) | Phase 2 | `architect`, `brainstorm` | `security-auditor`, `qa-strategist`, `deploy-ops`, `design` | Inventory external capabilities and specify vendor-neutral integration contracts, PII flows, and local mocks. |
| [`PHASE_3_STACK_EVALUATION_MATRIX.md`](PHASE_3_STACK_EVALUATION_MATRIX.md) | Phase 3 | `architect` | `security-auditor`, `qa-strategist`, `deploy-ops`, `code-reviewer`, **Human** | Compare candidate technologies neutrally against NFRs, community security, operations, and R3 readiness criteria. |
| [`PHASE_GATE_CHECKLIST_TEMPLATE.md`](PHASE_GATE_CHECKLIST_TEMPLATE.md) | Phases 0–5 | `coordinator` | All phase-mandated veto holders -> **Human** | Record artifact readiness, binary verification checks, unresolved risks, and formal Go/No-Go gate sign-off. |

## Usage Rules
1. **Never overwrite templates directly with project-specific choices during Phase 0.** Copy or instantiate templates (e.g., `docs/planning/<phase-1-community-discovery>.md`) when executing Phases 1–3 via `/orchestrate`.
2. **Maintain Stack Openness in Phases 0–2:** Leave concrete framework/vendor cells blank or capability-scoped until Phase 3 Gate review.
3. **Every Phase 1–2 requirement must include testable acceptance criteria** verified by `qa-strategist` (`/qa-verify`).
