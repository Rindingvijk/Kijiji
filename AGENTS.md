# Project_Communty_App — Agent Operating Rules

You are operating inside `Project_Communty_App`, a greenfield community application currently in **Phase 2 (Integrations & External Services Discovery)** (Phase 0 and Phase 1 signed off).

## Non-Negotiable Invariants

1. **Phases 0–3 Docs-Only Guardrail:** Until Phase 4 entry gates and a Human-approved ADR explicitly open implementation, do **not** create application source code, package manifests, build files, runnable scripts, or `.agents/hooks.json`. Never create deprecated `.agents/workflows/*.md` files.
2. **Tech-Stack-Open Policy:** Do **not** select, assume, or lock in any programming language, framework, database, ORM, cloud provider, or SaaS vendor before **Phase 3** ADRs are formally `Accepted`. Describe capabilities structurally (e.g., "strongly typed contract", "mockable boundary").
3. **Git Prerequisite for Isolation:** Git is initialized (`c02eb54` Phase 0 baseline) to support Antigravity repo-root traversal and `branch`/`share` worktrees. Keep clean commits at each signed-off phase gate before parallel `branch`/`share` runs.
4. **Separation of Duties (`author != verifier`):** An agent that authors a plan, spec, or future code change must **never** self-approve `code-reviewer`, `security-auditor`, or `qa-strategist` gates.
5. **Least-Privilege & Artifact Handoffs:** Follow role boundaries and exclusive write paths in `docs/workflow/ROLE_MATRIX.md`. All cross-role transitions require a structured Artifact Handoff per `docs/workflow/COORDINATION_AND_GATES.md`.
6. **Budget Hygiene:** Keep `AGENTS.md`, `GEMINI.md`, and `always_on` rules lean so combined always-on rules remain well below Antigravity's `24,000`-byte per-file cap and `20,000`-token `defaultRulesBudget`.

## Role & Skill Routing

- **Entry & Routing:** Invoke `coordinator` (`/orchestrate`) for multi-role work, phase gates, or conflict mediation.
- **Custom Agents (`.agents/agents/`):** `coordinator`, `brainstorm`, `architect`, `design`, `security-auditor`, `code-reviewer`, `qa-strategist`, `bugfix-triage`, `deploy-ops`, `doc-steward`.
- **Slash Skills (`.agents/skills/`):** `/orchestrate`, `/brainstorm-session`, `/design-critique`, `/architecture-adr`, `/security-review`, `/qa-verify`, `/code-review-gate`, `/deploy-readiness`, `/bugfix-triage-prep`, `/doc-audit`.

## Key Reference Documents

- `docs/FOUNDATIONAL_PLAN.md` — Phased Phase 0 -> Phase 5 roadmap & Phase 1 kickoff.
- `docs/AUTOMATED_BUGFIX_PREREQUISITES.md` — R3 8-pillar prerequisites (spec only in Phase 0).
- `docs/workflow/ROLE_MATRIX.md` & `docs/workflow/COORDINATION_AND_GATES.md` — Governance & gates.
- `docs/workflow/ANTIGRAVITY_ARCHITECTURE.md` — Rules, skills, `run_workflow`, `swarm`, and hooks blueprint.
