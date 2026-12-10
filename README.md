# Project_Communty_App

**Status:** Phase 0 — Foundational Plan & Antigravity Multi-Agent Operating Model (Documentation Only)

`Project_Communty_App` is a greenfield community application project currently in **Phase 0**. This repository intentionally contains **only planning, governance, and multi-agent workflow documentation** tailored to the **Antigravity / Gemini** agent environment.

- **Zero Application Code:** No source code, build scripts, or package manifests exist in Phase 0.
- **Tech Stack Open:** Programming languages, frameworks, databases, hosting, and third-party SaaS vendors remain undecided until **Phase 3 (Architecture & Tech-Stack Decision Gates)**.
- **Automated Bug-Fixing Foundation:** Structural, observability, verification, and safety prerequisites for future automated bug fixing by agents (**R3**) are specified now and deferred for implementation across Phases 1–5.

---

## Workspace Map

| Path | Purpose |
| :--- | :--- |
| `AGENTS.md` | Primary always-active root rules for Antigravity and agent tooling (no frontmatter, concise). |
| `GEMINI.md` | Gemini CLI / Antigravity companion root entrypoint aligned with `AGENTS.md`. |
| `.agents/rules/` | Modular Antigravity rules (`always_on`, `glob`, `model_decision`) enforcing governance, security, ADR, UX, QA/R3, review/deploy, and hygiene. |
| `.agents/agents/` | Custom Antigravity subagent/main-agent role definitions (`coordinator`, `brainstorm`, `architect`, `design`, `security-auditor`, `code-reviewer`, `qa-strategist`, `bugfix-triage`, `deploy-ops`, `doc-steward`) with explicit least-privilege `tools`. |
| `.agents/skills/` | Slash-command SOP skills (`/<skill-name>`) replacing deprecated `.agents/workflows/*.md`. |
| `docs/FOUNDATIONAL_PLAN.md` | Master Phase 0 -> Phase 5 roadmap, Stack-Openness Policy, R3 integration map, and Phase 1 kickoff playbook. |
| `docs/AUTOMATED_BUGFIX_PREREQUISITES.md` | Concrete 8-pillar R3 specification and cross-phase readiness checklist (foundation spec only). |
| `docs/workflow/` | Antigravity architecture, 10-role + future-Implementer charter (`ROLE_MATRIX.md`), coordination & gates, and hooks/sandbox blueprint. |
| `docs/planning/` | Reusable stack-neutral templates for Phase 1 Discovery, Phase 2 Integrations, Phase 3 Stack Evaluation, and Phase Gate Checklists. |
| `docs/adr/` | Architecture Decision Record template (`ADR-0000-template.md`) and initial foundation record (`ADR-0001`). |
| `docs/security/` | Community-app threat domains and baseline security controls (`SECURITY_BASELINES.md`). |
| `docs/design/` | Stack-agnostic UX, WCAG accessibility, and community safety/moderation UX principles (`DESIGN_AND_SAFETY_PRINCIPLES.md`). |
| `docs/qa/` | Stack-agnostic test pyramid, acceptance testability, and deterministic repro packet spec (`TEST_STRATEGY_AND_REPRO_SPEC.md`). |
| `docs/ops/` | Environment promotion, observability, canary, and rollback baselines (`DEPLOYMENT_AND_ROLLBACK_BASELINE.md`). |

---

## Using This Workspace in Antigravity / Gemini

1. **Open the workspace root** (`b:\Vibecode_Projects\Project_Communty_App`) in Antigravity IDE or Antigravity CLI (`agy`).
2. **Invoke specialized workflows via slash commands** backed by `.agents/skills/*/SKILL.md`:
   - `/orchestrate` — Route multi-role tasks, manage phase gates, and coordinate `run_workflow` / `swarm` runs.
   - `/brainstorm-session` — Run structured divergent/convergent community discovery.
   - `/design-critique` — Produce or critique stack-agnostic UX, IA, accessibility, and safety flows.
   - `/architecture-adr` — Author or review ADRs and system boundaries without premature stack lock-in.
   - `/security-review` — Run community threat modeling and security gate checks.
   - `/qa-verify` — Audit acceptance criteria testability and verification plans.
   - `/code-review-gate` — Perform independent read-only artifact/diff review.
   - `/deploy-readiness` — Verify release, environment, and rollback readiness gates.
   - `/bugfix-triage-prep` — Normalize defects into deterministic R3 Reproduction Packets.
   - `/doc-audit` — Audit rule budgets (< 24 KB/file, < 20k tokens), frontmatter hygiene, and doc consistency.
3. **Why `.agents/skills/` instead of `.agents/workflows/`:** Antigravity has deprecated `.agents/workflows/*.md` in favor of `.agents/skills/<name>/SKILL.md` (which adds `/<name>` slash invocation, semantic discovery, and supporting assets). See [`docs/workflow/ANTIGRAVITY_ARCHITECTURE.md`](docs/workflow/ANTIGRAVITY_ARCHITECTURE.md).

---

## How to Start Phase 1 (Quickstart)

1. **Initialize Git before multi-agent isolation:**
   `b:\Vibecode_Projects\Project_Communty_App` does not yet contain a `.git` repository. Before starting Phase 1+ work—especially parallel agent runs using Antigravity `workspace: "branch"` or `"share"` isolation—initialize Git at the repo root:
   ```text
   git init
   ```
   *(Commit the Phase 0 documentation baseline first so all later worktrees have a clean common ancestor.)*
2. **Kick off Phase 1 Discovery:**
   Follow the Phase 1 Kickoff Playbook in [`docs/FOUNDATIONAL_PLAN.md`](docs/FOUNDATIONAL_PLAN.md) and run `/orchestrate` with `/brainstorm-session` to populate [`docs/planning/PHASE_1_DISCOVERY_TEMPLATE.md`](docs/planning/PHASE_1_DISCOVERY_TEMPLATE.md).
3. **Respect Phase Gates:**
   Do not evaluate or select frameworks/vendors until Phase 1 (Requirements & Community-Domain Discovery) and Phase 2 (Integrations & External Services Discovery) pass their Phase Gate checklists.
