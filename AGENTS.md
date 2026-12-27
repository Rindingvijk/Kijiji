# Project_Communty_App — Agent Operating Rules

You are operating inside `Project_Communty_App` (**Kijiji**, official neutral brand domain `getkijiji.com`), a community application currently in **Phase 5 (Deployment & Operations Readiness)** on `master` (Phases 0–4, `ADR-0001`..`ADR-0007`, and `ADR-0006 §16` Amendment 9 Accepted & Signed Off; Phase 4 baseline `08f84a6`).

## Non-Negotiable Invariants

1. **Phase 5 Accepted-ADR & Operational-Readiness Scope:** Code, manifests, infra/OCI/Caddy/observability, CI gates, and `.agents/hooks.json` are open strictly against `Accepted` ADRs (`ADR-0002`–`ADR-0006`) & `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`. Tier-1 (`HITL_REQUIRED`) edits and Production Go-Live require explicit Human approval; deprecated `.agents/workflows/*.md` remain forbidden.
2. **Accepted-ADR Stack Discipline:** Follow `Accepted` ADRs (`Rust` + `Flutter/Dart` + `breez-sdk-spark` + `rust-nostr` + `Axum/sqlx` + FOSS ops). Any stack, library, database, cloud, or vendor deviation requires a new Human-approved ADR in `docs/adr/`.
3. **Git Prerequisite for Isolation:** Clean committed Phase 4 baseline (`08f84a6`); maintain clean baseline commits at each signed-off phase gate before parallel `branch`/`share` worktree runs.
4. **Separation of Duties (`author != verifier`):** An agent that authors a plan, spec, or code change must **never** self-approve `code-reviewer`, `security-auditor`, or `qa-strategist` gates.
5. **Least-Privilege & Artifact Handoffs:** Follow role boundaries and exclusive write paths in `docs/workflow/ROLE_MATRIX.md`. All cross-role transitions require a structured Artifact Handoff per `docs/workflow/COORDINATION_AND_GATES.md`.
6. **Budget Hygiene:** Keep `AGENTS.md`, `GEMINI.md`, and `always_on` rules lean so combined always-on rules remain well below Antigravity's `24,000`-byte per-file cap and `20,000`-token `defaultRulesBudget`.

## Role & Skill Routing

- **Entry & Routing:** Invoke `coordinator` (`/orchestrate`) for multi-role work, phase gates, or conflict mediation.
- **Custom Agents (`.agents/agents/`):** `coordinator`, `brainstorm`, `architect`, `design`, `security-auditor`, `code-reviewer`, `qa-strategist`, `bugfix-triage`, `deploy-ops`, `doc-steward`, `implementer`.
- **Slash Skills (`.agents/skills/`):** `/orchestrate`, `/brainstorm-session`, `/design-critique`, `/architecture-adr`, `/security-review`, `/qa-verify`, `/code-review-gate`, `/deploy-readiness`, `/bugfix-triage-prep`, `/doc-audit`.

## Key Reference Documents

- `docs/FOUNDATIONAL_PLAN.md` & `docs/planning/PHASE_4_GATE_CHECKLIST.md` — Phased roadmap & Phase 4 gate sign-off.
- `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md` & `docs/adr/` — Bounded contexts, Tier 1–3 map & `ADR-0001`–`ADR-0007` (incl. `ADR-0006 §16` Amendment 9).
- `docs/AUTOMATED_BUGFIX_PREREQUISITES.md` — R3 8-pillar deterministic verification prerequisites.
- `docs/workflow/ROLE_MATRIX.md`, `docs/workflow/COORDINATION_AND_GATES.md` & `docs/workflow/ANTIGRAVITY_ARCHITECTURE.md` — Governance & hooks.
