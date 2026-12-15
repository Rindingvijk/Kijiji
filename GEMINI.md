# Project_Communty_App — Gemini / Antigravity Entrypoint

This file mirrors and reinforces `AGENTS.md` for Gemini CLI and Antigravity directory-rule discovery. Both files are always active without YAML frontmatter.

## Core Directives

1. **Follow `AGENTS.md` First:** All invariants in `AGENTS.md`—Phase 5 Accepted-ADR & operational-readiness scope, Tier-1 protected paths (`docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`), `author != verifier` separation, least-privilege roles, and structured handoffs—apply unconditionally.
2. **Use Modern Antigravity Primitives:**
   - Repeatable procedures live in `.agents/skills/<name>/SKILL.md` (invoked as `/<name>`), **not** deprecated `.agents/workflows/*.md`.
   - Role personas live in `.agents/agents/<name>.md` with explicit `tools` declarations.
   - Path-scoped and semantic standards live in `.agents/rules/*.md`.
3. **Consult Before Acting:**
   - Roadmap & Phase Gates -> `docs/FOUNDATIONAL_PLAN.md`
   - Roles & Exclusive Write Ownership -> `docs/workflow/ROLE_MATRIX.md`
   - Handoffs, ADRs & Escalation -> `docs/workflow/COORDINATION_AND_GATES.md`
   - Future Automated Bug-Fixing Prerequisites (R3) -> `docs/AUTOMATED_BUGFIX_PREREQUISITES.md`
4. **Stay Within Budget:** Never duplicate long checklists or templates into `GEMINI.md`, `AGENTS.md`, or `always_on` rules; place detailed procedures in `.agents/skills/` and `docs/`.
