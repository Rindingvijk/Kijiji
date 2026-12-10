---
name: doc-audit
description: Audits Antigravity rule budgets, YAML frontmatter schemas, cross-document links, Accepted-ADR compliance, and Phase-scoped hygiene. Use after editing .agents/ or docs/, or before Phase Gate sign-off.
---
# Documentation & Antigravity Hygiene Audit

Standard operating procedure for `doc-steward` to verify workspace hygiene, Antigravity budget compliance, and documentation consistency.

## Required Inputs
- Workspace tree (`README.md`, `AGENTS.md`, `GEMINI.md`, `.agents/`, `docs/`).
- `.agents/rules/60-antigravity-hygiene.md` and `docs/workflow/ANTIGRAVITY_ARCHITECTURE.md`.

## Step-by-Step Procedure
1. **Verify Phase Scope & Hooks Hygiene:**
   - Confirm zero deprecated `.agents/workflows/` files exist.
   - In Phase 4+, confirm `.agents/hooks.json` and `.agents/hooks/guard.mjs` pass self-tests (`node --test .agents/hooks/guard.test.mjs`) and all code/manifests match Accepted ADRs (`ADR-0001`–`ADR-0005`).
2. **Verify Root Entrypoints & Rule Budgets:**
   - Confirm `AGENTS.md` and `GEMINI.md` contain **no YAML frontmatter** and are `< 3,000` bytes each.
   - Confirm every `.agents/rules/*.md` has valid `trigger:` frontmatter (`always_on`, `model_decision` + `description`, `glob` + `globs`, or `manual`) and is `< 24,000` bytes.
   - Confirm combined bytes of `AGENTS.md` + `GEMINI.md` + all `always_on` rules stay well under `24,000` bytes (safely inside the `20,000`-token `defaultRulesBudget`).
3. **Verify Custom Agent & Skill Schemas:**
   - Confirm all `.agents/agents/*.md` define `name` (not `self`, `browser`, `research`, `deepagent`, or `review-agent`), `description`, `subagent`, `mainAgent`, and least-privilege `tools: [...]`.
   - Confirm all `.agents/skills/<name>/SKILL.md` define lowercase kebab-case `name` matching `<name>` and third-person `description`.
4. **Audit Cross-Doc Consistency & ADR Compliance:**
   - Confirm canonical role IDs (`coordinator`, `brainstorm`, `architect`, `design`, `security-auditor`, `code-reviewer`, `qa-strategist`, `bugfix-triage`, `deploy-ops`, `doc-steward`, `implementer`) match across `AGENTS.md`, `.agents/agents/`, and `docs/workflow/ROLE_MATRIX.md`.
   - Confirm all internal doc links resolve to existing files and zero real secrets appear in repo files.
5. **Emit Audit Report:**
   - Return `PASS` or `BLOCKED` with exact byte counts, schema checks, and remediation items to `coordinator`.

## Outputs & Gate Criteria
- Doc & Hygiene Audit verdict with measured byte totals and link verification results.
- **Gate Check:** All Antigravity schemas valid, budgets within cap, zero broken links, and zero Phase-scope or Accepted-ADR boundary violations.
