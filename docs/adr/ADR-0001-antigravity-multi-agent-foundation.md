# ADR-0001: Antigravity Multi-Agent Workflow Foundation & Open-Stack Policy

- **Status:** `Accepted` *(Phase 0 Foundation Decision)*
- **Date:** `2026-12-08`
- **Authors:** `architect`, `coordinator`
- **Reviewers:** `security-auditor`, `code-reviewer`, `qa-strategist`, `deploy-ops`, `doc-steward`
- **Phase:** `Phase 0`

---

## 1. Context
`Project_Communty_App` is a greenfield community application beginning in **Phase 0 (Documentation & Workflow Foundation)**. Before designing product features or selecting a technology stack, the project requires a production-oriented multi-agent operating model tailored specifically to the **Antigravity / Gemini** environment, a gated transition plan into later app discovery/architecture phases, and concrete structural prerequisites for future automated bug fixing (R3).

## 2. Decision Drivers
- **Antigravity Native Alignment:** Legacy `.agents/workflows/*.md` files are deprecated in Antigravity in favor of Agent Skills (`.agents/skills/<name>/SKILL.md`), Custom Agents (`.agents/agents/<name>.md`), modular rules (`.agents/rules/*.md`), `run_workflow`, and `swarm`.
- **Context-Budget Protection:** Antigravity enforces a `24,000`-byte per-file rule cap and a `20,000`-token `defaultRulesBudget` across root/always-on rules.
- **Role Coverage & Separation of Duties:** All 5 requested roles (`brainstorm`, `design`, `security-auditor`, `code-reviewer`, `deploy-ops`) require explicit coordination (`coordinator`), system boundaries (`architect`), verification (`qa-strategist`), defect triage (`bugfix-triage`), and doc hygiene (`doc-steward`), enforcing `author != verifier`.
- **Open-Stack & Docs-Only Phase 0 Scope:** Zero application code and zero premature language/framework/database/vendor lock-in before Phase 3.
- **R3 Readiness Without Premature Bots:** Specify automated bug-fixing prerequisites now (Phase 0) for phased realization in Phases 1–5 without writing runnable hook/bot code prematurely.

## 3. Options Considered
- **Option 1 — Legacy `.agents/workflows/*.md` + Monolithic `AGENTS.md`:** Simple single-folder setup, but relies on deprecated Antigravity workflow files, risks overflowing the `20,000`-token `defaultRulesBudget`, and lacks least-privilege tool scoping per role.
- **Option 2 — Tiered Antigravity Architecture (`.agents/rules/` + `.agents/agents/` + `.agents/skills/*/SKILL.md` + `docs/`):** Keeps `AGENTS.md`, `GEMINI.md`, and `always_on` rules ultra-lean, loads path/semantic rules lazily, uses slash-command Skills for repeatable SOPs, defines 10 least-privilege custom agents, and defers `.agents/hooks.json` scripts to Phase 4+.
- **Option 3 — Early Tech-Stack Selection in Phase 0:** Would allow immediate linter/test scripts, but violates Phase 0 open-stack constraints before community requirements and integrations are discovered.

## 4. Decision
Adopt **Option 2 — Tiered Antigravity Architecture** while keeping the application technology stack **explicitly open (`Deferred` until Phase 3)**:
1. Use `AGENTS.md` and `GEMINI.md` (no YAML frontmatter, `< 3` KB each) plus 7 tiered `.agents/rules/*.md` files (`always_on`, `glob`, `model_decision`).
2. Define 10 custom agents under `.agents/agents/*.md` with explicit least-privilege `tools` (strictly read-only `[read_file, search_web]` for `security-auditor` and `code-reviewer`) and zero reserved built-in name collisions.
3. Implement all 10 repeatable role/gate workflows as `.agents/skills/<name>/SKILL.md` slash commands instead of deprecated `.agents/workflows/*.md`.
4. Defer `.agents/hooks.json` and runnable CI/bug-fix tooling to Phase 4+ via `docs/workflow/HOOKS_AND_SANDBOX_BLUEPRINT.md` and `docs/AUTOMATED_BUGFIX_PREREQUISITES.md`.

## 5. Consequences
- **Positive:** Preserves context budget, aligns with modern Antigravity IDE/CLI/2.0 tooling, establishes `author != verifier` enforcement, and provides reusable Phase 1–3 templates.
- **Negative / Trade-Offs:** Requires `git init` before Phase 1+ isolated `branch`/`share` multi-agent runs; requires Phase 4 follow-up to convert hook and R3 blueprints into runnable CI gates.
- **Follow-Up Actions:** Run `git init` at Phase 1 kickoff; instantiate Phase 1 Discovery and Phase 2 Integration templates before Phase 3 stack evaluation.

## 6. Security, Privacy & Operational Impact
- Read-only tool enforcement on `security-auditor` and `code-reviewer` eliminates self-approval and unintended edits.
- R3 PII-redaction and Tier-1 protected-path rules are embedded as `always_on` invariants from Day 0.

## 7. Verification Criteria
- 100% of files in `b:\Vibecode_Projects\Project_Communty_App` are `.md` documentation (zero `.agents/workflows/`, zero `.agents/hooks.json`, zero source code).
- Every `.agents/rules/*.md` is `< 24,000` bytes and combined `AGENTS.md` + `GEMINI.md` + `always_on` rules stay well under `24,000` bytes.
- All 4 binary rubric checks in `ORIGINAL_REQUEST.md` pass via `/doc-audit`.
