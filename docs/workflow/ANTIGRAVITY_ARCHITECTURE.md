# Antigravity & Gemini Multi-Agent Architecture

This document explains how `Project_Communty_App` maps its multi-agent operating model onto native **Antigravity / Gemini** primitives while avoiding deprecated conventions and context-budget bloat.

---

## 1. Workspace Discovery & Precedence

Antigravity discovers workspace customizations by walking upward from the current working directory to the repository root (`.git` root when initialized):

1. **Workspace Project Customizations** (highest priority): `.agents/` (and root `AGENTS.md` / `GEMINI.md`) inside `b:\Vibecode_Projects\Project_Communty_App`.
2. **Workspace JSON Declarations** (optional future config): `skills.json` / `plugins.json`.
3. **Global User Discovery**: `~/.gemini/config/`.
4. **Built-in Customizations & Global Declared Configs**.

> **Operational Prerequisite (`git init`):** Because `b:\Vibecode_Projects\Project_Communty_App` starts as a greenfield directory without `.git`, Antigravity root discovery relies on opening the workspace root directly until `git init` is run. Initialize Git and commit the Phase 0 baseline before running multi-agent `branch`/`share` isolation in Phase 1+.

---

## 2. Rules Layering, Triggers & Context Budgets

Antigravity enforces strict context-window protections across rules:
- **Per-File Cap:** `24,000` bytes (24 KB) per rule file (measured after `@[label](path)` expansion). Over-cap files are truncated on line boundaries.
- **Aggregate Always-On Budget (`defaultRulesBudget`):** `20,000` tokens shared across `AGENTS.md`, `GEMINI.md`, all `trigger: always_on` workspace rules, and global rules. Exceeding this budget demotes full inline rule text to file-path pointers.
- **Deduplication:** Rules are deduplicated by resolved file path per conversation turn.

### Tiered Loading Strategy in This Workspace

| Tier | Files | Trigger / Frontmatter | Purpose & Budget Discipline |
|---|---|---|---|
| **Root Entrypoints** | `AGENTS.md`, `GEMINI.md` | Always active (**no YAML frontmatter** permitted) | Concise (< 3 KB each) invariants, Phase 0 & open-stack guards, routing table. |
| **Always-On Core** | `.agents/rules/00-core-governance.md`, `10-security-invariants.md` | `trigger: always_on` | High-signal governance & security invariants (~2 KB each; combined root + always-on stays well below `24,000` bytes). |
| **Path-Scoped (`glob`)** | `20-architecture-and-adr.md`, `30-design-and-ux.md`, `60-antigravity-hygiene.md` | `trigger: glob` with comma-separated `globs` | Loaded only when agents inspect or edit matching `docs/` or `.agents/` paths. |
| **Semantic (`model_decision`)** | `40-qa-and-bugfix-readiness.md`, `50-code-review-and-deploy.md` | `trigger: model_decision` with `description` | Loaded lazily only when tasks involve QA, R3 triage, code review, or deployment readiness. |

Heavy checklists, templates, and domain baselines live in `.agents/skills/*/SKILL.md` and `docs/` for **progressive disclosure** rather than inflating `always_on` context.

---

## 3. Why `.agents/skills/*/SKILL.md` Replaces Deprecated `.agents/workflows/*.md`

In current Antigravity / Gemini runtimes, legacy single-file workflows (`.agents/workflows/*.md` or `_agents/workflows/*.md`) are **deprecated**. `Project_Communty_App` deliberately implements all repeatable role and gate workflows as **Agent Skills** under `.agents/skills/<name>/SKILL.md`:

- **Slash-Command Parity:** Typing `/<name>` (e.g., `/orchestrate`, `/security-review`, `/architecture-adr`) in Antigravity chat invokes the skill directly.
- **Semantic Discovery:** Antigravity injects only skill `name` and third-person `description` upfront, loading full instructions on demand when relevant.
- **Multi-File Extensibility:** Future phases can attach `references/`, `resources/`, or `scripts/` inside each skill folder without polluting root rules.

### Skill Schema Contract
Every `.agents/skills/<name>/SKILL.md` MUST define YAML frontmatter with:
- `name`: lowercase kebab-case matching its parent directory `<name>`.
- `description`: third-person summary stating what the skill does and when to use it.

---

## 4. Custom Agent Definitions (`.agents/agents/*.md`)

Ten specialized personas live under `.agents/agents/*.md` (`coordinator`, `brainstorm`, `architect`, `design`, `security-auditor`, `code-reviewer`, `qa-strategist`, `bugfix-triage`, `deploy-ops`, `doc-steward`).

### Critical Antigravity Agent Constraints
1. **Explicit `tools` Declaration:** In Antigravity, omitting `tools` silently falls back to a small default read-only toolset. Every agent file **must** explicitly declare its `tools: [...]` list according to least privilege:
   - Read-only verifiers (`security-auditor`, `code-reviewer`) receive strictly `[read_file, search_web]` — no `write_file`, `edit_file`, or `run_command`.
   - Scoped authoring/verification roles receive only the tools required by their domain (`read_file`, `write_file`, `edit_file`, plus `run_command` for `qa-strategist`, `bugfix-triage`, `deploy-ops`, `doc-steward`, or `manage_task` for `coordinator`).
2. **Reserved Built-In Names:** Custom agents MUST NOT use Antigravity reserved names (`self`, `browser`, `research`, `deepagent`, `review-agent`). All 10 agent names avoid collisions.
3. **Optional Plugin Portability:** If future multi-repo sharing or cross-surface CLI discovery (`agy --agent <name>`) requires bundling, `.agents/agents/`, `.agents/skills/`, and rules can be packaged into a workspace plugin registered via `.agents/plugins.json` without changing role contracts.

---

## 5. Multi-Agent Orchestration Primitives (`run_workflow` & `swarm`)

Antigravity supports three complementary orchestration patterns documented in `docs/workflow/COORDINATION_AND_GATES.md`:

1. **Direct Subagent Dispatch (`invoke_subagent`):** Used by `coordinator` for single-specialist tasks (e.g., running `/design-critique` on a flow).
2. **Dynamic Workflows (`run_workflow`):** Python-orchestrated execution supporting `phase()`, `pipeline()` (sequential gates), `parallel()` (concurrent fan-out), `agent(prompt, schema, role, type_name, workspace, model)`, and `trajectory()`, enforcing structured JSON output via `finish` schemas.
3. **Native Swarm (`swarm`):** Shared-board coordination (`post_message`, `read_board`, `swarm_wait`, optional `#channels`) with `coordinator` assigning `workspace: "inherit"` for read-only verifiers and `workspace: "share"` or `"branch"` for concurrent authors, plus dedicated independent verifiers (*"verifier reports, author fixes"*).

---

## 6. Lifecycle Hooks Blueprint (`.agents/hooks.json`)

Antigravity `.agents/hooks.json` supports `SessionStart`, `PreToolUse`, `PostToolUse`, `PreInvocation`, `PostInvocation`, and `Stop` synchronous command handlers. Because `Project_Communty_App` is in Phase 0 (zero runtime/build stack), **`.agents/hooks.json` is intentionally NOT created yet**. The Phase 4+ enforcement design is specified in [`docs/workflow/HOOKS_AND_SANDBOX_BLUEPRINT.md`](HOOKS_AND_SANDBOX_BLUEPRINT.md).
