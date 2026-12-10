# Antigravity Hooks & Sandbox Blueprint (Phase 4+ Design Only)

> **Phase 0 Boundary Notice:** This document is an architectural blueprint only. **Do NOT create `.agents/hooks.json` or runnable hook scripts during Phase 0–3**, because no application runtime, test runner, or linter exists yet and premature OS-coupled command hooks would fail or block documentation workflows.

---

## 1. Purpose

In Phases 4 and 5—and as a prerequisite for **R3 (Future Automated Bug Fixing)**—Antigravity lifecycle hooks (`.agents/hooks.json`) and workspace sandbox policies enforce deterministic safety boundaries at the tool-execution layer rather than relying solely on prompt instructions.

---

## 2. Antigravity `hooks.json` Contract Summary

Antigravity `.agents/hooks.json` executes synchronous `"type": "command"` handlers receiving camelCase JSON via stdin and returning JSON decisions on stdout across six lifecycle events:
- `SessionStart` — Initialize session metadata, verify branch/worktree state, and inject phase context.
- `PreToolUse` — Inspect tool name and arguments before execution; return `"allow"`, `"deny"`, `"ask"`, `"force_ask"`, or `"overwrite"` args.
- `PostToolUse` — Run fast deterministic checks after file edits or commands (e.g., schema/format validation, rule byte-cap check).
- `PreInvocation` / `PostInvocation` — Validate subagent invocation parameters and audit structured handoff outputs.
- `Stop` — Block agent completion (`"decision": "continue"`) when required verification checks fail, protected by a `continuationActive` loop guard to prevent infinite cycles.

---

## 3. Planned Phase 4+ `.agents/hooks.json` Guardrails

Once Phase 3 selects a stack and Phase 4 stands up the Walking Skeleton, implement the following deterministic hooks in `.agents/hooks.json`:

| Hook Event | Matcher / Target | Deterministic Enforcement Rule | R3 Pillar Supported |
|---|---|---|---|
| `SessionStart` | All agent sessions | Verify workspace is inside an expected `.git` worktree/branch (not detached prod state) and display current active Phase (`Phase 4`/`5`) and Blast-Radius mode. | R3.7 Sandboxing |
| `PreToolUse` | `edit_file` / `write_file` | **Deny** edits to immutable protected paths (`.agents/rules/`, `.agents/agents/`, CI security gate configs, Tier-1 Auth/AuthZ/Crypto/Migration paths) when running as an automated `implementer` or bug-fix agent without a Human override token. | R3.4, R3.7 Protected Paths |
| `PreToolUse` | `run_command` | **Deny** destructive shell patterns (`rm -rf`, prod DB URLs, force pushes to `main`); **ask / force_ask** for network-egress package installs or migration commands; allow deterministic local test/lint commands inside sandbox. | R3.6, R3.7 Sandboxing |
| `PostToolUse` | `edit_file` / `write_file` on `.agents/rules/**` | Enforce `< 24,000` byte per-file limit, valid `trigger:` frontmatter, and zero `.agents/workflows/` creation. | Hygiene & Rule Budget |
| `PostToolUse` | `edit_file` / `write_file` on `src/**` (future) | Optional fast syntax/formatter check or PII-literal scanner ensuring no credentials/tokens were written. | R3.3, R3.5 |
| `Stop` | `implementer` / future R3 bug-fix sessions | Verify required local deterministic test command passed on the modified scope before allowing session completion; guard with `continuationActive` max-retry cap (2–3 attempts) so failed runs escalate to HITL instead of looping. | R3.2, R3.5, R3.6 |

---

## 4. Antigravity Workspace Permission & Sandbox Policies

Pair `.agents/hooks.json` with Antigravity workspace execution controls when Phase 4 implementation begins:

| Policy Surface | Planning Phases (0–3) | Phase 4 Build / R3 Dry-Run | Phase 5 Prod / Automated Bug-Fix Tier 3 |
|---|---|---|---|
| **Tool Execution Policy** | Standard interactive review | `proceed-in-sandbox` for deterministic local test/lint runs; `request-review` outside sandbox | `strict` / `request-review` for any release or Tier-2 path; **never** `always-proceed` for prod |
| **Terminal Sandbox** | Minimal/docs verification only | Enabled (network-isolated local test execution; mocked external integrations per Phase 2 contracts) | Enabled with zero access to prod credentials or live member PII |
| **File Access Policy** | Workspace root (`b:\Vibecode_Projects\Project_Communty_App`) | Scoped to isolated `branch`/`share` worktree; Tier-1 files read-only for autonomous agents | Scoped worktree only; `.agents/rules/`, CI security configs, and Tier-1 paths immutable |
| **Internet / External Access** | Read-only research (`search_web`) | Disabled inside hermetic test runner; mocked integrations only | Disabled for automated bug-fix workers; only sanitized telemetry packets enter sandbox |

---

## 5. Activation Criteria (When This Blueprint Becomes Active)

Do **not** author `.agents/hooks.json` until ALL of the following are true:
1. `git init` is completed and Phase 3 ADRs are `Accepted`.
2. Phase 4 Walking Skeleton defines the project's single-command deterministic test, lint, and type-check invocations.
3. Hook scripts are written to be cross-platform (or explicitly matched to the team's supported OS/CI runner) and verified not to break interactive `coordinator` / `doc-steward` workflows.
