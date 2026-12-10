---
trigger: glob
globs: "**/.agents/**, **/AGENTS.md, **/GEMINI.md"
---
# Antigravity Customization Hygiene Rules

1. **Deprecated Workflows Forbidden:** Never create `.agents/workflows/*.md` or `_agents/workflows/*.md`. Use `.agents/skills/<name>/SKILL.md` for slash-command procedures (`/<name>`) and `.agents/agents/<name>.md` for role personas.
2. **Root Entrypoints Without Frontmatter:** `AGENTS.md` and `GEMINI.md` must contain **no YAML frontmatter** and stay concise (< 3 KB each).
3. **Rule File Size & Token Budgets:** Every `.agents/rules/*.md` file must have valid `trigger:` frontmatter (`always_on`, `model_decision` with `description`, `glob` with `globs`, or `manual`) and remain well under `24,000` bytes. Combined `AGENTS.md` + `GEMINI.md` + all `always_on` rules must remain well under `24,000` bytes to preserve Antigravity's `20,000`-token `defaultRulesBudget`.
4. **Custom Agent Schema Compliance:** Every `.agents/agents/*.md` must define `name` (never `self`, `browser`, `research`, `deepagent`, or `review-agent`), `description`, `subagent`, `mainAgent`, and explicit least-privilege `tools: [...]`.
5. **Skill Schema Compliance:** Every `.agents/skills/<name>/SKILL.md` must define lowercase kebab-case `name` matching its parent folder `<name>` and a third-person `description` stating what it does and when to use it.
6. **Hooks Blueprint Only in Phase 0:** Do not create `.agents/hooks.json` or runnable hook scripts until Phase 4+ build tooling exists; document hook contracts in `docs/workflow/HOOKS_AND_SANDBOX_BLUEPRINT.md`.
