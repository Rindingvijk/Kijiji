---
trigger: always_on
---
# Core Multi-Agent Governance Invariants

1. **Phase 4+ Accepted-ADR Scope & Tier Guardrails:** Code, manifests, CI gates, and `.agents/hooks.json` are permitted strictly against `Accepted` ADRs (`ADR-0002`–`ADR-0005`) and `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`. Enforce fail-closed Blast-Radius Tiers: **Tier 1** (`HITL_REQUIRED` always; unmapped paths default-deny to Tier 1), **Tier 2** (`<= 8` files / `300` LOC), **Tier 3** (`<= 5` files / `150` LOC). Deprecated `.agents/workflows/*.md` remain forbidden.
2. **Accepted-ADR Stack Discipline:** Build strictly on the accepted Phase 3 stack (`Rust` + `Flutter/Dart` + `breez-sdk-spark` + `rust-nostr` + `Axum/sqlx` + FOSS ops). Never introduce unapproved languages, frameworks, databases, clouds, or SaaS vendors without a new `Accepted` ADR.
3. **Single Writer & Exclusive Ownership:** Never modify files outside your assigned role's Exclusive Write Paths (`docs/workflow/ROLE_MATRIX.md`). Concurrent edits require isolated Antigravity workspaces (`share` or `branch`) or strictly disjoint file paths assigned by `coordinator`.
4. **Independent Verification (`author != verifier`):** Authors of artifacts or code may never approve their own `code-reviewer`, `security-auditor`, or `qa-strategist` gates. Verifiers report findings; authors fix them.
5. **Structured Artifact Handoffs:** Every cross-role transition must record: (a) Scope & Target Paths, (b) Direct Observations (`file:line` or command output), (c) Decisions & ADR Links, (d) Open Risks/Assumptions, and (e) Exit Status (`PASS`, `PASS_WITH_CONDITIONS`, or `BLOCKED`) + Next Role.
6. **Zero Unverified Claims:** Never claim a file, path, check, or gate passed without direct observation. Escalate unresolved cross-role conflicts to `coordinator`, and escalate unresolved vetoes or scope/stack decisions to the Human operator.
