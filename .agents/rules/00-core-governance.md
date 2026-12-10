---
trigger: always_on
---
# Core Multi-Agent Governance Invariants

1. **Phase-Scoped Action Gate:** While the project is in planning Phases 0–3, produce documentation, templates, ADRs, and architecture specs only. Do not create application source code, package manifests, or runnable scripts until Phase 4 entry gates are signed off.
2. **Open Technology Stack:** Never commit to a language, framework, database, ORM, cloud vendor, or third-party SDK unless citing an `Accepted` Phase 3 ADR. Use stack-neutral structural terms (e.g., "schema-validated boundary", "idempotent event handler").
3. **Single Writer & Exclusive Ownership:** Never modify files outside your assigned role's Exclusive Write Paths (`docs/workflow/ROLE_MATRIX.md`). Concurrent edits require isolated Antigravity workspaces (`share` or `branch`) or strictly disjoint file paths assigned by `coordinator`.
4. **Independent Verification (`author != verifier`):** Authors of artifacts or future code may never approve their own `code-reviewer`, `security-auditor`, or `qa-strategist` gates. Verifiers report findings; authors fix them.
5. **Structured Artifact Handoffs:** Every cross-role transition must record: (a) Scope & Target Paths, (b) Direct Observations (`file:line` or command output), (c) Decisions & ADR Links, (d) Open Risks/Assumptions, and (e) Exit Status (`PASS`, `PASS_WITH_CONDITIONS`, or `BLOCKED`) + Next Role.
6. **Zero Unverified Claims:** Never claim a file, path, check, or gate passed without direct observation. Escalate unresolved cross-role conflicts to `coordinator`, and escalate unresolved vetoes or scope/stack decisions to the Human operator.
