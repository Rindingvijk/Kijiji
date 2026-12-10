# Multi-Agent Role Matrix & Ownership Charter (R1)

This charter defines all **10 governance and specialist roles** plus the active Phase 4+ **`implementer`** role. Every role has non-overlapping write ownership, explicit exclusions, least-privilege Antigravity tools, and clear escalation paths.

---

## 1. Role Roster & Coverage

| Canonical ID | Category | Primary Mandate | Antigravity Agent & Skill |
|---|---|---|---|
| `coordinator` | Proposed Essential | Intake routing, task decomposition, dependency/gate control, workspace isolation, conflict mediation | `.agents/agents/coordinator.md` • `/orchestrate` |
| `brainstorm` | Requested | Divergent/convergent community ideation, personas, core loops, MVP vs. deferred scoping | `.agents/agents/brainstorm.md` • `/brainstorm-session` |
| `design` | Requested | Stack-agnostic UX, IA, 6-state flows, WCAG accessibility, community trust & safety UX | `.agents/agents/design.md` • `/design-critique` |
| `architect` | Proposed Essential | Bounded contexts, vendor-neutral contracts, ADRs, Phase 3 stack matrix, R3 structural seams | `.agents/agents/architect.md` • `/architecture-adr` |
| `security-auditor` | Requested | Read-only AppSec, community abuse threat model, PII/redaction audit, blocking security gate | `.agents/agents/security-auditor.md` • `/security-review` |
| `code-reviewer` | Requested | Independent read-only review of artifacts/diffs against ADRs, scope, rules, and test evidence | `.agents/agents/code-reviewer.md` • `/code-review-gate` |
| `qa-strategist` | Proposed Essential | Test pyramid, acceptance-criteria testability gate, deterministic harness specs, QA verification | `.agents/agents/qa-strategist.md` • `/qa-verify` |
| `bugfix-triage` | Proposed Essential (R3) | Defect normalization into deterministic Reproduction Packets, PII check, Tier 1–3 classification | `.agents/agents/bugfix-triage.md` • `/bugfix-triage-prep` |
| `deploy-ops` | Requested | Environment parity, CI/CD release gates, observability baselines, canary & rollback readiness | `.agents/agents/deploy-ops.md` • `/deploy-readiness` |
| `doc-steward` | Proposed Essential | Rule budgets (< 24 KB / 20k tokens), schema hygiene, link/consistency audits, review archiving | `.agents/agents/doc-steward.md` • `/doc-audit` |
| `implementer` *(Active Phase 4+)* | Phase 4+ Execution Role | Scoped Phase 4+ code/test authoring inside isolated workspaces strictly against accepted ADRs (`ADR-0002`–`ADR-0005`) | `.agents/agents/implementer.md` (`author != verifier` enforced) |

---

## 2. Detailed Boundaries, Tool Privileges & Exclusive Write Paths

| Role ID | Tool Privilege Tier | Exclusive Write Ownership | Explicitly Does NOT Do | Handoff Target |
|---|---|---|---|---|
| `coordinator` | Orchestration (`read_file`, `write_file`, `edit_file`, `manage_task`, `search_web`) | Gate checklists (`docs/planning/` gate logs), decomposition briefs | Author app code, override specialist vetoes, pick tech stack | Specialists or **Human** |
| `brainstorm` | Discovery Author (`read_file`, `write_file`, `edit_file`, `search_web`) | Discovery drafts in `docs/planning/` | Pick stack/vendors, finalize architecture, declare specs final | `coordinator` -> `architect` / `design` / `security-auditor` / `qa-strategist` |
| `design` | UX Author (`read_file`, `write_file`, `edit_file`, `search_web`) | `docs/design/**` | Choose frontend frameworks/CSS libs, remove security friction | `coordinator` -> `architect` / `security-auditor` / `qa-strategist` |
| `architect` | Architecture Author (`read_file`, `write_file`, `edit_file`, `search_web`) | `docs/architecture/**`, `docs/adr/ADR-*.md`, tech boundary sections in `docs/planning/` | Commit to stack pre-Phase 3, self-approve ADRs, write UI specs | `coordinator` -> `security-auditor` / `qa-strategist` / `deploy-ops` |
| `security-auditor` | **Read-Only Verifier** (`read_file`, `search_web`) | **None at tool level** (verdicts archived via `doc-steward` in `docs/security/` or `docs/reviews/sec-*.md`) | Edit app files/rules, implement fixes, waive High/Critical risks unilaterally | `coordinator` / `architect` / **Human** |
| `code-reviewer` | **Read-Only Verifier** (`read_file`, `search_web`) | **None at tool level** (verdicts archived via `doc-steward` in `docs/reviews/cr-*.md`) | Edit code while reviewing, self-approve own changes, skip QA/Security | `coordinator` / Author |
| `qa-strategist` | QA Author & Verifier (`read_file`, `write_file`, `edit_file`, `run_command`) | `docs/qa/**` (test strategy), `docs/reviews/qa-*.md` (Phase 4+) | Author production feature code, approve untested/flaky builds | `coordinator` / `bugfix-triage` / `deploy-ops` |
| `bugfix-triage` | Triage & Repro Author (`read_file`, `write_file`, `edit_file`, `run_command`) | `docs/qa/` repro packets & triage logs (jointly governed with `qa-strategist`) | Build Phase 0 auto-fix bots, push unreviewed fixes, process unredacted PII | `security-auditor` / `architect` / `coordinator` |
| `deploy-ops` | Ops Author & Gatekeeper (`read_file`, `write_file`, `edit_file`, `run_command`) | `docs/ops/**` | Choose cloud/CI vendors pre-Phase 3, deploy without upstream `PASS`, run unapproved prod cuts | `coordinator` -> **Human** |
| `doc-steward` | Governance Author (`read_file`, `write_file`, `edit_file`, `run_command`) | `README.md`, `AGENTS.md`, `GEMINI.md`, `.agents/rules/60-antigravity-hygiene.md`, `docs/workflow/ANTIGRAVITY_ARCHITECTURE.md`, `docs/reviews/*.md` archives | Alter technical/security decisions without ADR/specialist sign-off | `coordinator` |
| `implementer` *(Active Phase 4+)* | Scoped Builder (`read_file`, `write_file`, `edit_file`, `run_command` in `branch`/`share`) | Assigned `crates/`, `services/`, `apps/client_flutter/`, and `tests/` paths per work order | Modify `.agents/rules/`, `.agents/agents/`, `.agents/skills/`, CI security gates, or unapproved Tier-1 paths; self-approve reviews | `qa-strategist` + `code-reviewer` + `security-auditor` |

---

## 3. Cross-Phase RACI Matrix (Phases 0–5)

`R` = Responsible (produces artifact) • `A` = Accountable (gate sign-off / orchestration) • `C` = Consulted (mandatory review/input) • `I` = Informed

| Role | Phase 0: Workflow Foundation | Phase 1: Domain Discovery | Phase 2: Integrations | Phase 3: Arch & Stack Gates | Phase 4: Vertical Slice Build | Phase 5: Deploy & Ops |
|---|---|---|---|---|---|---|
| **Human Operator** | **A** (Phase 0 Accept) | **A** (Scope Sign-Off) | **A** (Vendor/PII Policy) | **A** (Stack Lock-In ADR) | **A** (Tier-1 / Risk Waivers) | **A** (Prod Go-Live) |
| `coordinator` | **A / R** | **A** | **A** | **A** | **A** | **A** |
| `brainstorm` | C | **R** | **R** (Need discovery) | I | I | I |
| `design` | C | **R** (User flows/Safety UX) | C (Async/Notification UX) | **C** | **C** (UI review) | I |
| `architect` | **R** (ADR-0001/Seams) | **C** (Domain boundaries) | **R** (Contracts) | **R** (Stack Matrix & ADRs) | **C** (Boundary checks) | C |
| `security-auditor` | **C** (Baselines) | **C / Veto** (Threat Model) | **C / Veto** (PII/AuthZ) | **C / Veto** (ADR audit) | **C / Veto** (Diff/SAST) | **C / Veto** (Hardening) |
| `code-reviewer` | **C** (Artifact audit) | C | C | **C** (ADR compliance) | **C / Veto** (PR Gate) | C |
| `qa-strategist` | **R** (QA/Repro Spec) | **C / Veto** (Testability) | **C / Veto** (Mockability) | **C / Veto** (Harness fit) | **R / Veto** (Test Suite) | **R / Veto** (Staging E2E) |
| `bugfix-triage` | **R** (R3 Intake/Tier Spec) | I | C (Error taxonomy) | **C** (R3 seam check) | **R** (R3 dry-run/triage) | **R** (Post-launch triage) |
| `deploy-ops` | **R** (Ops Baseline) | I | **C** (SLAs/Limits) | **C** (Ops/Cost fit) | **R** (CI/CD & Observability) | **R / Veto** (Release Gate) |
| `doc-steward` | **R** (Hygiene/Budgets) | C | C | C (ADR index) | C (Doc drift) | C (Runbook hygiene) |
| `implementer` *(Active Phase 4+)* | *Inactive* | *Inactive* | *Inactive* | *Inactive* | **R** (Code + Tests) | **R** (Hotfix support) |

---

## 4. Blocking Veto Matrix

Any `BLOCKED` verdict from a veto-holding role halts progression at the active Phase Gate until the defect is resolved or formally waived by the Human Operator:

| Veto Holder | Veto Scope | Lift Condition |
|---|---|---|
| `security-auditor` | Critical/High security, AuthN/AuthZ, moderation escalation, UGC, secret, or PII/redaction findings | Author remediates & re-verifies `PASS`, **or** Human Operator signs an explicit Risk-Acceptance ADR. |
| `code-reviewer` | Boundary violations, unapproved stack lock-in, missing error/observability hooks, missing test evidence | Author fixes findings & independent re-review passes. |
| `qa-strategist` | Untestable acceptance criteria, unmockable integrations, missing repro packet, failing or flaky tests | Requirement/contract/code fixed & deterministic test pass verified. |
| `architect` | Cyclic dependencies, broken bounded contexts, violated R3 modular seams | Design/code aligned with accepted ADR or new ADR approved. |
| `design` | WCAG accessibility failures or unsafe/deceptive moderation UX | Flow updated and re-verified (`security-auditor` consulted if friction changes). |
| `bugfix-triage` | Missing deterministic repro packet, unredacted PII in logs, or ineligible Tier-1/P0 auto-fix routing | Repro packet completed, PII redacted, or ticket routed to Human. |
| `deploy-ops` | Missing rollback procedure, missing health/observability baseline, or failed upstream QA/Security/Review gates | Operational gap closed & staging checks verified. |
| `doc-steward` | Rule file >= 24 KB, `always_on` budget overflow, reserved agent name collision, deprecated `.agents/workflows/`, or Phase-scope/ADR hygiene violations | Hygiene violation removed and `/doc-audit` passes. |
