# Automated Bug-Fixing Prerequisites Specification (R3)

> **Deferred-Scope Statement — Foundation Spec Only (Zero Premature Implementation):**
> This document defines the concrete architectural, observability, testing, workflow, and safety prerequisites required so `Project_Communty_App` can support agent-assisted automated bug fixing in later phases (**Phase 4–5+**). **No automated bug-fixing bots, webhook listeners, patch scripts, telemetry collectors, or CI workflow files are implemented in Phase 0.**

---

## 1. Purpose & Core Principle

Automated bug fixing fails dangerously when bolted onto an unstructured codebase. By designing R3 prerequisites into **Phase 1–3 planning**, **Phase 3 stack selection**, and the **Phase 4 Walking Skeleton**, future bug-fixing agents operate inside deterministic, verifiable, and blast-radius-bounded guardrails rather than guessing over noisy logs or modifying sensitive security paths.

---

## 2. The Eight Concrete R3 Prerequisites

### R3.1 Machine-Readable Bug / Issue Intake Contract & Eligibility Rules
Every defect entering automated triage MUST conform to a structured intake schema (YAML frontmatter + Markdown or JSON payload normalized by `bugfix-triage` via `/bugfix-triage-prep`):

| Field | Required | Description & Constraints |
|---|---|---|
| `issue_id` | Yes | Unique canonical identifier (e.g., `BUG-0042`). |
| `severity` | Yes | `P0` (Critical Outage), `P1` (Major), `P2` (Standard), `P3` (Minor). |
| `module_boundary` | Yes | Bounded context or module identifier mapped in Phase 3 architecture. |
| `build_commit_sha` | Yes | Exact commit/build where the defect was observed. |
| `reproduction_steps` | Yes | Minimal deterministic steps, inputs, and seeded fixture state. |
| `expected_vs_actual` | Yes | Objective assertion comparing expected contract vs. observed failure. |
| `telemetry_refs` | Yes | `trace_id`, typed `error_code`, and **PII-redacted** log/stack excerpt. |
| `blast_radius_tier` | Yes | `Tier 1`, `Tier 2`, or `Tier 3` per Pillar R3.4. |
| `auto_fix_eligibility` | Yes | `ELIGIBLE` or `HITL_REQUIRED` with explicit exclusion reason. |

**Mandatory Eligibility Rules:**
- **Eligible for future agent remediation:** Deterministic `P2`/`P3` regressions confined to `Tier 3` (or bounded `Tier 2` with Human review) that have a verified failing reproduction test.
- **Strictly Excluded (`HITL_REQUIRED`):** `P0` production outages, any security/AuthN/AuthZ/moderation-escalation bug, data corruption or migration failures, billing/payment defects, unredacted PII exposure, and non-deterministic/flaky failures lacking a reproducer.

---

### R3.2 Deterministic Reproduction & Local Test Harness
**Core Rule: *"No reproduction test, no fix."***
Future Phase 3 stack selection and Phase 4 Walking Skeleton MUST guarantee:
1. **Injected Non-Determinism:** Clocks/time, UUID/ID generation, randomness, and external API calls sit behind replaceable interfaces so tests run deterministically offline.
2. **Seeded Ephemeral Fixtures:** Local test execution spins up isolated, seeded state per test run with zero shared mutable state or live external calls.
3. **Single-Command Deterministic Execution:** One documented workspace command runs targeted unit/integration tests and another runs the full verification suite, emitting machine-readable pass/fail results.
4. **Fast Feedback Loop:** Targeted module tests execute rapidly in local agent sandboxes so agents iterate on red->green regression tests within bounded compute budgets.

---

### R3.3 Observability, Telemetry & Structured Logging + PII Redaction
Future application runtime (Phase 4+) MUST emit structured telemetry engineered for safe agent consumption:
1. **End-to-End Correlation:** Propagate `correlation_id` / `trace_id` across client requests, backend handlers, async jobs, and external integration calls.
2. **Structured Log Schema:** Every error/warning log emits machine-parseable fields: `timestamp`, `level`, `module`, `trace_id`, `error_code`, `commit_sha`, and sanitized context.
3. **Typed Error Taxonomy:** Domain and integration errors use stable, documented error codes mapped cleanly to owning modules (`module_boundary`), avoiding opaque generic catch-alls.
4. **Mandatory PII & Secret Redaction Gate:** A dedicated redaction layer strips emails, IPs, auth tokens, session cookies, private messages, and credentials **before** telemetry is stored or exposed to any agent. If `bugfix-triage` ever encounters unredacted PII, triage halts immediately and escalates to `security-auditor`.

---

### R3.4 Modular Boundaries & Blast-Radius Tiers (1–3)
Phase 3 architecture MUST enforce acyclic module boundaries, explicit public interfaces, and schema-first API/event/DB contracts verified by contract tests. Every file path in the future repository maps to one of three Blast-Radius Tiers:

| Tier | Covered Paths / Capabilities | Allowed Agent Action | Approval Requirement |
|---|---|---|---|
| **Tier 1 (Critical / Immutable)** | AuthN, AuthZ, RBAC/moderation privilege logic, cryptography, billing, DB schema migrations, `.agents/rules/`, `.agents/agents/`, `.agents/hooks.json`, CI security gates | **Read-only for automated bug-fix agents** (zero autonomous edits) | **Human-only** authorship & security sign-off |
| **Tier 2 (Core Domain)** | Community posts, feeds, notifications, search indexing, integration adapters | Scoped bug-fix proposal in isolated worktree (`branch`/`share`) | Mandatory `qa-strategist` + `code-reviewer` + `security-auditor` + **Human** merge approval |
| **Tier 3 (Isolated Leaf / UI / Docs)** | Pure utility modules, isolated presentation states, documentation/fixtures | Eligible for bounded automated fix PRs (subject to diff-size cap) | Mandatory CI gates + `qa-strategist` + `code-reviewer` (`PASS`) + policy-defined review |

**Diff-Size Guardrail:** Automated bug-fix PRs MUST stay within strict file-count and line-change caps configured in Phase 4; fixes exceeding the cap escalate to `architect` + Human.

---

### R3.5 CI/CD Verification Gates
Automated bug-fix PRs in Phase 4+ MUST pass stricter gates than ad-hoc scripts:
1. Formatting, linting, and strict static type checks clean.
2. SAST, dependency vulnerability, and secret-detection scans clean.
3. Newly added **failing-then-passing regression test** linked to `issue_id`.
4. Full regression test suite passing + multi-run flakiness check on the new regression test.
5. Independent R1 multi-agent verification (`qa-strategist`, `code-reviewer`, and `security-auditor` for any Tier-2/security-adjacent boundary) confirming `author != verifier`.

---

### R3.6 Rollback, Canary & HITL Approval Thresholds
1. **Zero Unattended Merges to Protected Branches:** Automated agents NEVER push directly to `main` or deploy straight to production.
2. **Mandatory HITL Escalation Triggers:**
   - Retry budget exhausted (max **2–3 fix attempts** per ticket).
   - Diff exceeds Blast-Radius Tier file/LOC limits or touches Tier-1 paths.
   - Reproduction test proves flaky across repeated runs.
   - Ambiguous root cause spanning multiple bounded contexts (`architect` escalation).
3. **Release Safety:** Production releases require immutable build artifacts, feature flags / kill switches, staged or canary rollout, and a tested single-action rollback triggered automatically or manually on SLO degradation (`docs/ops/DEPLOYMENT_AND_ROLLBACK_BASELINE.md`).

---

### R3.7 Agent Permissions, Sandboxing & Immutable Protected Paths
Enforced via Antigravity workspace policies and the Phase 4+ `.agents/hooks.json` blueprint (`docs/workflow/HOOKS_AND_SANDBOX_BLUEPRINT.md`):
1. **Isolated Worktrees Only:** Each bug-fix attempt runs in an ephemeral `git` worktree (`workspace: "branch"`).
2. **Hermetic Local Sandbox:** Zero network access to production databases, live member PII, or production secrets; external integrations use Phase 2 local mocks.
3. **Immutable Protected Paths:** `PreToolUse` hooks block automated agents from modifying `.agents/rules/`, `.agents/agents/`, `.agents/hooks.json`, CI security configs, or Tier-1 paths.
4. **Resource Caps:** Strict per-ticket time, retry, and token limits prevent runaway agent loops.

---

### R3.8 Post-Fix Regression & Audit Trail
Every future bug-fix PR and merge MUST record an immutable audit trail:
- Traceability chain: `issue_id -> Reproduction Packet -> Agent Run ID -> Branch/Commit SHA -> Failing-Then-Passing Test ID -> CI Run -> Verifier Verdicts (QA/CR/Security) -> Release/Rollback Ref`.
- Structured **Fix Handoff Report** summarizing root cause, minimal diff rationale, before/after test output, blast-radius check, and rollback steps.
- Operational metrics (reopen rate, escalation rate, false-positive rate) tracked over time before expanding Tier-3 autonomy.

---

## 3. Cross-Phase R3 Readiness Checklist

Before enabling any automated bug-fixing workflow in Phase 5+, ALL items across Phases 1–5 MUST be checked `PASS`:

| Phase | Mandatory R3 Gate Item | Owner |
|---|---|---|
| **Phase 1** | Structured error taxonomy, `trace_id` observability, and PII redaction included in NFR baseline. | `architect` / `security-auditor` |
| **Phase 2** | Every external integration contract specifies deterministic local mocks and failure-mode simulation. | `architect` / `qa-strategist` |
| **Phase 3** | Stack Evaluation Matrix scores static typing, deterministic test runners, and modular boundaries; Tier 1–3 map published. | `architect` / `qa-strategist` |
| **Phase 4** | Single-command deterministic test/lint/typecheck active in CI; PII redaction verified; `.agents/hooks.json` protects Tier-1 paths; synthetic R3 dry-run succeeds. | `deploy-ops` / `bugfix-triage` / `security-auditor` |
| **Phase 5** | Canary + single-action rollback verified; sanitized telemetry pipeline operational; HITL escalation tested. | `deploy-ops` / `coordinator` / **Human** |
