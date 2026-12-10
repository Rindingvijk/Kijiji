---
name: bugfix-triage-prep
description: Normalizes defect reports into deterministic R3 Reproduction Packets, validates PII redaction, and classifies Blast-Radius Tiers 1-3. Use when triaging bugs or auditing R3 automated bug-fix readiness.
---
# Bug-Fix Triage & R3 Readiness Prep

Standard operating procedure for `bugfix-triage` to normalize defects into deterministic Reproduction Packets and enforce R3 safety boundaries (`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`).

## Required Inputs
- Defect report, failing test/CI output, or sanitized telemetry excerpt.
- `docs/AUTOMATED_BUGFIX_PREREQUISITES.md` and `docs/qa/TEST_STRATEGY_AND_REPRO_SPEC.md`.

## Step-by-Step Procedure
1. **Enforce Phase 0 Boundary:**
   - In Phases 0–3, use this workflow only for dry-run specification validation and template audits—never create automated patching scripts or webhook bots.
2. **Screen for PII & Security Risks First:**
   - Inspect incoming logs/payloads for unredacted PII or credentials. If found, halt triage immediately and escalate to `security-auditor`.
   - If the defect involves AuthN, AuthZ, privilege escalation, data corruption, billing, or a P0 outage, mark `auto_fix_eligibility: HITL_REQUIRED` and route to `security-auditor` / Human Operator.
3. **Classify Blast-Radius Tier (R3.4):**
   - `Tier 1` (Auth, AuthZ, Crypto, Payments, DB Migrations, `.agents/rules/`, CI Security Gates) -> **Human-only**.
   - `Tier 2` (Core Domain Modules) -> **Strict multi-agent + Human review**.
   - `Tier 3` (Isolated Leaf / UI / Docs) -> **Eligible for scoped remediation once Phase 4/5 R3 gates are active**.
4. **Construct Deterministic Reproduction Packet (R3.1 / R3.2):**
   - Populate: `issue_id`, `severity`, `module_boundary`, `build_commit_sha`, `telemetry_refs` (`trace_id`, `error_code`), `seeded_fixture_state`, `reproduction_steps`, `expected_vs_actual`, and `blast_radius_tier`.
   - Verify *"No reproduction test, no fix"*: confirm deterministic failure reproduction before allowing remediation work.
5. **Handoff to Next Role:**
   - Route verified packets to `coordinator` (or `architect` if cross-boundary defect) with explicit `ELIGIBLE` or `HITL_REQUIRED` status.

## Outputs & Gate Criteria
- Normalized Reproduction Packet conforming to `docs/qa/TEST_STRATEGY_AND_REPRO_SPEC.md`.
- **Gate Check:** Zero unredacted PII, Tier 1–3 classified, deterministic repro confirmed, and Phase 0–3 deferred-scope rules respected.
