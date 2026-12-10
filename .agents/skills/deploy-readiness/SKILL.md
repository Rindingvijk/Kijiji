---
name: deploy-readiness
description: Audits environment promotion gates, observability baselines, canary checks, and rollback readiness before staging or production release. Use during Phase 2-3 ops reviews and Phase 5 release readiness checks.
---
# Deployment & Rollback Readiness Gate

Standard operating procedure for `deploy-ops` to validate operational readiness, release gates, and rollback safety across Phases 2–5.

## Required Inputs
- `docs/ops/DEPLOYMENT_AND_ROLLBACK_BASELINE.md`, Phase 2 Integration SLAs, Phase 3 Architecture ADRs, and upstream gate verdicts (`code-reviewer`, `qa-strategist`, `security-auditor`).

## Step-by-Step Procedure
1. **Verify Upstream Mandatory Gates:**
   - Confirm `code-reviewer`, `qa-strategist`, and `security-auditor` have all issued `PASS` (or Human-signed ADR risk acceptance). Stop immediately if any upstream gate is `BLOCKED`.
2. **Audit Environment & Configuration Readiness:**
   - Verify stack-neutral operational prerequisites: environment parity (dev/staging/prod), secret injection without repo credentials, health/readiness probes, and migration reversibility.
3. **Audit Observability & Alerting Baseline:**
   - Confirm structured logs (`trace_id`, `error_code`, `commit_sha`), SLO error-rate/latency metrics, and PII redaction are active before traffic promotion.
4. **Verify Canary, Feature-Flag & Rollback Plan:**
   - Confirm staged/canary promotion thresholds, kill-switch toggles, and tested single-action rollback steps (`R3.6`).
5. **Request Human Production Sign-Off:**
   - Compile Release Readiness Report (`READY_FOR_HUMAN_APPROVAL` or `BLOCKED`) and hand off to `coordinator` -> Human Operator. Never execute production cutover unattended.

## Outputs & Gate Criteria
- Release Readiness Report / Checklist in `docs/ops/` handed to `coordinator` and Human Operator.
- **Gate Check:** Upstream gates green, rollback steps verified, observability active, and explicit Human approval queued for prod.
