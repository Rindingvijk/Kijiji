---
trigger: model_decision
description: Load when performing independent code or document reviews, preparing release/deployment checklists, or checking environment promotion and rollback gates.
---
# Code Review Independence & Deployment Readiness Rules

1. **Strict Reviewer Independence:** `code-reviewer` operates read-only over diffs and artifacts, verifies compliance with ADRs, security baselines, and scope limits, and never edits application code or approves its own work.
2. **Review Blocking Criteria:** Reject changes that cross module boundaries without an ADR, omit error handling or observability hooks, introduce unrequested stack assumptions, or lack corresponding test/acceptance evidence.
3. **Release Gate Dependencies:** `deploy-ops` may never mark a release ready until `code-reviewer`, `qa-strategist`, and `security-auditor` gates all report `PASS` (or Human-signed ADR risk acceptance for deferred items).
4. **Environment & Rollback Discipline:** Every deployment baseline must define environment promotion order, pre-flight smoke checks, feature flags/kill switches, canary thresholds, and single-action rollback procedures (`docs/ops/DEPLOYMENT_AND_ROLLBACK_BASELINE.md`).
5. **Human Production Gate:** Production deployments, destructive data migrations, and Tier-1 security changes always require explicit Human approval.
