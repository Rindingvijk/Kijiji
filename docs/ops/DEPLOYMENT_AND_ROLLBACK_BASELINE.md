# Deployment, Observability & Rollback Baseline

> **Stack-Neutral Baseline:** Owned by `deploy-ops`. Defines operational readiness, environment promotion, observability, canary thresholds, and rollback prerequisites across Phases 2–5 without locking in cloud or CI/CD vendors prior to Phase 3.

---

## 1. Environment Promotion Pipeline (Stack-Neutral)
Every future deployment moves strictly sequentially through isolated environments:
1. **Local / Ephemeral Sandbox:** Offline-capable dev & deterministic R3 test execution using mocked integrations and seeded synthetic data (zero prod PII/secrets).
2. **CI Verification Environment:** Runs formatting, linting, strict static typing, SAST/secret/dependency scans, unit/contract tests, and multi-run flakiness checks (`R3.5`).
3. **Staging (Pre-Production):** Mirrors production topology with synthetic/anonymized data; executes smoke tests, schema migration dry-runs, E2E critical journeys, and rollback verification.
4. **Production:** Immutable build artifacts only; promoted via staged/canary rollout **only after** `code-reviewer`, `qa-strategist`, `security-auditor`, and **Human Operator** approve.

---

## 2. Observability & Health Prerequisites (Supporting R3.3)
Before staging or production traffic is served:
- **Health & Readiness Probes:** Every runtime service exposes deterministic liveness and dependency-aware readiness endpoints.
- **Structured Telemetry:** Emit structured logs (`timestamp`, `level`, `module`, `trace_id`, `error_code`, `commit_sha`) with **mandatory PII & secret redaction** prior to log ingestion.
- **Golden SLO Signals:** Track request latency (p50/p95/p99), error rate by `error_code`, saturation, queue depth, and moderation/auth failure spikes.

---

## 3. Canary, Feature Flags & Single-Action Rollback (R3.6)
1. **Immutable Artifacts & Reversible Migrations:** Every release deploys an immutable versioned artifact. Database/schema changes MUST follow expand-and-contract patterns so code rollback does not corrupt data.
2. **Feature Flags & Kill Switches:** High-risk community features, external integrations, and automated moderation actions sit behind runtime kill switches.
3. **Canary Thresholds:** Staged rollouts monitor error-rate, latency SLOs, and AuthN/AuthZ failure anomalies over a defined soak window; breaches halt promotion automatically.
4. **Single-Action Rollback:** Maintain a documented, rehearsed single-action rollback path restoring the prior known-good artifact without manual emergency patching.

---

## 4. Production Release Gate Checklist (`deploy-ops`)
- [ ] `code-reviewer` Gate: `PASS`
- [ ] `qa-strategist` Staging E2E & Regression Gate: `PASS`
- [ ] `security-auditor` Gate (SAST, secrets, PII redaction, threat controls): `PASS`
- [ ] Reversible migration & single-action rollback verified in Staging
- [ ] SLO dashboards & alert thresholds active
- [ ] **Human Operator** explicit production Go-Live sign-off recorded
