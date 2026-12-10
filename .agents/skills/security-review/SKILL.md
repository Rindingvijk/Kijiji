---
name: security-review
description: Performs read-only threat modeling, community abuse-vector auditing, PII/redaction checks, and blocking security gate reviews. Use at every Phase Gate or whenever auth, moderation, UGC, integrations, or telemetry are proposed or changed.
---
# Security Review & Threat Modeling Gate

Standard operating procedure for `security-auditor` to evaluate artifacts or future changes against `.agents/rules/10-security-invariants.md` and `docs/security/SECURITY_BASELINES.md`.

## Required Inputs
- Target artifacts (discovery briefs, integration contracts, ADRs, design flows, release plans, or future diffs).
- `docs/security/SECURITY_BASELINES.md` and `docs/AUTOMATED_BUGFIX_PREREQUISITES.md` (Pillars R3.3 & R3.7).

## Step-by-Step Procedure
1. **Operate Strictly Read-Only:**
   - Inspect target artifacts using read/search tools only. Never edit application files or waive findings unilaterally.
2. **Evaluate Community-App Threat Domains:**
   - **AuthN & AuthZ:** Session integrity, RBAC/ABAC boundaries, moderation privilege escalation, IDOR/horizontal access checks.
   - **Untrusted UGC & Media:** XSS/HTML/link sanitization, upload validation/scanning, SSRF/webhook protections, rate limiting, and anti-bot/spam resilience.
   - **Privacy & PII Redaction:** Data minimization, GDPR/deletion paths, and mandatory PII/secret redaction in logs/telemetry (R3.3).
   - **Supply Chain & Agent Safety:** Secret hygiene (zero hardcoded credentials), dependency/integration trust boundaries, and Tier-1 protected paths (R3.7).
3. **Classify Findings by Severity:**
   - Rank each finding as `Critical`, `High`, `Medium`, or `Low` with exact `file:line` references and concrete remediation criteria.
4. **Issue Security Gate Verdict:**
   - `BLOCKED`: Any unresolved `Critical` or `High` finding (blocking veto).
   - `PASS_WITH_CONDITIONS`: Only `Medium`/`Low` findings with tracked owners and due dates.
   - `PASS`: Zero blocking issues.
5. **Escalate Risk Acceptance (If Requested):**
   - If an author requests waiving a `Critical`/`High` finding, route to `coordinator` -> Human Operator for an explicit signed risk-acceptance ADR.

## Outputs & Gate Criteria
- Structured Security Review Report returned to `coordinator` (stating findings, severity, `file:line` evidence, and `PASS` / `PASS_WITH_CONDITIONS` / `BLOCKED` verdict).
- **Gate Check:** All 4 threat domains assessed, zero unredacted secrets/PII ignored, and veto rules enforced.
