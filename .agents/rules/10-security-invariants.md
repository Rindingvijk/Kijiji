---
trigger: always_on
---
# Non-Negotiable Security & Trust Invariants

1. **Secret & Credential Hygiene:** Never write real API keys, tokens, passwords, private keys, or production connection strings into documentation, templates, rules, or future source files. Use explicit placeholder tokens (e.g., `<REDACTED_SECRET>`).
2. **PII & Log Redaction Boundary:** Community member PII (emails, IPs, auth tokens, private messages, moderation reports) must never appear in unredacted logs, telemetry, or agent context. All future bug-fix telemetry must pass PII redaction before reaching any agent (`docs/AUTOMATED_BUGFIX_PREREQUISITES.md` Pillar R3.3).
3. **Least-Privilege Access & Moderation Boundaries:** Design every feature and integration with explicit Authentication (AuthN), Authorization (AuthZ), and role-scoped moderation permissions. Prevent horizontal/vertical privilege escalation by default.
4. **Untrusted User-Generated Content (UGC):** Treat all community posts, comments, profiles, links, and uploaded media as untrusted input requiring validation, sanitization, rate limiting, and abuse controls.
5. **Security Veto Authority:** `security-auditor` holds a blocking veto over High/Critical security, privacy, or community-abuse risks at every Phase Gate. A Security veto cannot be overridden silently; waiving residual risk requires an explicit Human-approved ADR.
6. **Immutable Protected Paths (Future R3 Guardrail):** Automated build or bug-fix agents must never modify `.agents/rules/`, `.agents/agents/`, CI security checks, or Tier-1 Auth/AuthZ/Crypto/Migration files without explicit Human approval.
