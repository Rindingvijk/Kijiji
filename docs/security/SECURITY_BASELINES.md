# Community App Security & Trust-and-Safety Baselines

> **Stack-Neutral Baseline:** Owned by `security-auditor` (read-only gatekeeper) in coordination with `architect` and `design`. Applies across Phases 1–5 without assuming specific auth providers, databases, or frameworks.

---

## 1. Community-Specific Threat Domains

| Threat Domain | Key Risks in a Community App | Mandatory Baseline Control | Phase Gate |
|---|---|---|---|
| **AuthN & Session Integrity** | Credential stuffing, session hijacking, weak verification, account takeover | Rate-limited auth endpoints, strong session expiration/revocation, MFA-ready boundaries, secure passwordless/credential flows | Phase 1–4 |
| **AuthZ & Moderation Escalation** | IDOR on private posts/DMs, horizontal access bypass, privilege escalation to Moderator/Admin | Default-deny policy checks at every domain boundary; explicit RBAC/ABAC verification; immutable audit logs on moderator actions | Phase 1–4 |
| **Untrusted User-Generated Content (UGC)** | Stored/reflected XSS, HTML/script injection, malicious links, markdown/rich-text abuse | Strict input validation, output encoding/sanitization, safe link handling, zero raw HTML trust | Phase 1–4 |
| **Spam, Bots & Coordinated Abuse** | Mass account creation, brigading, flood posting, automated scraping | Progressive trust tiers (probation limits for new members), per-action rate limits, abuse signal hooks (`INT-06`) | Phase 1–3 |
| **Media & File Upload Safety** | Polyglot payloads, oversized DoS uploads, EXIF/GPS PII leakage, SSRF via remote URLs | Size/MIME/magic-byte validation, async malware/content scanning, EXIF metadata stripping, isolated media origin, SSRF egress blocks | Phase 2–4 |
| **Privacy, PII & GDPR Compliance** | Exposed member emails/IPs, leaked reporter identities, unredacted logs, orphaned deleted data | Data minimization, reporter anonymity on moderation tickets, verifiable export/deletion workflows, **mandatory PII redaction before telemetry reaches agents (R3.3)** | Phase 1–5 |
| **Secrets & Supply Chain Hygiene** | Hardcoded API keys, compromised third-party packages, over-privileged integrations | Zero repo secrets, secret-scanning in CI, least-privilege integration tokens, dependency vulnerability gates (R3.5) | Phase 0–5 |

---

## 2. Security Veto & Risk-Acceptance Rules
1. Any **Critical** or **High** finding in discovery threat models, integration PII flows, Phase 3 ADRs, or Phase 4+ diffs triggers an automatic `BLOCKED` Security Gate verdict.
2. `security-auditor` never waives Critical/High risks unilaterally; formal risk acceptance requires a Human-signed ADR recording compensating controls and expiration review date.
3. For R3 future automated bug fixing: **zero security/AuthN/AuthZ/moderation-escalation/PII defects may enter autonomous fix queues (`HITL_REQUIRED` always).**
