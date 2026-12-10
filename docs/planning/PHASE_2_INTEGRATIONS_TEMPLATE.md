# Phase 2 Integrations & External Services Discovery Template

> **Instructions:** Instantiate this template during Phase 2 after Phase 1 Gate passes. Define **capability contracts**—not specific SaaS vendors or SDKs. Every integration boundary must define failure degradation, PII classification, and a deterministic local mock strategy (R3.2).

---

## 1. Integration Capability Inventory

| Cap ID | Capability Domain | Needed in MVP? | Functional Purpose | Data Direction (`In/Out/Bi`) | PII / Sensitivity Class |
|---|---|---|---|---|---|
| `INT-01` | Identity / Authentication / Email Verification | | | | |
| `INT-02` | Transactional Email / Push Notifications | | | | |
| `INT-03` | Media / File Storage & Malware/Safety Scanning | | | | |
| `INT-04` | Search & Indexing | | | | |
| `INT-05` | Real-Time Updates / Presence | | | | |
| `INT-06` | Content Moderation / Anti-Spam Signals | | | | |
| `INT-07` | Observability / Telemetry Sink (PII-Redacted) | | | | |
| `INT-08` | Webhooks / External Inbound Events | | | | |

---

## 2. Vendor-Neutral Integration Contract Specification
*(Repeat this block for every active `INT-XX` capability.)*

### Capability: `INT-XX — <Capability Name>`
- **Boundary Owner (`architect`):** `<Owning module/bounded context>`
- **Input / Output Contract:** `<Logical fields, schema validation rules, max payload size>`
- **Consistency & Idempotency:** `<Idempotency key requirement, retry/backoff policy, dead-letter handling>`
- **SLAs & Rate Limits:** `<Timeout budget, throughput expectations, burst behavior>`
- **Failure & Graceful Degradation Mode:** `<What the user sees when this external service is down or slow>`
- **Security & Privacy Controls (`security-auditor`):**
  - *PII Fields Transmitted:* `<List or "None">`
  - *Redaction / Minimization:* `<What must be stripped before logging or sending>`
  - *Auth / Signature Verification:* `<Inbound webhook verification / outbound credential isolation>`
- **Local Deterministic Mock & Test Strategy (`qa-strategist` / R3.2):**
  - *Offline Mock Interface:* `<How local dev and CI simulate success, latency, rate limits, and failures deterministically>`
  - *Contract Test Coverage:* `<Schema & error-taxonomy assertions>`

---

## 3. PII Data-Flow & Exit-Portability Summary

| Integration | PII Stored Externally? | Deletion / Retention Propagation | Vendor Lock-In Mitigation (Adapter Boundary) |
|---|---|---|---|
| `INT-01` | | | |

---

## 4. Phase 2 Multi-Role Review Sign-Off
- **`architect` Contract Check:** `PASS / BLOCKED`
- **`security-auditor` PII & Auth Review:** `PASS / BLOCKED`
- **`qa-strategist` Mockability & Determinism Review:** `PASS / BLOCKED`
- **`deploy-ops` SLA & Secret/Ops Review:** `PASS / BLOCKED`
