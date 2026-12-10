# Phase 1 Discovery Template — Requirements & Community Domain

> **Instructions:** Instantiate this template during Phase 1 via `/orchestrate` and `/brainstorm-session`. Keep all specifications **technology-stack-open** (zero framework, database, or vendor commitments). Every requirement must include measurable acceptance criteria for `qa-strategist` review.

---

## 1. Community Purpose & Scope
- **Community Mission & Audience:** `<Describe who joins and why>`
- **Core Value Loop:** `<Create -> Discover -> Discuss -> Moderate -> Retain>`
- **MVP Boundaries (In Scope vs. Explicitly Deferred):**
  - *In Scope (MVP):*
  - *Deferred (Post-MVP):*

---

## 2. Member Personas & Trust Tiers

| Persona / Role | Goals | Permissions & Capabilities | Abuse / Risk Surface |
|---|---|---|---|
| Anonymous Visitor | | | |
| New Member (Unverified / Probation) | | | |
| Established Member | | | |
| Community Moderator | | | |
| System Administrator | | | |

---

## 3. Core Community Workflows & Functional Requirements

| Req ID | Workflow / Capability | User Story & Trigger | Observable States (`default/loading/empty/error/denied/rate-limited`) | Acceptance Criteria (Pass/Fail) | Priority (`MVP/Later`) |
|---|---|---|---|---|---|
| `FR-001` | Onboarding & Identity | | | | |
| `FR-002` | Posting / Content Creation | | | | |
| `FR-003` | Discovery / Feed / Search | | | | |
| `FR-004` | Comments / Reactions / Threads | | | | |
| `FR-005` | Reporting / Blocking / Moderation Queue | | | | |
| `FR-006` | Notifications & Preferences | | | | |

---

## 4. Non-Functional Requirements (NFRs) & R3 Baselines

| Category | Target / Constraint (Stack-Neutral) | Verification Method | R3 Link |
|---|---|---|---|
| **Latency & Responsiveness** | `<e.g., p95 read/write targets>` | | |
| **Scale & Concurrency** | `<Expected active members, peak requests>` | | |
| **Availability & Recovery** | `<RTO / RPO targets>` | | |
| **Accessibility (WCAG)** | `<Target level, keyboard & screen-reader parity>` | | |
| **Privacy & GDPR/Deletion** | `<Data export, account deletion, retention windows>` | | |
| **Observability & Telemetry** | `trace_id` propagation, structured error taxonomy, PII redaction | | R3.3 |
| **Testability & Determinism** | Isolated fixtures, injectable clocks/randomness/external I/O | | R3.2 |

---

## 5. Community Trust, Safety & Abuse Posture
*(Cross-reference `docs/security/SECURITY_BASELINES.md` and `docs/design/DESIGN_AND_SAFETY_PRINCIPLES.md`)*
- **Abuse Vectors Identified:** `<Spam/bots, harassment, coordinated brigading, malicious uploads, moderator compromise>`
- **Moderation & Appeals Workflow:** `<Triage queue, escalation, audit log, reporter privacy>`
- **Rate-Limiting & Friction Rules:** `<Where anti-abuse friction applies>`

---

## 6. Open Questions & Multi-Role Framing Sign-Off

| Question ID | Open Question | Assigned Owner | Target Resolution Gate |
|---|---|---|---|
| `OQ-001` | | | |

- **`brainstorm` Handoff:** `Status` • `Notes`
- **`design` Review (`/design-critique`):** `PASS / BLOCKED`
- **`security-auditor` Review (`/security-review`):** `PASS / BLOCKED`
- **`qa-strategist` Testability Review (`/qa-verify`):** `PASS / BLOCKED`
- **`architect` Boundary Check:** `PASS / BLOCKED`
