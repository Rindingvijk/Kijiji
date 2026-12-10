---
trigger: glob
globs: "**/docs/architecture/**, **/docs/adr/**, **/docs/planning/**"
---
# Architecture, Planning & ADR Standards

1. **Stack-Neutral Capability Framing:** In Phases 0–2, express system boundaries, data ownership, and integration contracts using capability descriptors (latency, consistency, idempotency, mockability, PII class) rather than vendor or framework names.
2. **ADR Lifecycle Discipline:** Use `docs/adr/ADR-0000-template.md` with sequential IDs (`ADR-XXXX-short-kebab-title.md`) and explicit statuses (`Proposed`, `Accepted`, `Deferred`, `Superseded`, `Deprecated`). Tech-stack ADRs created before Phase 3 must use `Deferred` status.
3. **Mandatory R3 Architectural Seams:** Every proposed boundary, integration contract, or stack evaluation must explicitly address future automated bug-fix readiness:
   - Deterministic, mockable external interfaces (clocks, randomness, third-party APIs).
   - Typed/coded error taxonomy and end-to-end `trace_id` / `correlation_id` propagation.
   - Acyclic module boundaries compatible with Blast-Radius Tiers 1–3.
4. **Multi-Perspective Gate Sign-Off:** Architectural specs and Phase 3 stack ADRs require review from `security-auditor`, `qa-strategist`, `deploy-ops`, and `design` (where UX-facing) before `coordinator` marks a gate `PASS`.
