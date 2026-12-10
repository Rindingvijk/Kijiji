---
name: brainstorm-session
description: Facilitates structured divergent and convergent discovery for community dynamics, user journeys, MVP boundaries, and integration needs without locking in a tech stack. Use during Phase 1–2 discovery or when exploring new community features.
---
# Brainstorm Session

Standard operating procedure for `brainstorm` to explore product, community, and integration possibilities systematically before architecture or stack selection.

## Required Inputs
- Problem statement or phase objective (e.g., Phase 1 Community Discovery or Phase 2 Integration Needs).
- Reference templates: `docs/planning/PHASE_1_DISCOVERY_TEMPLATE.md` or `docs/planning/PHASE_2_INTEGRATIONS_TEMPLATE.md`.
- Domain guardrails: `docs/security/SECURITY_BASELINES.md` and `docs/design/DESIGN_AND_SAFETY_PRINCIPLES.md`.

## Step-by-Step Procedure
1. **Frame Scope & Constraints:**
   - Confirm docs-only and **tech-stack-open** invariants (no language, framework, database, or vendor selection).
   - Identify target community scope (member types, moderation tiers, core interaction loops).
2. **Divergent Exploration (Options & Dynamics):**
   - Generate at least 2–3 distinct product/workflow options per problem area rather than jumping to the first solution.
   - Explicitly brainstorm community trust & safety dynamics: onboarding friction vs. spam prevention, reporting incentives, moderation scale, and privacy expectations.
3. **Convergent Structuring (MVP vs. Deferred):**
   - Group outputs into: (a) Core Member Personas, (b) Primary Community Loops, (c) MVP Must-Haves vs. Later-Phase Capabilities, and (d) Non-Functional Needs (scale, latency, accessibility, observability).
4. **Capture Open Questions & Assumptions:**
   - Log every unresolved product, legal/privacy, or integration question with a proposed owner (`architect`, `design`, `security-auditor`, `qa-strategist`, or Human).
5. **Prepare Artifact Handoff:**
   - Write outputs into the designated `docs/planning/` discovery document and produce a structured handoff to `coordinator`.

## Outputs & Gate Criteria
- Updated discovery artifact in `docs/planning/` with stack-neutral capability descriptions, prioritized MVP scope, and open questions.
- **Gate Check:** Zero technology lock-in statements; every proposed core flow identifies safety/abuse considerations and routes to `architect`, `design`, `security-auditor`, and `qa-strategist` for framing review.
