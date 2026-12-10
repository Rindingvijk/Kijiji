---
name: design-critique
description: Produces and critiques stack-agnostic information architecture, user flows, WCAG accessibility, and community safety UX specifications. Use when authoring or reviewing UX flows, moderation interfaces, or docs under docs/design/.
---
# Design Critique & Specification

Standard operating procedure for `design` to author or review community UX specifications in alignment with `.agents/rules/30-design-and-ux.md` and `docs/design/DESIGN_AND_SAFETY_PRINCIPLES.md`.

## Required Inputs
- Product personas/flows from Phase 1 Discovery (`docs/planning/`).
- Threat/privacy constraints from `docs/security/SECURITY_BASELINES.md`.
- Existing design baselines (`docs/design/DESIGN_AND_SAFETY_PRINCIPLES.md`).

## Step-by-Step Procedure
1. **Verify Stack-Agnostic Framing:**
   - Ensure the spec defines information architecture, user journeys, interaction states, and semantic design tokens without mentioning UI frameworks, CSS toolkits, or component libraries prior to Phase 3 ADRs.
2. **Audit Core Interaction States:**
   - Verify every flow explicitly defines: `default`, `loading`, `empty`, `error`, `permission-denied`, and `rate-limited` states so both `architect` and `qa-strategist` have unambiguous contracts.
3. **Audit WCAG Accessibility Baseline:**
   - Check keyboard-only navigation order, focus restoration after modal/drawer actions, semantic landmarks/labels, non-color-only status indicators, and reduced-motion fallbacks.
4. **Audit Community Trust & Safety UX:**
   - Verify presence and clarity of reporting flows, user blocking/muting, content warnings, moderator review queues, destructive-action confirmations, and appeal paths.
   - Confirm reporter anonymity is preserved and anti-abuse friction is not silently removed without `security-auditor` sign-off.
5. **Produce Critique / Handoff Report:**
   - Output `PASS`, `PASS_WITH_CONDITIONS`, or `BLOCKED` with exact section citations and hand off to `coordinator` for `architect`, `security-auditor`, and `qa-strategist` cross-review.

## Outputs & Gate Criteria
- Stack-agnostic UX/IA document or structured design critique in `docs/design/`.
- **Gate Check:** All 6 interaction states documented, WCAG baseline satisfied, safety UX controls intact, and zero frontend stack lock-in.
