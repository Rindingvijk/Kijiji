---
trigger: glob
globs: "**/docs/design/**"
---
# Design, Accessibility & Community Safety UX Standards

1. **Stack-Agnostic Design Specs:** Express information architecture, user journeys, interaction states, and semantic tokens without binding to a UI framework, CSS library, or component runtime prior to Phase 3 ADRs.
2. **Accessibility Baseline (WCAG):** Every user flow must specify keyboard navigation, focus management, screen-reader semantics, color-contrast independence, and reduced-motion considerations.
3. **Community Trust & Safety UX:** First-class design artifacts must cover member reporting, blocking/muting, content warnings, moderator review queues, rate-limit feedback, and clear appeal/transparency states—without leaking reporter identities.
4. **Safety vs. Friction Alignment:** Never remove security or anti-abuse friction (rate limits, verification prompts, confirmation steps on destructive moderation actions) without explicit `security-auditor` sign-off.
5. **Testability Annotations:** Design specs must state observable UI states (loading, empty, error, permission-denied, rate-limited) so `qa-strategist` can derive deterministic acceptance criteria.
