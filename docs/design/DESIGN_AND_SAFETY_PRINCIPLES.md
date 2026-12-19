# Design, Accessibility & Community Safety UX Principles

> **Stack-Neutral Baseline:** Owned by `design`. Defines user experience, information architecture, accessibility, and trust-and-safety interaction standards for `Project_Communty_App` without binding to any UI framework or styling library.

---

## 1. Core UX & Information Architecture Principles
1. **Clarity Before Complexity:** Prioritize clear community navigation (spaces/topics, feed, thread detail, profile, notifications, moderation tools) before visual ornamentation.
2. **Explicit Six-State Contract:** Every screen and interactive flow documented in `docs/design/` MUST define all six observable states so `architect` and `qa-strategist` share exact behavioral expectations:
   - `default` (populated normal state)
   - `loading` (progressive/skeleton feedback without layout shift)
   - `empty` (actionable zero-data guidance)
   - `error` (recoverable messaging with retry path, never raw stack traces)
   - `permission-denied` (clear role/probation explanation without leaking hidden resources)
   - `rate-limited` (clear cooldown guidance without enabling evasion hints)
3. **Canonical Icon Single Source of Truth:** All client and web surfaces MUST source UI iconography from one canonical hand-drawn "stift" vector set (`moodboard/icons/svg-stift/*.svg`) with zero ad-hoc platform icon-font drift or emoji action bars. Concrete platform codegen, component usage, and automated test guards are defined in [`DESIGN.md`](DESIGN.md) §1.B.

---

## 2. Accessibility Baseline (WCAG)
Every user journey must specify:
- **Keyboard Parity:** Full task completion via keyboard alone with logical tab order and visible focus indicators.
- **Focus Management:** Modals, drawers, and inline confirmations trap focus safely and restore focus to the triggering element on close.
- **Semantic Structure:** Clear heading hierarchy, landmark regions, descriptive form labels, and accessible error announcements.
- **Non-Color Signaling:** Never rely solely on color to convey moderation status, errors, or unread states (pair with icons/text).
- **Reduced Motion:** Provide non-animated fallbacks for transitions and live-feed updates.

---

## 3. Community Trust & Safety UX Standards
1. **Low-Friction Reporting & Blocking:** Members can report content/users or block/mute accounts directly from content surfaces with clear, structured reason categories.
2. **Reporter Confidentiality:** UI states and notifications must **never** expose who reported content or trigger retaliatory cues.
3. **Content Warnings & Progressive Disclosure:** Support sensitivity labels/spoilers and collapsed harmful-content placeholders.
4. **Moderator Queue Clarity & Guardrails:** Moderator surfaces distinguish reversible actions (hide/lock) from high-impact actions (ban/delete) with explicit confirmation dialogs, reason codes, and visible audit trails.
5. **Preserved Anti-Abuse Friction:** `design` must never remove rate-limit notices, verification checkpoints, or destructive-action confirmations without `security-auditor` sign-off.
