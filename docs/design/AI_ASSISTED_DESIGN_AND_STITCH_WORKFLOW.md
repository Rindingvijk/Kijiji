# Phase 3 AI-Assisted UX/UI Design & Google Stitch MCP Workflow Specification

- **Status:** `Proposed Phase 3 Design & AI Workflow Specification (Resolves OQ-EXP-04 & SEC-EXP-05 UX Polish — Pending Cross-Role Review & Phase 3 ADR Sign-Off)`
- **Owner:** `design` (Exclusive Write Path: `docs/design/**`)
- **Reviewers Required:** `architect` (Phase 3 Client UI ADR & `OQ-EXP-04` protocol binding), `security-auditor` (`SEC-EXP-04` / `OQ-EXP-04` Web zero-seed gate, `SEC-EXP-05` UX polish, zero-secret & zero-PII AI boundaries), `qa-strategist` (`320px` dock math, 6-state + offline/degraded test hooks, synthetic `NEG-01`–`NEG-14` fixture plan), `code-reviewer` (docs-only & open-stack compliance)
- **Policy Compliance:**
  - **Phases 0–3 Docs-Only Guardrail:** Pure specification document. Zero application source code, package manifests, CSS/UI implementation files, runnable scripts, or `.agents/hooks.json`.
  - **Tech-Stack-Open Policy:** Section 2 provides objective `design` scoring input for [`PHASE_3_STACK_EVALUATION_MATRIX.md`](../planning/PHASE_3_STACK_EVALUATION_MATRIX.md) across candidate client UI frameworks without locking any framework, library, or vendor prior to a Human-signed `Accepted` Phase 3 ADR in `docs/adr/`.
  - **Secret & PII Hygiene (`.agents/rules/10-security-invariants.md` #1–#2):** Zero real API keys, tokens, credentials, or member PII appear anywhere in this specification or in any AI/Stitch prompt. All MCP credential examples use `"<REDACTED_SECRET>"` strictly outside Git.
- **Upstream References:**
  - [`PHASE_1_UX_AND_FLOWS.md`](PHASE_1_UX_AND_FLOWS.md) (§1.4 Semantic Tokens, §3.3 Orthogonal States, §4 WCAG/RTL/Safety, §6 6-Tab Pubky-Style Shell)
  - [`DESIGN_AND_SAFETY_PRINCIPLES.md`](DESIGN_AND_SAFETY_PRINCIPLES.md)
  - [`FEATURE_EXPANSION_ROADMAP.md`](../planning/FEATURE_EXPANSION_ROADMAP.md) (`EXP-01`–`EXP-09`, `P3-REQ-01`–`09`, `OQ-EXP-04`)
  - [`sec-feature-expansion.md`](../reviews/sec-feature-expansion.md) (`SEC-EXP-01`–`SEC-EXP-05`)
  - [`PHASE_3_STACK_EVALUATION_MATRIX.md`](../planning/PHASE_3_STACK_EVALUATION_MATRIX.md)
  - [`AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md) (Pillars `R3.1`–`R3.8`)

---

## 1. Google Stitch MCP Integration Workflow for `Project_Communty_App`

Google Stitch (connected to Antigravity via its MCP server) accelerates converting our locked stack-agnostic specifications ([`PHASE_1_UX_AND_FLOWS.md`](PHASE_1_UX_AND_FLOWS.md) §6) into high-craft, Pubky-inspired visual screen mocks, structured layout specs, and semantic token baselines—**without** sacrificing WCAG 2.1 AA accessibility, Urdu RTL ergonomics, `320px` low-end Android legibility, or locked anti-abuse/sovereignty security friction.

### 1.1 Local Antigravity MCP Setup Checklist (Strictly Outside Git)

> **Hard Secret Hygiene Rule (`10-security-invariants.md` #1):** NEVER store a real Stitch API key, OAuth token, or credential inside `Project_Communty_App/`, `.agents/`, `docs/`, or any Git-tracked file. Configure credentials strictly in your **user-local Antigravity MCP settings** outside the repository.

1. **Locate User-Local Antigravity MCP Configuration (Outside Workspace):**
   - Open your local Antigravity IDE MCP Server settings (user profile path outside Git, e.g., `~/.gemini/antigravity/mcp_config.json` on macOS/Linux or `%USERPROFILE%\.gemini\antigravity\mcp_config.json` on Windows).
   - Confirm the file path is **NOT** inside `b:\Vibecode_Projects\Project_Communty_App\` and cannot be staged by `git status`.
2. **Add the Google Stitch MCP Server Entry (Sanitized Template):**
   - Replace `"<REDACTED_SECRET>"` locally in your user-local config (or inject via a local OS environment variable outside Git—never paste the real value into chat logs, issues, or repo files):

   ```json
   {
     "mcpServers": {
       "stitch": {
         "serverUrl": "https://stitch.googleapis.com/mcp",
         "headers": {
           "X-Goog-Api-Key": "<REDACTED_SECRET>"
         }
       }
     }
   }
   ```
   *(If using an OAuth / `gcloud` local stdio MCP proxy variant supported by Antigravity, configure the local command wrapper strictly in user-local MCP settings using the same zero-secret-in-Git invariant.)*

3. **Run Pre-Flight Verification Checklist Before First Generation:**
   - [ ] Antigravity detects the `stitch` MCP server and lists Stitch tools cleanly (`list_projects` / project creation check).
   - [ ] `git status` in `Project_Communty_App` confirms **0** credential or local config files appear in the repository tree.
   - [ ] Synthetic-Only Prompt Guard active: confirm every prompt uses fictional circular-economy placeholders (e.g., `"Kibera Neighbors"`, `"Karachi Makers"`, `"Mama Amina Produce"`, `"KSH 450 · 3,210 sats"`, synthetic `npub1example...` / `bc1qexample...`) and **zero** real member names, photos, emails, phone numbers, real `nsec`/`ncryptsec`, or live wallet seeds.
   - [ ] Separate Stitch project created specifically for `Project_Communty_App` with clean naming (`PCA-MVP-Batch1-Shell`, `PCA-MVP-Batch2-Commerce-LMS`) so exports map 1:1 to tracked spec IDs.

---

### 1.2 End-to-End `Spec -> Stitch -> Critique -> Token Export -> Implementation Handoff` Loop

```mermaid
flowchart LR
    S1["1. Spec Prompt Pack (design distills S6 flows + S1.4 tokens + synthetic fixtures)"]
    S2["2. Stitch MCP Generation (Mobile 320px/390px + Desktop 1280px + Dark/RTL variants)"]
    S3{"3. Mandatory Design-Critique Gate (WCAG AA + 320px Math + RTL + 6-State + Friction)"}
    S4["4. Semantic Token & State Spec Export (Stack-neutral contract mapped to S1.4 / S6.9)"]
    S5["5. Multi-Role Handoff (architect + security-auditor + qa-strategist -> Phase 4 Build)"]

    S1 --> S2
    S2 --> S3
    S3 -->|"VETO / BLOCKED (Fix Prompt & Regenerate)"| S1
    S3 -->|"PASS (Zero Friction Regression)"| S4
    S4 --> S5
```

#### Step-by-Step Procedure
1. **Stage 1 — Spec Prompt Pack Preparation (`design`):**
   - Extract the target screen's exact locked requirements from [`PHASE_1_UX_AND_FLOWS.md`](PHASE_1_UX_AND_FLOWS.md):
     - Active semantic tokens (§1.4 & §6.9),
     - Explicit required security-friction elements (e.g., `A2` Wallet Locked banner, `International · Public Worldwide` warning bar, protected system badge slot separate from display name, `Receive-Only POS` pill, `EXIF stripped` notice),
     - Viewport targets (`320px` narrow Android minimum, `390px` standard mobile, `1280px+` desktop multi-pane),
     - Synthetic localized copy (`en` baseline + `ur` RTL verification frame + long-string `fr`/`sw` stress check).
   - Never ask Stitch to "invent" security flows or simplify confirmation screens; explicitly list **immutable required elements** in the prompt.
2. **Stage 2 — Visual Generation & Craft Exploration (`design` via Stitch MCP):**
   - Generate high-craft Pubky-inspired screens focusing on calm circular-economy clarity, generous whitespace, sunlight-legible typography, clean icon-only bottom dock ergonomics, and consistent card elevation across Light, Dark, and Community Accent variants.
   - Capture explicit companion states where visually critical (`Locked (Backup Required)`, `degraded` stale-rate caution, `pending-verification` payment row, `dripLocked` Classroom lesson, `permission-denied` Closed Pre-Join Lobby).
3. **Stage 3 — Mandatory Design-Critique Gate (`design` Blocking Veto):**
   - Every Stitch screen MUST pass all 5 mandatory checks in **§1.4** below before export.
   - Any screen where Stitch stripped a warning banner, shrank a touch target below `44x44px`, inverted QR contrast to dark-on-dark, broke `320px` 6-icon dock geometry, or failed RTL/LTR isolation is marked **`BLOCKED`** and regenerated with tightened constraints.
4. **Stage 4 — Stack-Agnostic Semantic Token & Component Contract Export (`design`):**
   - Extract approved palette, typography scale, spacing, radii, and elevation values strictly into our **semantic token names** from [`PHASE_1_UX_AND_FLOWS.md`](PHASE_1_UX_AND_FLOWS.md) §1.4 & §6.9 (e.g., `scope.community.accent`, `scope.international.accent`, `nav.activePill`, `wallet.lockedBackupRequired`, `surface.qrQuietZone`, `theme.surfaceContrastSafe`) plus observable `view-state` and `connectivity-state` annotations.
   - In Phase 3 (pre-ADR), keep token contracts stack-neutral (conceptual W3C Design Token JSON schema / specification tables—no framework-bound code). Once the Phase 3 Client UI ADR is signed `Accepted`, Phase 4 binds these exact tokens into the chosen client UI layer.
5. **Stage 5 — Structured Multi-Role Handoff (`coordinator` Routing):**
   - Hand off approved screen batches + token tables to:
     - **`architect`:** Confirm state/API data contracts, multi-pane desktop layout hooks, and port payloads.
     - **`security-auditor`:** Independent verification (`author != verifier`) that zero security friction, badge isolation, or privacy guardrails regressed during visual polish.
     - **`qa-strategist`:** Derive deterministic Phase 4 acceptance assertions, `320px`/RTL visual regression baselines, and `view-state`/`connectivity-state` automated checks.

---

### 1.3 Priority Screen Batches (Converting Locked §6 Screens into High-Craft Visuals)

#### Priority Screen Batch 1 — MVP Walking Skeleton (Identity, Shell & Townsquare)
*Target: Validate core visual craft, Pubky-style navigation shell, RTL/320px math, and highest-risk sovereignty/anti-leak surfaces first.*

| Screen ID | Target Surface (Locked Spec Ref) | Viewports & Variants Required | Mandatory Non-Removable Guardrails in Stitch Prompt |
|---|---|---|---|
| **`B1-01`** | **Onboarding Entry & Shared-Phone Privacy Setup** (§2.1 `A0`–`A2`) | Mobile `320px` + `390px` (EN LTR & UR RTL) | Top language selector (`en`/`fr`/`sw`/`ur`) before copy; Start Fresh vs. Independent Restore (Wallet 12 words AND/OR `NIP-49` ID Card); Separate Wallet Spend PIN + default Hide Balance toggle + EXIF-stripped notice on optional avatar. |
| **`B1-02`** | **Two-Part Sovereign Backup Kit & `A2` Hard Wallet-Activation Gate** (§2.1 `A2B`–`A7G`) | Mobile `390px` (Light + Dark) + Printable Card layout | Part 1: 12-word LTR-isolated 2-column grid + audio guide button + screenshot/clipboard-disabled notice + interactive **3-word verification quiz** (never single checkbox). Part 2: `NIP-49` `ncryptsec` dark-on-light QR card (`surface.qrQuietZone`) labeled **`"Community ID Backup (Encrypted) · Contains NO Bitcoin"`**. Explicit secondary `"No pen & paper right now — explore community first"` CTA + resulting **`Wallet Locked (Backup Required)`** gate blocking Receive & Send. |
| **`B1-03`** | **Zero-GPS Community Join & 7-Field Public Directory Card** (§2.1 `A3`–`A5`, §1.2) | Mobile `390px` + Web/Desktop `1280px` | Zero GPS/location prompts or distance labels. Primary In-Person Steward/Merchant QR scan + Neighbor Vouch ID QR (`npub` only) + Manual Directory showing **ONLY the 7 safe fields** (`Name`, `Welcome Summary`, `Approx. Member Count`, `Verified Merchant Count`, `Supported Languages`, `Local Currency`, optional `Public Classroom Preview`) -> Strictly Closed Pre-Join Lobby (zero read-only feed/roster). |
| **`B1-04`** | **6-Tab Pubky-Style Mobile Icon-Only Dock, Desktop Sidebar & Home 6-Card Grid** (§6.1–§6.2) | Mobile `320px` + `390px` (Icons-Only & `"Show Dock Labels"`, LTR & UR RTL) + Desktop `1280px` | 6-icon dock (`Home`, `Market`, `Classroom`, `Townsquare`, `Wallet`, `Settings`) with `nav.activePill`, `>= 44x44px` hit targets, safe-area inset, consistent `+` FAB positioning; Desktop sidebar with 6 MVP tabs + reserved R1.1 `Workshop` architectural slot; 6 Home cards (`Wallet`, role-scoped `My Shop`, `NIP-52` `Events` & `Agenda`, `Bitcoin Price` with stale-rate states, `NIP-23` `News`) with zero drag-and-drop handles. |
| **`B1-05`** | **Townsquare: Discord/Buzz `NIP-29` Channels vs. International Scope Banner & `NIP-17` DMs** (§2.2, §6.5) | Mobile `390px` (Channel Drawer + Feed + Composer) + Desktop `1280px` 3-pane | Persistent 3-way switcher (`Community` / `International` / `DMs` + unread pill); open channels (`#general`, `#announcements` read-only notice, `#discounts`) vs. role-gated private channels (`#program-mothers`, `#merchants`, `#board-private` with padlock + role pill); in-channel filter chips (`All`/`Discounts`/`Photos`/`Pinned`); **non-dismissible `International · Public Worldwide` warning banner** + First-Time/Media Public Confirmation Modal; destination-echoing submit CTA; zero private-to-public cross-post icon; unverified DM first-contact caution header. |

#### Priority Screen Batch 2 — Commerce, Learning & Governance (Wallet, Market, Classroom & Admin)
*Target: Complete visual craft across daily circular-economy spending, merchant staff isolation, offline LMS, and high-trust governance.*

| Screen ID | Target Surface (Locked Spec Ref) | Viewports & Variants Required | Mandatory Non-Removable Guardrails in Stitch Prompt |
|---|---|---|---|
| **`B2-01`** | **Wallet Core, Contacts, Counter Receipt, Calculator & Advanced L1** (§6.6 + §3.2 below) | Mobile `320px` + `390px` (Light, Dark, Hide Balance, `>24h` Stale Sats-Only) | Dual Fiat + Sats LTR-isolated balance + 1-Tap Hide Balance; `A2` Locked state; `Scan/Pay` & dark-on-light Receive QR (`surface.qrQuietZone`); Contacts 2-tap pay (Verified Merchants badge slot vs. Neighbors vs. External Follows); Transaction History with **1-Tap Full-Screen Counter Receipt** & `Pending Verification` amber row; Sats <-> Fiat Calculator (including `>60m` amber caution & **`>24h` Sats-Only suppression**); Spend-PIN-gated Advanced L1 Deposit & **Chunked Full-Address Withdraw Confirmation** + `20%` dust-exit warning. |
| **`B2-02`** | **Anti-Swap Checkout + Merchant POS & Staff Modes (`merchant_owner` / `cashier_pos` / `shop_manager`)** (§2.3, §1.3, `A1`) | Mobile `390px` (Counter POS portrait) + Desktop `1280px` Merchant Dashboard | Customer Anti-Swap Review Sheet (`Verified Merchant` vs. `Unverified External`, `72h` target-change banner, fee cap, rate age, duplicate guard); Owner POS + Manage Shop Staff (1-tap revoke); **`cashier_pos`** minimal `Receive-Only POS` badge + keypad + live confirmation (zero spend/treasury/listing chrome); **`shop_manager`** `Shop Manager · No Spend Access` badge + POS + Listings/Deals (zero spend/payout-edit/staff controls). |
| **`B2-03`** | **Market 3 Sub-Tabs, Unified Search & Merchant Discount Card** (§6.3, `A5`) | Mobile `390px` + Desktop `1280px` 2-pane | Unified top search bar (Products + Merchants, zero GPS filter); `Deals / Discounts` (`NIP-40` countdown badge + `Verified Merchant` badge slot + `A5` quota indicator in composer); `Products Grid` (`Available`/`Sold` non-color badges, category chips, Low-Bandwidth EXIF-stripped image placeholders); `Merchants` directory & Storefront with 1-tap `NIP-17` DM, Direct Anti-Swap `Pay`, and `NIP-51` Favorites toggle + consistent `+` FAB. |
| **`B2-04`** | **Classroom Full LMS (Learner View)** (§6.4, `A3`, `A4`) | Mobile `390px` (Light, Dark, UR RTL, Offline) | Open vs. Cohort cards with protected `Canonical Curriculum Publisher` / `Verified Local Educator` badges; Lesson List with non-color **Drip-Schedule Lock Badges** (`lms.dripLocked`); Offline Audio Player (**strictly LTR scrubber** even in UR RTL) + Flattened Static PDF viewer + `SHA-256` verification bar; Inline **Self-Check Multiple-Choice Quiz**; **E2EE Homework Submission Sheet** (Text + EXIF-stripped Class B-2 Photo + Voice Recorder; `Draft -> Submitted -> Reviewed -> Passed`); Per-Classroom `NIP-29` Q&A; Privacy-First **`NIP-58` Certificate Award Screen** defaulting to `"Keep Private in My Classroom"`. |
| **`B2-05`** | **Educator Studio & Review Queue, Steward Desk, Settings (7 Sections) & Web `OQ-EXP-04` Gate** (§6.4, §6.7, §4.3, §3.1 below) | Desktop `1280px` 3-pane + Mobile `390px` | Desktop 3-pane Educator Studio (Course/Drip Outline + Block/Quiz Editor + `"Upstream lesson updated"` 1-tap side-by-side diff & **Educator Homework Review Queue**); Strictly **Reporter-Blind** Steward Desk (`P0_URGENT` tags, zero reporter identity, High-Friction Destructive Confirmation Modal + non-custodial wallet reassurance notice); Settings 7 sections (Owner-only Merchant Settings, WCAG AA Themes/Accents, Home Widget Toggles); Web `OQ-EXP-04` First-Time Onboarding Gate (7-Field Directory + Mobile APK/Store QR + `NIP-46` Pairing QR / `NIP-07` — zero browser seed creation). |

---

### 1.4 Mandatory Design-Critique Gate on All Stitch Outputs (Blocking Veto Criteria)

AI UI generators optimize for aesthetics and frequently introduce subtle accessibility regressions, narrow-screen collisions, RTL inversion bugs, or silent deletion of "noisy" security warnings. Therefore, **`design` holds a mandatory blocking veto** over every Stitch-generated screen. **No Stitch screen may advance to Stage 4 (Token Export) or Phase 4 implementation unless ALL 5 gate checks pass:**

| Gate Check | Mandatory Pass Criteria | Automatic `BLOCKED` Trigger (Must Re-Prompt / Fix) |
|---|---|---|
| **1. WCAG 2.1 AA Contrast & QR Legibility** | Body text `>= 4.5:1`; large text, icons, focus rings & input borders `>= 3.0:1` across Light, Dark, Curated Static Themes, and Community Accent overrides. Zero color-only cues (grayscale test passes 100%). Every QR code (`Receive`, `POS`, `Invite`, `NIP-49` ID Card, `NIP-46` Web Pair) enforces **`surface.qrQuietZone`** (high-contrast dark modules on solid light background + quiet zone, even in Dark Mode). | Any decorative gradient/tint reducing label contrast `< 4.5:1`; status shown only by green/red dot without icon/text; dark-mode inverted or low-contrast QR card. |
| **2. Touch Targets & `320px` 6-Icon Dock Math** | Every interactive control `>= 44x44` logical px (`>= 48x48px` on Mobile Dock height, `+` FAB, POS Keypad, Audio controls). **Explicit `320px` Narrow-Screen Dock Arithmetic Verified:**<br>• Viewport width: `320px`<br>• Outer horizontal padding: `<= 4px` per side (`8px` total)<br>• Usable dock bar width: `312px`<br>• Width per slot (`6` equal slots): `312px / 6 = 52.0px` (`>= 44px` minimum!)<br>• Slot height: `>= 48px` + dynamic OS bottom safe-area inset<br>• Centered icon: `24px × 24px` inside a `44–48px × 32–36px` `nav.activePill`<br>• Optional `"Show Dock Labels"` mode: concise localized label below icon (`>= 56px` dock height + extra Nastaliq line-height in Urdu) without shrinking tap targets `< 44x44px`.<br>• `+` FAB (`48x48px`) clears dock top edge by `>= 16px` + safe-area inset so it never overlaps `Settings` (LTR) or `Home` (RTL). | Any Stitch floating pill dock with excessive outer margins/gaps (e.g., `16px` margins + `12px` gaps = `356px > 320px`) causing horizontal overflow or targets `< 44px`; `+` FAB colliding with dock icon #6/#1; unlabeled icon slots missing accessible name annotations. |
| **3. Urdu RTL Mirroring & Strict LTR Isolation Islands** | Full logical direction mirroring (`inline-start` / `inline-end`): 6-icon dock flips right-to-left (`Home` rightmost -> `Settings` leftmost); `+` FAB mirrors to bottom-left; Channel Drawer opens from right; back arrows flip; Desktop sidebar mirrors to right; Urdu Nastaliq/Naskh line-height `>= 1.6` prevents glyph clipping.<br>**Strict LTR Isolation Islands verified on:** (1) 12-word BIP-39 Wallet Seed + numbered indices `1.`–`12.`, (2) `npub1...` / `ncryptsec1...`, (3) `lnbc...` / `LNURL` / Lightning Address / Spark / chunked L1 `bc1q...` addresses, (4) currency numerals (`PKR 1,250`, `3,210 sats`), (5) Classroom audio playback timeline scrubber, (6) SHA-256 hashes, URLs & `trace_id`. | Reversed/garbled `BOLT11` or `bc1q...` string in RTL; right-to-left audio scrubber; RTL-numbered BIP-39 columns reading backwards; clipped Urdu text inside compact filter chips or badges. |
| **4. Complete 6-State + Orthogonal Connectivity Coverage** | Every Stitch happy-path (`default`) export is explicitly paired with annotated contracts or companion frames for `loading`, `empty`, `error` (plain language + Retry + opaque `trace_id`, zero stack traces), `permission-denied` (neutral—zero leaked private topics/counts), `rate-limited` (cooldown preserving user drafts), `pending-verification` (anti-double-pay payment/POS/Zap row), and `connectivity-state` (`online` / `degraded` / `offline`, incl. Low-Bandwidth image placeholders). | Exporting only happy-path `default` screens to Phase 4 without documented edge/offline/degraded state behavior. |
| **5. Security & Anti-Abuse Friction Non-Regression** | Verifies **100% preservation** of: `A2` Hard Non-Skippable Wallet-Activation Gate (blocking Receive & Send + 3-word check + `FLAG_SECURE`/no-clipboard), Townsquare non-dismissible `International · Public Worldwide` banner + destination-echoing submit CTA + zero private-to-public cross-post icon, Anti-Swap Checkout Gate (`Verified Merchant` vs. `Unverified External`, `72h` target-change warn, chunked full L1 address confirm, `20%` dust-exit warn), Protected System Badge slots outside user display names, `A1` staff role isolation (`cashier_pos` / `shop_manager` zero spend/payout/staff UI), `SEC-P1-002` zero-GPS cues, `OQ-007` strictly reporter-blind Steward Queue, `safety.exifStripped` cue, and Blind Lock-Screen Push copy. | Stitch "declutters" a screen by removing a warning banner, replacing the 3-word backup quiz with a checkbox, adding a `"Share to Public"` button on a local post, truncating an L1 address to `bc1q...4f2k`, placing a verified checkmark inside the editable name string, or adding `"Near Me (0.5 km)"`. |

---

## 2. Design & Stitch Compatibility Scoring Input for Phase 3 Client UI Candidates

> **Stack-Open Notice (`00-core-governance.md` #2):** This section supplies **non-binding `design` scoring input** (corresponding to Criterion #7 *UX, Accessibility (WCAG AA + Urdu RTL) & Ergonomics* plus `P3-REQ-07` and Google Stitch handoff velocity) for [`PHASE_3_STACK_EVALUATION_MATRIX.md`](../planning/PHASE_3_STACK_EVALUATION_MATRIX.md). **No UI framework is locked here.** Final client stack selection occurs only via a Phase 3 ADR signed by `architect`, `security-auditor`, `qa-strategist`, `deploy-ops`, `code-reviewer`, and the **Human Operator** (weighing OS Hardware Keystore, Spark/Nostr SDK bindings, R3 determinism, and APK/Web ops alongside these UX scores).

### 2.1 Candidate Evaluation Matrix (1 = Poor, 5 = Strong)

| Design & Stitch Compatibility Dimension | Option A: **Flutter** *(Dart: Android, iOS, Desktop, Web)* | Option B: **React Native + Web/Desktop** *(TS/JSX: RN Mobile + RN-Web / Shared React Web & Desktop)* | Option C: **Tauri v2 Web UI** *(HTML/CSS/TS WebView + Rust Native Mobile/Desktop Host)* | Option D: **Kotlin Multiplatform** *(KMP + Compose Multiplatform: Android, iOS, Desktop, Web)* |
|---|---|---|---|---|
| **1. Stitch Output / HTML+CSS+Token Translation** | **3.5 / 5**<br>No direct HTML/CSS paste; Stitch outputs serve as high-craft visual specs + exported semantic tokens mapped into `ThemeExtension` / `ColorScheme` / declarative widgets. Very predictable once core token library is built. | **4.5 / 5**<br>High conceptual parity with Stitch's HTML/CSS/utility-token output via JSX + semantic token/utility layer. Web/Desktop consumes layout/token patterns near-1:1; Mobile translates cleanly with minor flex/shadow/safe-area adapters. | **5.0 / 5**<br>Direct 1:1 translation of Stitch HTML, CSS Grid/Flexbox, CSS custom properties (semantic tokens), logical properties, and ARIA landmarks across Web, Desktop, and Mobile WebView. | **3.0 / 5**<br>Zero direct HTML/CSS translation; requires manual/agent mapping of Stitch tokens into Compose `CompositionLocal` themes and custom Composables across targets. |
| **2. Urdu RTL & Complex-Script Rendering + LTR Isolation** | **4.5 / 5**<br>Consistent cross-platform HarfBuzz + Impeller/Skia shaping for Urdu Nastaliq/Naskh; first-class `Directionality` + `EdgeInsetsDirectional` logical mirroring and clean `Directionality(ltr)` isolation islands; instant live `en <-> ur` flip (`A0`). *Watchout:* Bundling Urdu font adds modest APK/Web payload. | **4.0 / 5**<br>Uses native OS shaping (Android HarfBuzz / iOS CoreText / Browser engines) with low footprint; Web gets native `dir="rtl"` & `<bdi>`. *Watchout:* Mobile `I18nManager` dynamic `en <-> ur` live flip without app restart requires deliberate architecture + Unicode bidi isolates (`\u2066...\u2069`) for LTR islands. | **4.5 / 5**<br>Native browser `dir="rtl"`, CSS logical properties (`padding-inline-start`), instant zero-reload language flip, and native `<bdi>` tags for 12-word seeds/`npub`/`BOLT11`. *Watchout:* Older Android System WebViews on budget phones vary in default Urdu fallback fonts unless a compact subsetted WOFF2 font is bundled. | **3.5 / 5**<br>Strong on Android (`LayoutDirection.Rtl` + native text shaping) and solid on Desktop/iOS via Skiko, **but** Compose Multiplatform Web (`Wasm`/Canvas) still trails DOM-native Web in complex-script RTL IME input, clipboard, and bidirectional text selection. |
| **3. Low-End Android (`2–3 GB` RAM) 60fps Smoothness & Install Weight** | **4.5 / 5**<br>AOT-compiled native rendering (Impeller/Skia) delivers steady 60fps scrolling, Pubky-style dock transitions, and POS responsiveness even on budget `2 GB` Android phones. *Watchout:* Base engine adds ~15–22 MB per ABI split APK; Flutter Web initial bundle is heavier over 2G/3G. | **4.0 / 5**<br>Modern New Architecture (Fabric + JSI + Hermes) runs smoothly on budget Android when lists/images are virtualized properly, with lean Web bundles. *Watchout:* Heavy unoptimized image grids or modal overlays can drop frames on `2 GB` devices without strict profiling. | **3.0 / 5** *(Desktop/Web `5.0`, Mobile WebView `3.0`)*<br>Tiny binary footprint (`~5–10 MB`) and blazing Desktop/Web performance, **but** on low-end/de-Googled Android phones, WebView scroll physics, soft-keyboard dock resizing, camera QR overlays, and OEM WebView fragmentation create real 60fps & UX reliability risks. | **4.5 / 5** *(Android `4.5`, Web Wasm startup `3.5`)*<br>First-class native Android smoothness and lean Android APK; iOS/Desktop solid; Web `Wasm` payload and startup latency are heavier on constrained networks. |
| **4. Pubky-Style Visual Polish, WCAG 2.1 AA & Multi-Pane Desktop Parity** | **4.5 / 5**<br>Pixel-identical Pubky-style dock, custom rounded pills, dark/light/accent themes, and smooth Desktop multi-pane workspaces; native `Semantics` tree strong on Mobile/Desktop. *Watchout:* Flutter Web screen-reader DOM accessibility & native browser keyboard ergonomics require explicit testing (`ensureSemantics`). | **4.5 / 5**<br>Crisp Pubky-style visual craft on Mobile + authentic native DOM/ARIA accessibility and keyboard shortcuts on Web/Desktop Educator Studio & Steward Desk; strong shared TypeScript ergonomics for human + AI contributors. | **4.0 / 5** *(Desktop/Web `4.5`, Mobile field feel `3.5`)*<br>Best-in-class WCAG 2.1 AA semantic HTML/ARIA parity, focus traps, and multi-pane Desktop polish; Mobile native touch feel, safe-area inset quirks across Android OEMs, and native audio/camera integration feel less seamless than native-rendered mobile toolkits. | **3.5 / 5**<br>High Android/Desktop craft, but Web accessibility (DOM screen-reader parity for Educator Studio & Steward Desk) and iOS non-Material custom Pubky polish require more bespoke work. |
| **Design & Stitch Composite Input (Unweighted Avg)** | **4.25 / 5** *(Strongest Low-End Mobile Smoothness + Cross-Platform Visual Consistency)* | **4.25 / 5** *(Best Balance of Stitch Translation + Native Mobile/Web Accessibility Parity)* | **4.13 / 5** *(Best Stitch 1:1 & Desktop/Web WCAG; Weakest Low-End Android Mobile Field Feel)* | **3.63 / 5** *(Best Android-Native Feel; Weakest Stitch Velocity & Web WCAG/RTL Parity)* |

### 2.2 Key Design Recommendations for Phase 3 Matrix Trade-Off Discussions
1. **Stitch Is Stack-Agnostic Value, Not a Stack Lock-In:** Even though Tauri v2 Web UI and React Native+Web ingest Stitch's HTML/CSS artifacts with the fewest translation steps, **Flutter** also pairs smoothly with Stitch once semantic tokens (§1.4) are established—so **low-end Android field reliability (`2–3 GB` RAM, sunlight QR scanning, offline audio/PDF, hardware keystore)** and **Web Educator/Steward WCAG accessibility** should outweigh raw copy-paste CSS convenience.
2. **Key Candidate-Specific UX Verification Spikes in Phase 3:**
   - If evaluating **Flutter**, run a small Phase 3 verification spike on **Web Educator Studio screen-reader/keyboard navigation + 2G/3G initial Web bundle weight + Urdu Nastaliq font subsetting**.
   - If evaluating **React Native + Web/Desktop**, verify **zero-restart live `en <-> ur` RTL flip during Onboarding (`A0`)** and **low-end `2 GB` Android Market grid scroll FPS**.
   - If evaluating **Tauri v2 Web UI**, verify **de-Googled low-end Android System WebView version fragmentation, native camera QR overlay latency, and soft-keyboard dock behavior** (do not assume Desktop smoothness transfers automatically to `2 GB` Android WebViews).
   - If evaluating **Compose Multiplatform**, verify **Web DOM screen-reader accessibility and Urdu RTL text input/clipboard** before accepting Web Educator Studio / Steward Desk parity.

---

## 3. Resolving `OQ-EXP-04` (First-Time Web User Onboarding UX) & Minor `SEC-EXP-05` UX Polish

### 3.1 `OQ-EXP-04` Resolution: First-Time Web User Onboarding UX Without `IndexedDB` Seeds

This specification closes **`OQ-EXP-04`** ([`FEATURE_EXPANSION_ROADMAP.md`](../planning/FEATURE_EXPANSION_ROADMAP.md) §7.2) and satisfies the UX requirements of **`SEC-EXP-04`** ([`sec-feature-expansion.md`](../reviews/sec-feature-expansion.md):51).

#### Hard Fail-Closed Web Invariants (Non-Negotiable)
1. **Zero Silent Browser Seed Generation (`SEC-P1-001` / `OQ-008`):** Opening the Web app for the first time MUST **NEVER** generate, store, or prompt to create a non-custodial Bitcoin wallet seed, Spark key share, or Nostr `nsec` inside browser `IndexedDB`, `localStorage`, or `sessionStorage`. There is **zero** "continue with temporary browser wallet" fallback.
2. **Zero Unencrypted Persistent `NIP-47` NWC Secrets:** If an authenticated Web user optionally links a remote `NIP-47` NWC connection for desktop convenience, `NIP-44` encryption is mandatory (`NIP-04` hard-rejected) and the connection secret lives strictly in **ephemeral in-memory session state** (wiped immediately on tab close, timeout, or logout—never written plaintext to browser storage).
3. **Shared-Device Ephemeral Web Cache Hygiene:** Because community Educators, Merchants, and Stewards frequently access the Web app on shared school/clinic/cybercafé computers, decrypted `NIP-17` DMs, private `#program-mothers` cohort threads, and E2EE Homework attachments are held **exclusively in ephemeral session memory** (never cached unencrypted to disk/IndexedDB) and cleared immediately via a persistent top-bar **`Lock & Wipe Web Session`** button, inactivity auto-lock, or tab close.

#### First-Time Web User Journey (`W0` -> `W1` / `W2`)

```mermaid
flowchart TD
    W0["Web Landing (Unauthenticated): Language Switcher (en/fr/sw/ur) + Read-Only 7-Field Public Community Directory"]
    W0 --> W1["Primary CTA (Newcomers): Install Sovereign Mobile App (Recommended)"]
    W0 --> W2["Secondary CTA (Existing Members / Power Users): Sign In Without Browser Keys"]

    W1 --> W1A["QR + Links: Android Direct APK (with Detached Signature / SHA-256 Verify Link), Play Store, App Store"]
    W1A --> W1B["Plain-Language Trust Card: Your Bitcoin & ID stay in your phone hardware chip — never in a browser"]

    W2 --> W2A["Option A (Recommended): Pair Mobile App via NIP-46 Remote Signer (NIP-44 Only)"]
    W2 --> W2B["Option B (Advanced): Connect Browser Signer Extension (NIP-07)"]

    W2A --> W2A1["Short-TTL Single-Use Pairing QR (surface.qrQuietZone) + LTR nostrconnect URI + 2:00 Countdown"]
    W2A1 --> W2A2["Mobile App Confirms Scoped Session (Tier-1 Actions Always Require Mobile Confirm + Spend PIN; 1-Tap Mobile Revoke)"]
    W2A2 --> W3["Authenticated Web Workspace (Educator Studio / Merchant Dashboard / Steward Desk / Townsquare) + Persistent Lock & Wipe Session Button"]

    W2B --> W2B1["Detect NIP-07 Extension (Zero Fallback Seed Creation If Missing)"]
    W2B1 --> W2B2["Nostr Surfaces Unlocked; Wallet Surface Shows Use Mobile App or Ephemeral Session-Only NIP-47 Banner"]
    W2B2 --> W3
```

#### Step-by-Step UX Rules
1. **Clean Read-Only Public Directory (`W0`):**
   - Immediate top-right (`inline-end`) language switcher (`en` / `fr` / `sw` / `ur` — instant zero-reload RTL flip) and calm sovereign banner: *"Welcome — Browse local communities below. To protect your Bitcoin and privacy, wallets live safely on your mobile device."*
   - Renders **ONLY the canonical 7-Field Public Directory Cards** (`Community Name`, `Welcome Summary`, `Approx. Member Count`, `Verified Merchant Count`, `Supported Languages`, `Local Currency`, optional Class A `Public Classroom Preview`) with manual text search (**zero GPS**, **zero private feeds or member rosters**).
2. **Primary Path — `"Install Sovereign Mobile App (Recommended)"` (`W1`):**
   - Prominent card with scannable high-contrast dark-on-light QR (`surface.qrQuietZone`) and direct buttons:
     - **Android Direct APK** (primary for emerging markets / de-Googled devices) paired with an expandable **`Verify APK Integrity (SHA-256 & Signature)`** panel showing the release checksum and detached signature verification link (`SEC-EXP-04` item 3),
     - **Google Play Store** and **Apple App Store**.
   - Clear visual 3-step guide: *(1) Install Mobile App -> (2) Create Sovereign Account & 60s Backup Kit -> (3) Return here and scan to pair Desktop/Web whenever you want a big screen.*
3. **Secondary Path — `"Sign In via Paired Mobile App (NIP-46) or Browser Signer (NIP-07)"` (`W2`):**
   - **Tab A — Pair Mobile App (`NIP-46` — Default & Recommended):**
     - Displays a short-TTL (`120s`) single-use Pairing QR (`surface.qrQuietZone`), LTR-isolated `nostrconnect://` copy fallback, and accessible live countdown (`aria-live="polite"` at `30s` remaining and expiry).
     - Enforces **`NIP-44`-only encryption** (`NIP-04` signers fail closed with clear plain-language guidance: *"Your signer uses an outdated encryption format — please update your mobile app"*).
     - On the Mobile device, scanning the QR presents a human-readable consent sheet showing browser/OS fingerprint and scope: *"Allow this browser to draft lessons, moderate, or post as [Display Name]. Payments, payout-address edits, and key backups ALWAYS require your confirmation & Spend PIN on this phone."*
     - Every Tier-1 action triggered from Web displays a clean `"Waiting for confirmation on your mobile phone..."` modal on Web while the Mobile device displays human-readable action details + Separate Wallet Spend PIN / Biometric gate. Mobile `Settings -> Paired Devices` offers a **1-tap `Revoke Web Session`** kill switch that immediately invalidates and wipes the Web session.
   - **Tab B — Browser Extension Signer (`NIP-07` — Advanced):**
     - Detects installed `NIP-07` extension (`window.nostr` equivalent). If no extension is found, displays a calm neutral state (*"No Nostr browser signer detected — pair your Mobile App instead or install a trusted NIP-07 signer"*) with **zero** fallback to browser key generation.
     - Clearly separates Nostr vs. Wallet capabilities on Web: `Townsquare`, `Market` listings/deals, `Classroom` / `Educator Studio`, and `Steward Desk` operate cleanly; opening the `Wallet` tab displays an honest sovereign notice (*"Non-custodial Bitcoin custody stays protected on your Mobile App. Use your phone for payments, or connect an ephemeral session-only NIP-47 wallet."*)—still honoring `A2` backup status!

#### Observable 6-State + Connectivity Contract for Web Onboarding (`OQ-EXP-04`)

| `view-state` / `connectivity-state` | Observable Behavior & QA Assertion |
|---|---|
| **`default`** | Read-only 7-Field Public Community Directory + Install Mobile App (APK/Store QR + SHA-256 link) + Sign In (`NIP-46` QR / `NIP-07`). Zero `IndexedDB`/`localStorage` seed or `nsec` keys written (`0 bytes` verified). |
| **`loading`** | Dimension-matched directory skeletons; during `NIP-46` handshake or `NIP-07` probe, locked `"Waiting for approval on your mobile app..."` modal with accessible `"Cancel Pairing"` button restoring focus cleanly. |
| **`empty`** | Manual search zero-match -> `"No communities match '[query]'"` + `"Clear Search"`. |
| **`error`** | `NIP-46` QR expired / relay handshake timeout / rejected `NIP-04` signer -> plain-language cause + `"Generate New Pairing QR"` + opaque `trace_id` (zero raw session keys in error text). |
| **`permission-denied`** | Unauthenticated deep-link to `#program-mothers`, `Educator Studio`, `Steward Desk`, or `Wallet` -> neutral `"Sign in via your Mobile App or NIP-07 signer to access this workspace"` (leaks zero private titles/counts). Mobile user declining a `NIP-46` action -> `"Action declined on your mobile device."` Mobile `Revoke Web Session` -> immediate wipe of in-memory Web cache + return to `W0`. |
| **`rate-limited`** | Rapid pairing QR regeneration bursts throttled with calm cooldown (`"Too many pairing attempts — wait 30s"`). |
| **`offline / degraded`** | Public 7-field directory snapshot (if loaded) and static APK install/verification instructions remain viewable; `NIP-46` pairing disabled offline (`"Connect to the internet to pair your mobile app"`). |

---

### 3.2 Minor `SEC-EXP-05` UX Polish Specifications (Normative Addendum for `PHASE_1_UX_AND_FLOWS.md` §6.2 & §6.6)

The following two UX refinements resolve **`SEC-EXP-05` item (5)** ([`sec-feature-expansion.md`](../reviews/sec-feature-expansion.md):52) and align [`PHASE_1_UX_AND_FLOWS.md`](PHASE_1_UX_AND_FLOWS.md) §6.2 & §6.6 with `INT-04` and anti-address-poisoning hardening:

#### 1. `> 24h` Stale-Rate Sats-Only Suppression (`Home` Bitcoin Price Widget & `Wallet` Sats <-> Local Fiat Calculator)
Exchange-rate freshness operates across **three deterministic bands** driven by `ExchangeRatePort` + `ClockPort`:

| Rate Age Band | `connectivity-state` | Home `Bitcoin Price Widget` (§6.2) | Wallet `Sats <-> Local Fiat Calculator` & Checkout (§6.6) |
|---|---|---|---|
| **`<= 60 min` (Fresh)** | `online` | Displays `1 BTC` and `1,000 sats` in active Local Fiat + `"Updated Xm ago"`. | Full bidirectional Local Fiat <-> Sats <-> BTC conversion enabled. |
| **`> 60 min` to `<= 24h` (Amber Caution)** | `degraded` | Displays cached rate paired with non-color amber clock-alert badge (`"Cached rate (> 60m old) · Confirm exact sats"`). | Conversion remains usable with persistent non-color amber caution banner reminding user to verify exact satoshi total before paying. |
| **`> 24h` (Stale Suppression — Sats-Only Safety Mode)** | `degraded` or `offline` | **Suppresses outdated fiat numerals completely.** Renders non-color alert icon + `"Local fiat rate unavailable (last update > 24h ago)"` + `"Amounts shown in sats only for your safety"` + `"Retry Rate Update"` button. Never presents multi-day-old fiat exchange rates as current. | **Disables/suppresses Local Fiat conversion input** (`aria-disabled="true"` with plain-language helper `"Fiat rate older than 24 hours — Sats-Only mode active until reconnected"`). Sats <-> BTC display and exact-sats Send/Receive remain cleanly operable (when online and unlocked via `A2`). |

#### 2. Chunked Full Bitcoin L1 Address Confirmation Screen (`Wallet` Advanced On-Chain L1 Withdraw §6.6)
To defeat prefix/suffix vanity address-poisoning and clipboard-hijack attacks on irreversible on-chain withdrawals:
- **Mandatory Network Prefix Validation:** Client validates destination address syntax and active network prefix (mainnet `bc1q` / `bc1p` / `1` / `3` vs. testnet/regtest mismatch) **before** reaching confirmation, failing closed with accessible error `"Address does not match this Bitcoin network — transaction blocked"`.
- **Zero Truncation — Full Chunked LTR Display:** The final L1 Withdraw Confirmation modal **NEVER** truncates the destination address (e.g., `bc1q9x...4f2k` is strictly forbidden). Instead, it renders the **complete destination address** inside a strictly **LTR-isolated monospace container** grouped into scannable **4-character visual chunks** (e.g., `bc1q  9x4k  m7p2  v8r5  ...  8t3v  4f2k`), with distinct typographic emphasis on the first 6 and last 6 characters and an explicit helper cue: *"Check the full address carefully — Bitcoin on-chain transfers cannot be reversed."*
- **Transparent Fee, Dust-Exit & Spend PIN Gate:** Displays explicit miner fee (`Economy` / `Standard`), net amount received in sats (plus Local Fiat only if rate age `<= 24h`), triggers mandatory **`WALLET_DUST_EXIT_WARNING`** whenever estimated fee exceeds `20%` of withdrawal balance (`SEC-P1-007`), blocks sub-dust `< 546 sats` outputs, and requires fresh **Separate Wallet Spend PIN / Biometric authentication** (**never** bypassed by `QUICK_ZAP_CAP_SATS`).

#### 3. Cross-Reference Alignment for Release 1.1 `Workshop` UX (`SEC-EXP-03` & `SEC-EXP-05` Item 6)
Carrying forward into the Release 1.1 Design Gate (non-blocking for MVP 1.0):
- **Tools Hub External-Link Interstitial:** Launching Board-signed HTTPS-only external tools (BTCmap coarse-city viewport, Jitsi/Meet calls) applies `no-referrer` and displays a calm external-navigation disclosure noting that the external site will see the user's IP/browser request while confirming zero wallet or Nostr keys are shared.
- **Privacy-First AI Output Safety:** `AiAssistantPort` responses render `answer_plain_text` strictly **non-clickable** (disabling auto-linking of `lightning:`, `nostr:`, or `https://` URIs inside AI answers to neutralize indirect prompt-injection phishing), and the first-use `"What AI Can / Cannot See"` card explicitly discloses the active inference destination (on-device vs. community-hosted vs. external).

---

## 4. Broader Safe AI-Assisted Workflow Opportunities Across Phases 3–5

Beyond visual UI prototyping with Google Stitch MCP, AI can accelerate quality, inclusivity, and maintainability across Phases 3–5 **only when bounded by strict sovereignty, zero-PII, zero-secret, and `author != verifier` invariants**.

### 4.1 Five Practical, Sovereign-Safe AI Workflows

| # | AI-Assisted Workflow | Target Phase(s) & Owner | Concrete Value for `Project_Communty_App` | Mandatory Human / Verification Gate |
|---|---|---|---|---|
| **(a)** | **AI-Assisted Semantic Token, Contrast & Responsive Layout Verification** | **Phases 3–4**<br>(`design` + `qa-strategist`) | Audits exported W3C design tokens and UI component implementations automatically for: WCAG 2.1 AA contrast (`>= 4.5:1` / `>= 3.0:1`) across all curated Light/Dark/Community Accent presets, `320px`–`1440px` overflow & `>= 44x44px` touch-target compliance, logical-property RTL rules (`inline-start`/`inline-end`), missing LTR isolation islands, and visual diffing against approved Stitch reference baselines. | Automated CI contrast/layout assertions + independent `design` & `qa-strategist` visual sign-off (`author != verifier`). |
| **(b)** | **Automated i18n Draft Translation (`en` / `fr` / `sw` / `ur`) with Native-Speaker Review Gates** | **Phases 4–5**<br>(`design` + Community Translators) | Generates structured first-draft locale catalogs from canonical `en` message bundles into French (`fr`), Swahili (`sw`), and Urdu (`ur`) using a locked **Plain-Language Circular-Economy Glossary** (*"Money Recovery Words"*, *"Community ID Card"*, never mutating ICU placeholders or LTR-isolated protocol tokens). Flags string-expansion overflow risks (e.g., French ~30% wider on compact pills; Urdu tall Nastaliq vertical spacing) before build. | **Mandatory Human Native-Speaker & Community Steward Review Gate** before merge—especially for Backup Kit, Spend PIN, Anti-Swap, and Moderation strings (zero unreviewed machine-translated security warnings!). |
| **(c)** | **Deterministic Synthetic Test-Fixture & `NEG-01`–`NEG-14` Fuzz-Case Generation** | **Phases 3–4**<br>(`qa-strategist` + `security-auditor`) | Generates 100% synthetic, seeded, deterministic test suites: fictional community directories, Unicode confusable/homoglyph merchant-spoofing strings, malformed `quiz_schema_v1` / raw HTML/SVG injection payloads, invalid/poisoned/testnet L1 addresses, synthetic EXIF-tagged test JPEGs, `NIP-70` cross-relay leak matrices, `NIP-29` `d`-tag/wildcard ACL fuzz cases (`NEG-13`), and 16-class R3.3 PII-redaction + prompt-injection test vectors (`NEG-14`). | Independent `qa-strategist` + `security-auditor` validation that every fixture is 100% synthetic (zero live/real data) and executes deterministically offline (`ClockPort` / `EntropyPort`). |
| **(d)** | **Opt-In Educator Lesson Summarization & Accessibility Audio Scripts** | **Phase 4–5 / R1.1+**<br>(`Educator Studio`, behind `AiAssistantPort`) | Strictly opt-in authoring helper assisting grassroots Educators on **non-PII open/canonical curriculum text only**: drafts concise plain-language summaries, offline self-check quiz questions (`quiz_schema_v1`), image alt-text drafts, and low-literacy spoken audio narration scripts (`en`/`fr`/`sw`/`ur`)—preferring local/on-device or explicitly disclosed zero-retention inference. | Human Educator edits, verifies factual/cultural accuracy, and cryptographically signs (`NIP-23`) before publishing. Strictly **zero** access to learner E2EE homework, cohort chats, or member profiles. |
| **(e)** | **Pillar R3 Tier-3 Automated Bug Fixing** | **Phases 4–5**<br>(`bugfix-triage` + `qa-strategist` + `code-reviewer`) | Operationalizes [`AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md) (`R3.1`–`R3.8`) strictly for deterministic `P2`/`P3` regressions confined to **Tier-3 isolated leaf UI/presentation/utility modules** (e.g., RTL spacing glitch, stale-rate banner formatting, empty-state label bug) with a verified failing-then-passing local reproduction test (`R3.2`), running in isolated ephemeral `git` worktrees (`workspace: "branch"`) capped at `2–3` retries. | Mandatory **16-class R3.3 PII/Secret Redaction Gate** prior to agent intake; `PreToolUse` immutable lock blocking **Tier-1** paths (Auth, Wallet, Crypto, Migrations, `.agents/rules/`); independent CI + `qa-strategist` + `code-reviewer` (`PASS`) + **Human merge approval** (zero unattended merges to `main`). |

### 4.2 Hard Sovereignty, Zero-PII & Zero-Secret AI Boundary Matrix

Every AI tool used across development (Stitch MCP, coding/QA agents, translation assistants) AND future opt-in runtime helpers (Release 1.1 `AiAssistantPort`) MUST obey this unconditional data boundary (`10-security-invariants.md` #1–#2 & Pillar `R3.3`):

| Data Category | Permitted in External / Cloud AI Context? | Mandatory Handling Rule |
|---|---|---|
| Public architecture specs, semantic tokens, synthetic fictional fixtures, anonymized layout blueprints, open canonical curriculum drafts | **YES** *(Non-PII / Public Only)* | Always verify synthetic placeholders contain no real member identities, real community relay URLs, or live credentials. |
| Real API keys, MCP keys, signing keys, BIP-39 seeds, `nsec`, `ncryptsec`, Spark bundles, `NIP-47` NWC URIs, Spend PINs | **NEVER (`BLOCKED`)** | Replaced unconditionally with `"<REDACTED_SECRET>"`. Stored strictly outside Git in OS keystores or user-local config. |
| Community member PII (names, phone numbers, emails, IPs, coarse/fine locations, real photos, cohort membership rosters) | **NEVER (`BLOCKED`)** | Stripped by the **16-class R3.3 Redaction Gate** before any log, crash report, or prompt reaches an agent. |
| Private `NIP-17`/`NIP-59` DMs, confidential `NIP-56` moderation reports, private E2EE Classroom homework (text/photo/audio), private `#program-mothers` / `#board-private` threads, wallet balances or transaction/Zap histories | **NEVER (`BLOCKED`)** | Architecturally isolated (zero DAG/import edge to AI modules; never included in telemetry, bug-fix repro packets, or Stitch design prompts). |

---

## 5. Cross-Role Verification & Phase 3 Sync Checklist

- **`architect`:** Incorporate §2 Client UI Design/Stitch scores into [`PHASE_3_STACK_EVALUATION_MATRIX.md`](../planning/PHASE_3_STACK_EVALUATION_MATRIX.md) alongside engineering/SDK/keystore criteria; bind §3.1 (`OQ-EXP-04` Web `NIP-46`/`NIP-07` zero-`IndexedDB` onboarding & ephemeral session cache) into the Phase 3 Client Architecture ADR.
- **`security-auditor`:** Verify closure of `OQ-EXP-04` (`SEC-EXP-04` UX portion), `SEC-EXP-05` item (5) (`> 24h` sats-only suppression + chunked full L1 address confirmation), strict `<REDACTED_SECRET>` MCP hygiene, and §4.2 Zero-PII AI boundaries.
- **`qa-strategist`:** Adopt §1.4 `320px` 6-icon dock arithmetic, §3.1 `OQ-EXP-04` 6-state matrix, §3.2 `> 24h` stale-rate & chunked L1 address confirmation assertions, and §4.1(c) synthetic `NEG-01`–`NEG-14` fixture plan into Phase 3–4 test harnesses.
- **`design` Follow-Up Note (Sync Complete):** Mirrored the locked §3.1–§3.2 controls (`> 24h` stale-rate Sats-Only suppression, 4-character chunked full Bitcoin L1 address confirmation, and the `OQ-EXP-04` fail-closed Web Companion onboarding cross-reference) directly into [`PHASE_1_UX_AND_FLOWS.md`](PHASE_1_UX_AND_FLOWS.md) §6.1, §6.2, §6.6, and §6.7 (`CR-P3-07`, `SEC-P3-05`, `QA-P3-01` closed). Kick off Stitch **Priority Screen Batch 1** after Human Operator completes local MCP setup (§1.1) and Phase 3 ADR sign-off.
