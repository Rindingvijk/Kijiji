# Moodboard DNA & Anti-AI-Slop Visual Direction

> **Owner:** `design` | **Base Standard:** Direction 2 (*Warm & Speels Community*) | **Status:** Open for Human Operator Sparring  
> **Anchors:** [`DESIGN_AND_SAFETY_PRINCIPLES.md`](DESIGN_AND_SAFETY_PRINCIPLES.md) · Zero-GPS Privacy (`SEC-P1-002`) · Stack-Agnostic Token & State Contract

---

## 1. Moodboard DNA Extraction

Distilled from all 9 curated visual references in `design/_moodboard/app-design/` to break permanently from generic SaaS card stacks into warm, tactile, editorial community craft.

### 1.1 Reference-to-Pattern Matrix

| Moodboard Reference | Structural & Visual DNA Adopted | Explicitly Rejected |
| --- | --- | --- |
| `original-1f07e7a1...webp` | Disciplined 3-tone anchor (`#FFFFFF`, `#261A16` espresso, `#FACD49` sun-gold); full-bleed warm sunrise stage; circular active bottom-bar medallion lifted out of a carved curve. | Tourist price tags and generic hamburger/search chrome. |
| `mobile-banking-...347.avif` | **Two finance-native idioms:** (1) tactile physical payment card paired beside a narrow vertical quick-action pill (`Pay`); (2) deep-espresso hero balance stage overlapped by a curved light sheet (`radius 28–32px`) housing a clean sparkline. | `"Welcome back Anarda"` filler greeting and 4-icon pastel action-box row. |
| `original-397a5fca...webp` | **Sculpted floating white capsule bottom dock** where the active tab rises physically above the capsule rim as a solid circular medallion; peeking horizontal card rail affording scroll via edge crop. | Mint-green SaaS header gradient and low-contrast avatar grid. |
| `original-88039d4b...webp` | Full-bleed warm atmospheric header stage overlapped smoothly by a curved warm-sand sheet (`#F7F1E8`); warm editorial card layering. | `"Hello, Aditya Yogi"` greeting; right-screen GPS route map (`SEC-P1-002`). |
| `5980e94c...webp` | Asymmetric 2-column bento pairing a rich photo tile with crisp contrasting utility tiles and directional `↗` affordances; curved hero photo mask. | Cool sky-blue backdrop, mini world maps, GPS pin chips, and exact `km` distances (`SEC-P1-002`). |
| `b23ff8da...webp` | Borderless 7-day horizontal date strip with a single solid circular active-day pill; warm mother-and-baby editorial illustration voice tailored to Bitcoin Babies. | Pastel rainbow rounded icon-box soup (`Today's Plan` pink/blue/yellow tiles) and circular photo clutter under dates. |
| `951aba97...webp` | Sunlit warm photography with gentle concave edge framing, high-contrast solid vs. outlined pills, and deep scrimmed photo captions. | `"Hello, Timothy / Welcome to wego"` filler and `200 km` distance badges. |
| `original-b3d58df9...webp` | Scannable single-line time/venue event stubs and structured receipt/timeline cadence without heavy outer card borders. | Live street-map backdrop and street-address coordinates (`SEC-P1-002`). |
| `360_F_2214864095...jpg` | Warm sunburst flat-illustrated atmospheric backdrop (translated into espresso + golden sun glow) and crisp pass/ticket stub geometry. | Corporate blue palette and 4-circle icon shortcut grid. |

### 1.2 Disciplined Semantic Token Contract (Color, Geometry & Type Rhythm)

| Semantic Token | Value | Primary Role | Verified Ink Pairing (WCAG AA `>= 4.5:1`) |
| --- | --- | --- | --- |
| `surface.espresso.deep` | `#1E1512` | Split-stage hero, physical Bitcoin card, dark dock option | `#FFFFFF` (`17.9:1`), `#F7F1E8` (`16.0:1`) |
| `surface.espresso.warm` | `#261A16` | Elevated dark chips (`POS`, secondary dark pill, active dark medallion) | `#FFFFFF` (`16.9:1`), `#F7F1E8` (`15.0:1`) |
| `surface.canvas.sand` | `#F7F1E8` | Primary overlapping warm-sand sheet & Home backdrop | `#1E1512` (`16.0:1`), `#5C4D45` muted (`7.2:1`) |
| `surface.card.pure` | `#FFFFFF` | Sparkline tile, editorial rail surface, white capsule dock | `#1E1512` (`17.9:1`), `#5C4D45` muted (`8.1:1`) |
| `accent.gold.sun` | `#FCD24F` | Bold color-block merchant bento tile (`My Shop · POS`) | **`#1E1512` dark ink only** (`12.4:1`) |
| `accent.bitcoin.orange` | `#F7931A` | Lifted dock medallion, primary `Pay`/`Send`, sparkline stroke | **`#1E1512` dark ink only** (`7.8:1`) — *never white (`2.3:1` fail)* |
| `accent.trust.teal` | `#0D9488` | Verified merchant shield icon, positive rate trend highlight | `#FFFFFF` icon (`3.7:1` UI >= `3:1`); `#0A6B62` (`6.4:1`) for small text |

**Structural Rhythm Tokens (Stack-Agnostic):**
- **Radii:** `radius.sheet.top: 28–32px` (stage-to-sand overlap) · `radius.card.hero: 24px` (physical card & vertical `Pay` pill) · `radius.bento: 22px` · `radius.dock: full`.
- **Numerals & Scrim:** Balance and rate figures (`124,500 sats`, `≈ 12,450 KES`) use tabular lining numerals so live updates never jitter horizontally; photo caption overlays require `scrim.espresso.bottom` (`rgba(30,21,18,0)` at `45%` -> `rgba(30,21,18,0.84)` at `100%`).

### 1.3 Sculpted Floating Capsule Dock Specification

Translates `original-397a5fca...webp` + `original-1f07e7a1...webp` into an exact navigation contract:

- **Capsule Frame:** Floating full-pill bar (`radius: full`) suspended above the bottom safe-area by `12px`, horizontal outer inset `16px` (`8px` on `<= 340px` narrow Android screens), grounded by warm ambient elevation (`rgba(30, 21, 18, 0.14)`).
- **Physically Lifted Active Medallion:** Solid circular medallion (`48–52px` diameter) in `#F7931A` (paired with `#1E1512` active icon) or `#261A16` (paired with `#FFFFFF` active icon) rising **`8–12px` proud above the capsule's top rim** — giving active state an unmistakable physical silhouette independent of color.
- **Six Primary Destinations (`>= 44×44px` hit envelopes):**

| Slot | Destination | Accessible Name | Unread / Attention Cue (Non-Color) |
| --- | --- | --- | --- |
| 1 | Home | `Home — Chapter Hub` | None (lifted medallion when active) |
| 2 | Shop | `Chapter Shops & POS` | None (merchant till badge lives on tile, not dock) |
| 3 | Learn | `Family Savings & Guides` | None |
| 4 | Chat | `Chapter Community Chat` | Compact numeric unread pill (`1–9+`) + screen-reader count |
| 5 | Wallet | `Family Wallet` | Subtle pending-receipt indicator with accessible status text |
| 6 | Settings | `Settings, Language & Safety` | Alert triangle badge only if backup/safety check is overdue |

---

## 2. Non-Negotiable Anti-AI-Slop Rules ("Never Again" Checklist)

Any Home or primary hub design is automatically **`BLOCKED`** during review if it violates any rule below:

| # | Banned "AI Slop" Pattern (`NEVER`) | Required Replacement (`ALWAYS`) |
| --- | --- | --- |
| 1 | **Identical Stacked White Cards on Home:** 3+ full-width white rounded boxes stacked vertically with uniform padding and borders. | Give every Home widget its own silhouette: physical card + vertical pill, borderless calendar strip, asymmetric bento, peeking editorial rail. |
| 2 | **Filler Greetings:** `"Good morning, Mama Grace"`, `"Welcome back!"`, or decorative motivational taglines burning above-the-fold space. | Lead immediately with coarse chapter context (`Kibera` / `Bitcoin Babies · Kibera`) and actionable value. |
| 3 | **Pastel Icon-Box Soup:** 4-up rows of soft peach/mint/lavender rounded squares holding generic line icons. | Embed primary actions directly into native functional surfaces (vertical `Pay` pill, bold `My Shop` tile, lifted capsule dock). |
| 4 | **Badge Inflation:** Multi-pill clutter (`New`, `Verified`, `2.1 km`, `Hot`, `BTC`) competing on a single card. | Permit **at most one** domain-backed trust or status indicator per surface. |
| 5 | **Faint Orange Gradient Wash Cards:** Washed-out `#FFF4E5 -> #FFE8CC` translucent SaaS boxes with muddy sunlight contrast. | Use decisive high-contrast surfaces: solid `#1E1512` espresso, `#FCD24F` sun-gold, pure `#FFFFFF`, or bare `#F7F1E8` warm sand. |
| 6 | **Header Language Pills & Protocol Jargon:** `EN/SW/UR` pills in top headers or exposing `LNURL`, `BOLT11`, `npub`, `relay`, `mempool` on consumer Home screens. | Keep language switching inside Settings; use plain human language (`Pay`, `Family Balance`, `My Shop`, `Rate`). |
| 7 | **Raw GPS Maps & Exact Distances (`SEC-P1-002`):** Interactive map canvases, live pins, street coordinates, or `km` proximity badges lifted from travel moodboards. | Display **only** coarse chapter/venue strings (`Kibera`, `Kibera Center`). |
| 8 | **Decorative Trust Badges:** Static verified checkmarks unbacked by server/moderator verification state. | Render the `#0D9488` shield strictly for verified chapter merchants with accessible label `Verified Chapter Merchant`. |

---

## 3. Radical Home Widget Grammar & Concept A vs. B Comparison

### 3.1 Widget Silhouette Grammar (One Job, One Form)

| Home Slot | Distinct Silhouette & Surface | Observable Interaction Grammar |
| --- | --- | --- |
| **Top Stage** | Atmospheric espresso-to-sunburst sky (A) or solid `#1E1512` split-stage (B) | Coarse chapter name + single notification bell (paired with numeric unread count or live-region text). |
| **Balance & Payment** | Floating `#1E1512` tactile physical card + tall vertical `#F7931A` `Pay` pill (A) **or** borderless hero sats typography + dual `Send`/`Receive` pills (B) | 1-tap payment launch + inline privacy eye toggle masking balance (`•••• sats`) against shoulder-surfing. |
| **Weekly Agenda** | Borderless 7-day horizontal strip directly on `#F7F1E8` sand + hairline inline event stub | Tap day to filter inline event stub (`Saturday Market · 10:00 · Kibera Center`); tap stub to open event detail. |
| **Asymmetric 2-Col Bento** | Left: warm shop photo tile with `POS` pill (A) or solid `#FCD24F` sun-gold `My Shop · POS` block (B). Right: pure `#FFFFFF` rate sparkline tile | Left opens merchant POS till in 1 tap; right opens sats/fiat converter. Contrasting fills eliminate uniform grid monotony. |
| **Editorial Guide** | Peeking horizontal illustrated rail cropped at inline-end edge (A) **or** full-width scrimmed authentic community photo story (B) | Swipe/tap to read localized Swahili/Urdu/English guide; card overflow provides reporter-anonymous `Report` / `Mute`. |
| **Bottom Dock** | Sculpted floating rounded capsule with physically lifted circular `#F7931A` active medallion | 6 destinations (`Home`, `Shop`, `Learn`, `Chat`, `Wallet`, `Settings`); active item pairs lift geometry + medallion + `selected` semantics. |

### 3.2 Side-by-Side Audit: Concept A vs. Concept B

Directly audited against Stitch renders `stitch_antislop_concept_a_editorial.png` (Concept A) and `stitch_antislop_concept_b_splitstage.png` (Concept B):

| Audit Dimension | Concept A — *Editorial Sun-Stage & Floating Card* | Concept B — *Deep-Espresso Split-Stage & Sun-Gold Bento* |
| --- | --- | --- |
| **Anti-Slop Signature** | Unmistakable — warm sunset stage, tactile physical card + vertical `Pay` pill, peeking illustrated rail, and floating lifted white dock. | Unmistakable — architectural espresso-to-sand split stage and solid `#FCD24F` sun-gold tile deliver crisp fintech clarity. |
| **Outdoor Sunlight Contrast** | **Requires 3 mandatory fixes** (listed below) before engineering handoff. | Strong baseline — uses `#1E1512` ink on `#F7931A` `Send`, `#FCD24F` `My Shop`, and lifted Home medallion; deep bottom scrim on community photo. |
| **Community Warmth** | Storybook warmth via mother-and-baby editorial illustration; softer top energy. | Immediate human authenticity via East African market photography; bolder financial authority up top. |
| **Bottom Dock Alignment** | **Exact match** to Ramon's sculpted floating white capsule + physically lifted medallion. | Renders a full-width flat dark bar — must evolve into a **floating rounded espresso capsule** to honor the sculpted dock directive. |

> **Mandatory Fixes Required on Concept A Before Implementation:**
> 1. **Deepen Bottom Scrim on `My Shop — Mama Grace` Photo Tile:** White overlay text currently sits over bright textured produce baskets without sufficient outdoor contrast. Apply `scrim.espresso.bottom` (`rgba(30,21,18,0)` at `45%` -> `rgba(30,21,18,0.84)` at `100%`) so caption contrast reliably clears WCAG AA `4.5:1`.
> 2. **Remove Stitch Top-Edge Micro-Watermark:** Strip the stray caption line (`Bitcoin Babies · Kibera — Home (Editorial)`) baked into the top border of the `Swahili Savings Guide` image frame; add clean-edge asset QA checks to prevent generation artifacts shipping.
> 3. **Switch `#F7931A` Surface Ink to Deep Espresso (`#1E1512`):** Replace white text/icons on `#F7931A` (`Pay` vertical pill, `Sat 14` circle, and lifted Home medallion — `2.3:1` WCAG fail) with `#1E1512` dark ink (`7.8:1` AAA).

### 3.3 Accessibility, `320px` Narrow Android, Urdu RTL & Trust/Safety Baseline

- **WCAG AA & Non-Color Signaling:** Maintain `>= 4.5:1` normal text and `>= 3:1` UI glyphs/focus rings. Pair notification bell dot with numeric count (`3 unread`) or live-region label; pair rate delta (`+2.4%`) with `+`/`−` sign and accessible trend text (`Up 2.4 percent`); pair lifted dock medallion with `selected` state and focusable destination label.
- **`320px` Narrow Android & Hit Targets (`>= 44×44px`):**
  - Every interactive button, day pill, privacy eye toggle, event stub, and dock slot enforces a `>= 44×44px` hit target.
  - On `320px` viewports, the 6-item floating dock uses `8px` outer horizontal margin (`304px` width -> `6 × 48px` tap targets + `8px` edge padding) with zero clipping or crowding.
  - At `150%–200%` system font scale, the Hero Card + vertical `Pay` pill reflows cleanly into a stacked row (full-width `Pay` pill beneath card) and the 2-column bento stacks to 1 column with zero truncated digits.
- **Urdu RTL (`dir="rtl"`) Parity:**
  - Mirror all horizontal layouts cleanly: vertical `Pay` pill moves to inline-end, peeking editorial rail bleeds off the **left** viewport edge, chevrons (`>` -> `<`) and directional arrows (`↗` -> `↖`) mirror, and the 7-day strip progresses right-to-left.
  - Wrap monetary strings (`124,500 sats`, `≈ 12,450 KES`) in LTR directional isolation so numerals and approximation markers never invert.
- **Keyboard, Focus & Reduced Motion:**
  - Sequential focus order matches visual flow: Top Stage -> Balance & Privacy Toggle -> Primary Payment Action -> 7-Day Agenda & Stub -> Asymmetric Bento -> Editorial Rail -> Floating Capsule Dock. Modals/sheets trap focus and restore it to the trigger on close.
  - Under `reduced-motion`, medallion vertical lift, sheet transitions, and balance-mask toggles apply instantaneously (`0ms`) without bounce or slide animations.
- **Trust & Safety Controls:**
  - Editorial and community cards expose a low-friction overflow menu (`Report` / `Mute`) enforcing strict reporter anonymity (never exposing reporter identities or triggering retaliatory cues).
  - Balance privacy eye toggle masks balances across Home and OS app-switcher snapshots; anti-abuse friction (rate-limit cooldowns, destructive confirmations) remains non-bypassable without `security-auditor` sign-off.

### 3.4 Observable Six-State Contract (Home Workspace)

| State | Deterministic Observable Behavior (`qa-strategist` Acceptance Anchor) |
| --- | --- |
| `default` | All Home slots render distinct silhouettes, live/cached balance (or masked `•••• sats`), active day event stub, shop/rate bento, editorial guide, and physically lifted Home dock medallion. |
| `loading` | Silhouette-matched warm-sand skeletons (`#EAE1D4`, static under reduced motion) preserve exact heights for hero, agenda stub, bento, and rail with zero cumulative layout shift. |
| `empty` | Slot-scoped actionable guidance: `0 sats` balance offers `Receive your first sats` (routing strictly through the mandatory Decision A2 12-word + 3-word Backup Quiz gate whenever `wallet_backup_state == LOCKED_UNBACKED` per `ADR-0003` §4.1 #4); eventless day shows `No chapter meetups on [Day] — View schedule`; non-merchant members see `Explore Chapter Shops` instead of `My Shop · POS`. |
| `error` | Non-destructive inline recovery notice inside the affected slot (`Could not refresh rate · Showing last saved value` + `Retry` control `>= 44px`); never wipes the Home canvas or exposes stack traces. |
| `permission-denied` | Restricted merchant/moderator controls (e.g., revoked POS till or probation-limited chat shortcut) display clear role-status explanation without leaking hidden chapter or moderation queues. |
| `rate-limited` | Payment/refresh/report throttling displays an explicit cooldown chip (`Try again in 45s`), disables duplicate submission, and announces status via accessible live region without evasion hints. |

---

## 4. Open Sparring Decisions for Ramon

Three crisp visual trade-offs to decide before locking Phase 4 Home implementation tokens:

### D1. Hero Stage & Payment Trigger: Physical Card + Vertical `Pay` Pill vs. Dark Split-Stage
- **Option A (Concept A):** Atmospheric warm sunset header + floating `#1E1512` tactile Bitcoin card paired beside a tall vertical `#F7931A` `Pay` pill.
- **Option B (Concept B):** Full-bleed solid `#1E1512` upper stage with oversized borderless sats typography and dual `Send` / `Receive` pills.
- **Trade-Off & Design Lean:** **Option A** is far more sculptural and anti-slop (zero generic wallet-template feel); **Option B** puts both `Send` and `Receive` on tap 1. **Recommendation:** **Option A** with a compact inline `Receive` QR action inside the card corner (or keep `Receive` 1 tap inside `My Shop · POS` / `Pay`).

### D2. Editorial & Community Visual Voice: Illustrated Art vs. Real Photography
- **Option A (Concept A):** Warm illustrated mother-and-baby editorial art in a peeking horizontal rail.
- **Option B (Concept B):** Full-width authentic East African community market photography under a deep espresso bottom scrim.
- **Trade-Off & Design Lean:** Illustrations stay tiny offline and carry zero child photo-consent risk; real photography delivers instant human authenticity. **Recommendation:** **Deliberate Split** — warm **editorial illustrations** for *Learn / Savings Guides*, and **real scrimmed photography** for *Chapter Shops & Community Events* (under chapter consent rules).

### D3. Sculpted Floating Capsule Dock Material: Crisp White vs. Deep Espresso
- **Option A (Concept A):** Floating pure `#FFFFFF` capsule with warm lift shadow and rising `#F7931A` medallion (`#1E1512` icon).
- **Option B (Floating Concept B):** Floating `#1E1512` deep-espresso capsule (upgrading Concept B's flat tray into a sculpted floating pill) with rising `#F7931A` medallion (`#1E1512` icon).
- **Trade-Off & Design Lean:** **White capsule** maximizes sunny lightness on `#F7F1E8` sand; **Floating Espresso capsule** bookends Concept B's dark top stage with bold outdoor edge contrast. **Recommendation:** Pair **White Capsule** with Concept A's lighter sun-stage, or **Floating Espresso Capsule** with Concept B's dark split-stage.

---

## 5. Cross-Role Verification Gates

- **`architect`:** Confirm offline-first cache fields for Home widgets (last-known sats/fiat rate timestamp, chapter coarse venue strings, merchant verification boolean).
- **`security-auditor`:** Verify `SEC-P1-002` Zero-GPS compliance, balance-mask app-switcher safety, and reporter-anonymous overflow actions.
- **`qa-strategist`:** Derive deterministic test assertions from §1.2 contrast table, §3.3 `320px`/RTL/focus criteria, and §3.4 six-state contract.
