# Milestone 2 — Kijiji Mobile & Countertop UX + Accessibility Specification

- **Document Status:** `Implementation-Ready Milestone 2 UX Spec — Round 2 Security & QA Remediated (SEC-M2UX-01, SEC-M2UX-02, QA-M2UX-01 Closed; Closes M2 design gate in KIJIJI_PILOT_ROADMAP_AND_ALIGNMENT.md:154)`
- **Owner Role:** `design` *(Exclusive Write Path: `docs/design/**`; `author != verifier` enforced)*
- **Visual & Technical Baselines:** [`DESIGN.md`](DESIGN.md) v2.1 (Master-Shell v2), [`DESIGN_AND_SAFETY_PRINCIPLES.md`](DESIGN_AND_SAFETY_PRINCIPLES.md), [`ADR-0006`](../adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md) (`Accepted`), [`theme.dart`](../../apps/client_flutter/lib/presentation/theme.dart) (`KijijiTokens`)
- **Scope Boundary:** Covers the **5 Milestone 2 client/POS UX surfaces** on `320×640` emerging-market Android screens and read-only countertop Web/tablet displays. *(Milestone 3 `/admin/` web dashboard UX is scoped separately prior to Milestone 3.)*

---

## 1. Master-Shell v2 Foundations, WCAG Contrast & `320×640` Ergonomics

**Strict Borderless Surface Grammar (Zero Drift, Zero AI-Slop):**
- **Zero hard black borders** on any card, tile, sheet, banner, or floating dock. Hierarchy relies exclusively on surface contrast, `22px` card radius, `28px` top sheet radius (`KijijiTokens`), warm shadows, and generous whitespace.
- **Iconography & Type:** Canonical hand-drawn **"stift" vector glyphs** sourced exclusively from `moodboard/icons/svg-stift/*.svg` (rendered via `KijijiStiftIcon` in Flutter per [`DESIGN.md`](DESIGN.md) §1.B — zero `Icons.*`, `CupertinoIcons.*`, or emoji action bars), paired with `Public Sans` and mandatory **`tabular-nums`** on all amounts, timers, day counts, and numbered recovery words. Pill CTA labels use `whitespace-nowrap` on wide phones and wrap cleanly to `<= 2` lines without clipping on `320×640`.
- **Touch Targets & Viewport Safety (`320×640`):** Every primary/secondary button, dismiss control, chip, quiz answer, and toggle MUST enforce **`>= 48×48px`** minimum hit area with `>= 8px` separation (superseding `44px` button defaults on Milestone 2 surfaces) and `0px` horizontal overflow at `1.3×` system font scale.
- **Accessibility, Focus & Motion:** Logical keyboard/TalkBack traversal, modal focus trapping with return to trigger on dismiss, semantic landmarks/live announcements (`SemanticsService.announce`), non-color-only cues (icon + label on every warning/error/countdown), LTR isolation (`Directionality.ltr`) for amounts, invite codes, and numbered words inside RTL (`ur`), and full respect for **`MediaQuery.disableAnimationsOf(context)`** (instant swaps, stepped `1 s` timers, zero bounce/confetti).
- **Zero-GPS & Anti-Abuse Preservation:** Zero location/BT-scan permission prompts ever; zero removal of `90 s` QR expiry, `14 d` cooldown, user-chosen Spend PIN (`0` hardcoded defaults), Android `FLAG_SECURE` (enforced across **Spend PIN creation/entry, 12-word backup reveal/confirm, and `NIP-49` key export reveal**), uniform `ADMISSION_INVITE_INVALID`, or `Tourist` read-only walls.
- **`320×640` Geometry & Focus-Order Rules:**
  - QR containers cap at `200×200px` (`320px` width) to `240×240px` (`>= 390px` width) inside a pure `#FFFFFF` quiet zone (`>= 16px` mobile invite / `>= 20px` countertop POS) so price + QR + primary action remain readable without horizontal scroll.
  - Bottom sheets (`90 s` QR, Proof-of-Presence, Move confirmation) trap keyboard/TalkBack focus on open, expose an explicit `>= 48×48px` close/dismiss control at top-end or bottom, and restore focus to the exact triggering button on dismiss.
  - **Trust & Safety Confidentiality (`DESIGN_AND_SAFETY_PRINCIPLES.md` §3):** Reporting an abusive merchant/course/invite never exposes reporter identities; accountability pauses (`30 d`) and uniform `ADMISSION_INVITE_INVALID` errors never leak reporter identity, moderation notes, or valid/expired token state.

### Verified WCAG 2.1 AA/AAA Token Contrast Pairs (`KijijiTokens`)

| Foreground Token | Background Token | Verified Ratio | WCAG Level | Permitted Usage |
| :--- | :--- | :---: | :---: | :--- |
| `inkPrimary` `#1E1512` | `surfaceCardWhite` `#FFFFFF` / `qrQuietZoneBackground` | **17.9:1** | **AAA** | Cards, sheets, QR modules (`#1E1512` on `#FFFFFF`), high-priority body |
| `inkPrimary` `#1E1512` | `statusPositiveTint` `#EEFBF9` | **16.9:1** | **AAA** | Classroom privacy badge text & positive confirmation body |
| `inkPrimary` `#1E1512` | `surfacePaper` `#F7F1E8` | **16.0:1** | **AAA** | Primary page body, headlines, empty-state copy |
| `inkPrimary` `#1E1512` | `surfaceCappuccino` `#E2D2BE` | **12.1:1** | **AAA** | `View only` provenance pill, secondary pills, inactive dock glyphs |
| `inkPrimary` `#1E1512` | `surfaceSunGold` `#F9C53D` | **11.2:1** | **AAA** | **POS Paid celebration**, backup card, Visitor banner, `Fork` pill, Builder stamps |
| `inkPrimary` `#1E1512` | `accentBitcoin` `#F7931A` | **7.8:1** | **AAA** | Primary CTAs (`Create My Account`, `Explore as Visitor`), active dock medallion |
| `inkSecondary` `#5D4B43` | `surfacePaper` `#F7F1E8` / `surfaceSunGold` `#F9C53D` | **7.3:1 / 5.1:1** | **AAA / AA** | Supporting labels on paper (`7.3:1`) and secondary sats line on yellow (`5.1:1`) |
| `statusDanger` `#C62828` | `statusDangerTint` `#FDECEC` | **4.9:1** | **AA** | Error banners, `<= 15 s` critical QR countdown label + warning icon |
| `statusCaution` `#B45309` | `statusCautionTint` `#FFF6E5` | **4.7:1** | **AA** | `14 d` cooldown notice, dormant-home caution, non-blocking printer warning |
| `statusPositive` `#0F9F8F` | `statusPositiveTint` `#EEFBF9` | **3.1:1** | **AA Non-Text** | **Icons/accents ONLY** (`>= 3:1` UI graphics); pair with `#1E1512` for all text |
| ~~`#FFFFFF`~~ *(BANNED)* | `surfaceSunGold` `#F9C53D` / `accentBitcoin` `#F7931A` | **1.6:1 / 2.3:1** | **FAIL** | **Strictly forbidden.** Never place white text or icons on yellow or orange. |

---

## 2. Surface 1 — First-Run Real-Phone Onboarding (Neutral Kijiji)

**Layout & Flow Contract (`#1E1512` Espresso Header -> `28px` `#F7F1E8` Paper Sheet):**
1. **Neutral Welcome:** Brand title **"Kijiji"** + bundled die-cut village sticker (`DESIGN.md` §4). **Zero** `"Bitcoin Babies"` or `"Kimbo, Ruiru"` strings anywhere. Subtitle: *"Your local community and personal Bitcoin wallet in one place."*
2. **Choose & Confirm Spend PIN (`4–12` Digits) + 1-Step Key Creation (`SEC-M2UX-01`):**
   - Before finishing account creation, the member explicitly chooses and confirms a **`4–12` digit Spend PIN** via `>= 48×48px` numeric keypad/input and confirm buttons under plain non-jargon label **"Create your Spend PIN to unlock payments"**. **Strictly `0` hardcoded or default Spend PIN in production.**
   - Upon PIN confirmation (`Create My Account`, `#F7931A` pill, `#1E1512` ink, `>= 48px`), silently creates separated Personal Nostr + Bitcoin keys inside Android Keystore/StrongBox bound to the user-chosen PIN. **Plain-language ban:** NEVER display `Spark`, `L1`, `NIP-42`, `nsec`, `npub`, `BIP-39`, `StrongBox`, or `relay` in primary copy.
3. **Join Community (2 Equal Paths, `>= 48px` each):**
   - Primary: **`Scan In-Person QR`** (requests camera permission *only* on tap; `0` location permissions).
   - Secondary: **`Enter Invite Code`** (Admin-issued direct code for camera-less phones/educators/merchants; single trimmed field, `LTR` code input).
4. **7-Field Non-PII Community Preview (`22px` borderless `#FFFFFF` card):** Strictly renders (1) Community Name, (2) Short Description, (3) City/Region (zero GPS), (4) Local Currency, (5) Language(s), (6) Verified Host Domain, (7) Community Avatar. CTAs: **`Join <Community Name>`** (`#F7931A`) + **`Choose Another`** (`#E2D2BE`).
5. **Decision A2 12-Word Backup (`LOCKED_UNBACKED -> ACTIVE`) & `FLAG_SECURE` Shield:** Warm `#F9C53D` card (`#1E1512` ink) with step indicator (`Step 4 of 4`) and calm, non-punishing copy: *"Save your 12 recovery words on paper so you can always restore your wallet if this phone is lost. You can explore now and unlock payments anytime."* Android **`FLAG_SECURE`** (blocking OS screenshots/screen-recording with inline shield label *"Screenshots paused for your privacy"*) is **mandatorily active on Spend PIN creation/entry, 12-word reveal & 3-word confirmation, and `NIP-49` key export reveal**. Displays a 2-column `1..12` numbered grid (`tabular-nums`, `LTR`) + gentle 3-word check. Skipping leaves browsing unlocked with a calm reminder tile until confirmed (keys are never discarded).

| State | Observable UI & Accessibility Behavior (`qa-strategist` Contract) |
| :--- | :--- |
| **Default** | Stepper (`1 -> 2 -> 3 -> 4`) on `#F7F1E8`; neutral Kijiji header; `>= 48px` keypad/CTAs; user-chosen `4–12` digit Spend PIN + confirmation; `FLAG_SECURE` asserted on Spend PIN, word reveal/confirm, and `NIP-49` export. |
| **Loading** | Inline spinner inside active button (button disabled, label preserved e.g. `"Checking community..."`); skeleton `22px` card for 7-field preview; `0` layout jump. |
| **Empty** | First launch shows welcome sticker + `Create My Account`; Spend PIN `< 4` digits or empty invite-code field keeps primary confirm disabled (`#E2D2BE`) with plain helper copy. |
| **Error *(incl. Permission & Rate-Limit)*** | PIN mismatch or length outside `4–12` digits shows inline `#FDECEC` hint (`"PINs don't match — enter 4 to 12 digits"`) and clears confirm input. Invalid/expired/replayed QR or code shows uniform `#FDECEC` banner (`#C62828` icon + `#1E1512` copy): `"That invite couldn't be used. Ask for a fresh one and try again."` (`ADMISSION_INVITE_INVALID`, zero oracle). Throttle (`5 / 900 s`) shows `"Too many attempts. Please wait a few minutes."` (`ADMISSION_RATE_LIMITED`). Camera denied offers 1-tap fallback to `Enter Invite Code`. |
| **Offline** | Local Spend PIN setup, account creation, and 12-word backup succeed 100% offline! Join step shows `#FFF6E5` banner (`wifi-off.svg` stift icon): `"You're offline. Connect to the internet to join your community"` + `Try Again` (`>= 48px`). |
| **Reduced-Motion / RTL** | `disableAnimationsOf == true` swaps steps instantaneously (`Duration.zero`). In RTL (`ur`), stepper/headers mirror cleanly while numeric Spend PIN keypad/dots, invite codes, host domain, and `1..12` word indices stay `LTR`-isolated. |

---

## 3. Surface 2 — `90 s` Physical QR Invite & `NIP-58` Community Builder Stamps

**Visual & Trust-Safety Contract (`28px` Bottom Sheet on `#F7F1E8` + `#FFFFFF` Cards):**
- **Ephemeral QR Card (`22px` `#FFFFFF`, `0` black border):** Pure **`#FFFFFF` quiet zone (`>= 16px` all sides)** + **`#1E1512` modules (`17.9:1` AAA)**. Caption: *"Show this code in person. It expires in 90 seconds and works once."*
- **Live `90 s` Countdown Bar:** Full-width `8px` rounded track (`#E2D2BE`) filled with `#F7931A` + `tabular-nums` label `"1:30 left"` (announced politely at `90 s`, `30 s`, `15 s`, `0 s`). At `<= 15 s`, bar and icon shift to `#C62828` + `clock.svg` / `warning.svg` stift icon.
- **Immediate Auto-Clear:** At `0 s` OR upon live redemption confirmation, the QR widget unmounts completely (zero lingering expired QR bitmap), transitioning to `"Invite expired"` (with **`Show New Code`** `>= 48px` pill) or `"Neighbor welcomed!"` (`#EEFBF9` confirmation card). Issuing a new code transparently replaces any prior unconsumed code (`max 1` active nonce per inviter).
- **Eligibility & `14 d` Cooldown Guardrails (`ADR-0006` §4.2):**
  - Inside `14 d` newcomer cooldown (`ProbationMember` / `< 14 d` tenure): shows calm `#FFF6E5` card (`hourglass.svg` `#B45309` stift icon + `#1E1512` ink): **"You can welcome neighbors in person after 14 days in the community"** + `"<N> days remaining"` (`tabular-nums`).
  - `30 d` accountability pause or daily/monthly quota (`3/day`, `15/month` default) reached: calm cooldown notice with reset window; zero leak of moderation details. `Tourist` sees no QR-issue button (direct route shows `"Only community members can invite neighbors"`).
- **`NIP-58` Community Builder Stamps Card (`22px` `#FFFFFF`):** Warm circular `#F9C53D` medallions (`#1E1512` stift icons, `11.2:1` AAA) for earned milestones (*First Neighbor*, *Warm Host*, *Village Builder*) with horizontal `#F7931A` progress bar and plain note: *"Stamps unlock after each neighbor settles in for 14 days."* **Strictly non-monetary** (zero sats/bounty copy).

| State | Observable UI & Accessibility Behavior (`qa-strategist` Contract) |
| :--- | :--- |
| **Default** | High-contrast `#1E1512`-on-`#FFFFFF` QR visible; live `90 s` countdown + `Cancel` (`>= 48px`); Builder Stamps card shows earned `#F9C53D` medallions + `14 d` matured count. |
| **Loading** | Centered spinner inside `220×220px` `#FFFFFF` QR slot with `"Preparing fresh invite..."` (`Semantics(liveRegion: true)`); buttons disabled to prevent double nonce issue. |
| **Empty** | `0` matured invites shows warm outlined empty stamp slots (`#E2D2BE` dashed ring, `0` black border) + `"Welcome your first neighbor in person to earn your first stamp."` |
| **Error *(incl. Permission & Rate-Limit)*** | `< 14 d` cooldown shows `"You can welcome neighbors in person after 14 days in the community"`. Quota reached / `30 d` pause shows `#FFF6E5` notice with next eligible date. Server error clears QR slot and offers `Try Again` (`>= 48px`). |
| **Offline** | QR cannot be issued without server `ClockPort` nonce: shows `#FFF6E5` banner (`wifi-off.svg`) `"Connect to your community to create a 90-second invite"`; earned Builder Stamps remain visible from local cache. |
| **Reduced-Motion / RTL** | `disableAnimationsOf == true` steps progress bar once per second with `Duration.zero` (no smooth sweep/pulse). RTL mirrors stamp row and header while keeping `1:30` countdown `LTR`-formatted. |

---

## 4. Surface 3 — Merchant-Payment Proof-of-Presence (`Tourist` vs. `Move` & 1-Tap Return Home)

**Sheet & Visitor Banner Contract (`ADR-0006` §4.2 — Never Auto-Switches):**
- **Verified Trigger Only:** Opens as a dismissible `28px` bottom sheet on `#F7F1E8` *only* after settled payment to a verified merchant whose `kijiji_community` attestation verified offline against pinned `NIP-11`. Focus traps inside the sheet and returns to the payment receipt on dismiss. *(Mode B/C merchants without relay-visible settlement never show a spoofed prompt; they use Surface 2's `90 s` QR.)*
- **Verified Community Card (`22px` `#FFFFFF`, `0` black border):** Community avatar, name, city/region (zero GPS), verified checkmark line `"Verified by payment at <Shop Name>"`, and reassurance: *"Your Bitcoin wallet and Home Community stay safe."*
- **Two Unambiguous Actions (`>= 48px` full-width stadium pills, `12px` vertical gap):**
  1. **Primary / Light (`#F7931A` fill, `#1E1512` ink, `7.8:1` AAA):** **`Explore as Visitor (7 days)`** — Subtext: *"Browse local shops, market, discounts, and public events in read-only mode. Your Home Community stays untouched for 1-tap return."* (`CommunityRole::Tourist`; Home Relay is never notified.)
  2. **Secondary / Deliberate (`#E2D2BE` fill, `#1E1512` ink, `12.1:1` AAA):** **`Move to This Community`** — Opens deliberate step requiring a **`90 s` in-person QR scan** or **Admin Invite Code**, paired with a `#FFF6E5` warning card (`#B45309` icon + `#1E1512` ink): *"Moving pauses your Home Community while you're away. Your profile, shop, and lessons stay saved until you return."*
  3. **Dismiss (`Not now`, `>= 48px`):** Closes sheet; zero relay changes.
- **Persistent Calm Visitor Banner & Settings 1-Tap Return:**
  - While `Tourist` is active, a borderless **`#F9C53D` `surfaceSunGold` banner (`#1E1512` ink, `11.2:1` AAA, `22px` radius)** sits at the top of the `#F7F1E8` body sheet (preserving the clean 3-element `EspressoMasterHeader`): `compass.svg` / `tourist.svg` stift icon + `"Visiting <Community> · <N>d left"` (`tabular-nums`) + compact `#1E1512` pill (`#FFFFFF` ink, `>= 48px` tap target) **`Return Home`**.
  - **Settings -> Community** always displays a `#FFFFFF` card with a full-width primary pill **`Return to <Home Community>`** (`>= 48px`) that closes the visited relay, clears visited RAM cache, and restores Home in 1 tap.

| State | Observable UI & Accessibility Behavior (`qa-strategist` Contract) |
| :--- | :--- |
| **Default** | Post-payment sheet shows verified card + `Explore as Visitor (7 days)` + `Move to This Community` + `Not now`; active Visitor sees calm `#F9C53D` banner + Settings 1-tap `Return to <Home Community>`. |
| **Loading** | Active choice pill shows inline progress (`"Connecting as Visitor..."` / `"Returning to <Home Community>..."`); sibling choices disabled to prevent double relay switches. |
| **Empty** | No verified community attestation (or Mode B/C merchant) = sheet does not auto-open; standard payment receipt remains undisturbed with optional subtle note `"Ask the shopkeeper for a 90-second QR to join"`. |
| **Error *(incl. Permission & Rate-Limit)*** | Expired `300 s` PoP window, below `POP_MIN_SETTLED_SATS`, or invalid attestation shows uniform `#FDECEC` notice `"This visit pass expired. Ask a shopkeeper for a 90-second invite QR."` (`ADMISSION_INVITE_INVALID`). In `Tourist` mode, tapping restricted actions (post/invite/private channels) displays calm `#FFF6E5` sheet `"Visitors can browse public spaces. Join in person to post or invite."` |
| **Offline** | Sheet disables network switch actions with `#FFF6E5` notice `"Connect to the internet to explore <Community>"`; `Return to <Home Community>` remains available to queue instant reconnect once online. |
| **Reduced-Motion / RTL** | `disableAnimationsOf == true` opens/dismisses sheet and toggles Visitor banner without slide/spring physics. RTL mirrors banner layout and icons while preserving `7 days` / `<N>d` numeric clarity. |

---

## 5. Surface 4 — Upgraded 2nd-Screen Countertop POS Display (`?pos_display=pos_<32hex>`)

**Strict Isolation & State Grammar (`ADR-0006` §4.5, `SEC-P4S6-SPEC-05` Preserved):**
- Read-only countertop surface: **zero** wallet keys, balance, history, dock, or owner controls; **zero** external image/font fetches (`/app/*` keeps `img-src 'self' data:` unchanged).
- **Idle (`pos_display_idle`):** Same-origin merchant cover/avatar strip (via `/api/v1/pos-display/sessions/{token}/branding/{avatar|cover}`, clean monogram fallback) + Shop Name + `"Ready for Bitcoin payment"` on `#1E1512` (or `#F7F1E8` Daylight toggle, `>= 48×48px`).
- **Pending (`pos_display_active_qr`):** Compact merchant header -> bold **local fiat (`KES 450`)** + clear **sats (`3,500 sats`)** (`Public Sans` bold, `tabular-nums`, `LTR`) -> pure **`#FFFFFF` quiet-zone QR (`>= 20px` padding, `#1E1512` modules, `17.9:1` AAA)** inside a borderless `22px` card. Scales cleanly down to `320×640` portrait without clipping QR or amount.
- **Paid Celebratory State (`pos_display_paid_kijiji_yellow` — replaces legacy `#15803D` green):**
  1. Immediately clears QR & invoice (`invoice: null`) on `status == "paid"` (zero stale QR ever visible).
  2. Full-bleed **Kijiji-yellow (`#F9C53D` `surfaceSunGold`) canvas** with **dark espresso ink (`#1E1512` `inkPrimary`, `11.2:1` WCAG AAA — STRICTLY NEVER white text on yellow!)**.
  3. Stift check medallion (`check-circle.svg`) + bold **`"Thank you!"`** (`#1E1512`) + settled amount (`KES 450 · 3,500 sats`, `#1E1512` / `#5D4B43` `5.1:1` AA, `tabular-nums`) + **bundled local Kijiji warm line-art illustration** (`#1E1512` ink on `#FFFFFF` die-cut sticker fill, `0` network calls).
  4. **Optional `Print Receipt` Pill (`SEC-M2UX-02` — Native Android Merchant POS ONLY):** Rendered **strictly on the native Android Merchant POS Paid screen** (`#1E1512` fill, `#FFFFFF` text `17.9:1` AAA, `>= 48px`) — **NEVER** on the customer-facing read-only Web `?pos_display=pos_<32hex>` countertop display! Visible on the merchant's Android device ONLY when the merchant enabled an OS-paired Classic Bluetooth SPP/RFCOMM printer in Settings (`FF_RECEIPT_PRINTER_ENABLED = true`, `0` scan/location permissions). **Strictly non-blocking:** printer offline / Bluetooth off / out-of-paper / timeout shows a compact dismissible inline notice (`#FFF6E5` / `#FDECEC` with `Retry` pill) and NEVER blocks or rolls back the settled payment.
  5. **Deterministic `5 s` Auto-Reset (`pos_display_paid_countdown`):** Displays `"Next customer in 5 s"` (`tabular-nums`, `1 s` ticks) returning cleanly to Idle via deterministic fake-async timer (`0` real sleeps in tests).

| State | Observable UI & Accessibility Behavior (`qa-strategist` Contract) |
| :--- | :--- |
| **Default** | Countertop 3-stage cycle: `Idle` -> `Pending` (fiat + sats + `#FFFFFF` QR) -> `Paid` (`#F9C53D` canvas, `#1E1512` `"Thank you!"`, bundled illustration, `5 s` reset; `0` printer buttons on Web `?pos_display=`). Native Android Merchant POS Paid screen shows optional `Print Receipt` when BT printer enabled. |
| **Loading** | Subtle progress indicator on initial session handshake (`"Connecting countertop screen..."`); merchant avatar fades/swaps in without shifting QR or price geometry. |
| **Empty** | `Idle` awaiting merchant charge displays Shop Name + subtle branding (or clean monogram if no avatar/cover uploaded) + `"Ready for Bitcoin payment"`. |
| **Error *(incl. Permission & Rate-Limit)*** | Invalid/expired/revoked `?pos_display=` token (`404`) or malformed BOLT11 clears any QR immediately and shows neutral `#FDECEC` card `"Display session ended. Reopen from Shop POS."` (zero enumeration leak). On native Android Merchant POS only, printer faults (`BluetoothDisabled`, `PrinterDisconnected`, `PaperOut`, `WriteTimeout`) show non-blocking inline warning `"Receipt couldn't print — payment is complete"` + `Retry` (`>= 48px`). |
| **Offline** | Stale Pending QR MUST clear/mask deterministically on **`>= 2` consecutive poll errors (`6 s` at `3 s` poll interval) OR `now >= expiresAtUnix`** (`QA-M2UX-01`), showing `#FFF6E5` banner (`wifi-off.svg`) `"Reconnecting to shop..."` so customers never pay an expired invoice. |
| **Reduced-Motion / RTL** | `disableAnimationsOf == true` transitions Idle -> Pending -> Paid instantaneously (zero pulse/confetti; discrete `1 s` text countdown `5 s -> 0 s`). RTL mirrors header/copy while keeping `KES`, `sats`, and QR quiet zone strictly `LTR`. |

---

## 6. Surface 5 — Classroom 1:1 Mirror vs. Fork Provenance Cards & Local-Only Privacy Badge

**Card, Provenance & Privacy Contract (`ADR-0006` §4.4 — Zero Raw HTML, Local Blossom Only):**
- **Borderless Course Card (`22px` `#FFFFFF` on `#F7F1E8`, `0` black border):** Optional editorial thumbnail on `#FDFBF7` (`surfaceEditorialTint`), course title (`#1E1512`), lesson/quiz completion count (`tabular-nums`), and **one explicit plain-language attribution pill** (zero technical Nostr/fork jargon):
  - **1:1 Live Mirror (`live_mirror`):** `#E2D2BE` (`surfaceCappuccino`) pill + `#1E1512` ink (`12.1:1` AAA) + `eye.svg` stift icon -> **`View only · Author: <Origin>`** *(detail note: "Shared directly from <Origin>. Files load privately from your own community.")*
  - **Local Fork / Translation (`fork_adapt`):** `#F9C53D` (`surfaceSunGold`) pill + `#1E1512` ink (`11.2:1` AAA) + `edit.svg` / `compose.svg` stift icon -> **`Original author: <Origin> · Edited by <Local>`**
  - **Local Original Course:** Subtle `#F7F1E8` pill (`#1E1512` ink, `16.0:1` AAA) -> **`Local course · <Local>`**
- **Local-Only Privacy Reassurance Badge:** Displayed cleanly on Course Overview and Quiz/Homework submit footer inside a borderless `14px` **`#EEFBF9` (`statusPositiveTint`)** banner with `#0F9F8F` `padlock.svg` stift icon (`3.1:1` non-text) and **`#1E1512` (`inkPrimary`, `16.9:1` AAA)** exact copy:
  - **`Your quiz scores & homework stay encrypted with your local community teachers only`**
- **Attachments & Offline Quiz Ergonomics (`320×640`):** Sanitized PDF (`<= 15 MB`) and audio attachments show file size (`tabular-nums`), `"Saved on phone"` status chip once cached from local Blossom (never fetching Origin Community X), and `>= 48px` full-width quiz option cards with clear selected checkmark + `#F7931A` accent bar (non-color-only state).

| State | Observable UI & Accessibility Behavior (`qa-strategist` Contract) |
| :--- | :--- |
| **Default** | Borderless `#FFFFFF` course cards with unambiguous Mirror/Fork pills, `#EEFBF9` privacy badge, `>= 48px` quiz/attachment rows, and sanitized Markdown rendered without raw HTML. |
| **Loading** | `22px` borderless skeleton cards (`0` layout shift); attachment download displays deterministic progress (`%`, `tabular-nums`) and `Cancel` (`>= 48px`). |
| **Empty** | Zero courses renders centered canonical Chalkboard die-cut sticker (`DESIGN.md` §4) on `#F7F1E8` + `"No lessons here yet. Check back soon as your community teachers add courses."` |
| **Error *(incl. Permission & Rate-Limit)*** | Corrupted/missing attachment offers `Retry Download` (`>= 48px`). Missing local educator key (`CLASSROOM_HOMEWORK_RECIPIENT_INVALID`) blocks submission with `#FFF6E5` notice `"Your answers are saved on this phone until a local teacher is available"` (never sends upstream!). `Tourist` tapping private Class B-1 courses/homework sees `"Join in person to take community quizzes and submit homework."` |
| **Offline** | Cached lessons, PDFs, audio, and `quiz_schema_v1` quizzes work 100% offline; completed quiz scores queue locally inside partitioned SQLite with `#FFF6E5` chip `"Saved offline · will send privately when online"`. |
| **Reduced-Motion / RTL** | `disableAnimationsOf == true` uses instant tab/question transitions and static download progress fill. RTL mirrors lesson prose, pills, and privacy badge while keeping file sizes (`MB`) and scores (`4/5`) cleanly readable. |

---

## 7. Canonical Observable State Transitions & QA Verification Hooks

Every Milestone 2 flow exposes deterministic transitions and locale-independent widget `Key`s so `implementer` and `qa-strategist` share one exact acceptance contract (`NEG-19`–`NEG-23`, `0` real sleeps in tests):

| Surface | Canonical State Machine | Stable Locale-Independent Widget `Key`s | Deterministic Timer & Guard Assertions |
| :--- | :--- | :--- | :--- |
| **1. Onboarding** | `Welcome -> SpendPinCreateConfirm (4-12 digits) -> KeysCreated -> JoinInput -> Preview7Fields -> BackupOffer (LOCKED_UNBACKED) -> BackupVerified (ACTIVE)` | `kijiji_onboard_welcome`, `kijiji_onboard_spend_pin_input`, `kijiji_onboard_spend_pin_confirm_input`, `kijiji_onboard_spend_pin_confirm_btn`, `kijiji_onboard_create_btn`, `kijiji_onboard_scan_qr_btn`, `kijiji_onboard_enter_code_btn`, `kijiji_onboard_invite_error_banner`, `kijiji_onboard_preview_card`, `kijiji_backup_words_grid`, `kijiji_backup_quiz_step`, `kijiji_backup_flag_secure_badge` | `0` pilot strings (`Bitcoin Babies` / `Kimbo`); `0` banned jargon in primary copy; `0` default/hardcoded Spend PIN; `FLAG_SECURE` active on Spend PIN, 12-word reveal/confirm, and `NIP-49` export; uniform `ADMISSION_INVITE_INVALID` & `ADMISSION_RATE_LIMITED`. |
| **2. `90 s` QR & Stamps** | `Eligible -> IssuingNonce -> ShowingQr (90s..1s) -> Expired (0s) \| Redeemed` / `Cooldown14d` / `QuotaOrPause` | `kijiji_qr_invite_sheet`, `kijiji_qr_quiet_zone`, `kijiji_qr_countdown_bar`, `kijiji_qr_expired_state`, `kijiji_qr_redeemed_state`, `kijiji_qr_cooldown_14d`, `kijiji_builder_stamps_card` | `VirtualClock` exact `90 s -> 0 s` unmount (zero stale QR); `<= 15 s` danger icon+color shift; `14 d` cooldown blocks QR & stamp credit; `0` monetary/sats bounty strings. |
| **3. Merchant PoP** | `PaymentSettled -> PopSheetOpen -> TouristActive (VisitorBanner) -> ReturnHome` / `MoveConfirm -> Scan90sQr` | `kijiji_pop_sheet`, `kijiji_pop_explore_visitor_btn`, `kijiji_pop_move_btn`, `kijiji_pop_not_now_btn`, `kijiji_visitor_banner`, `kijiji_visitor_banner_return_home_btn`, `kijiji_settings_return_home_btn` | Never auto-switches without explicit tap; Home Relay unnotified in `Tourist`; `Move` warns dormant Home + requires `90 s` QR or Admin code; `Tourist` denied writes/private channels. |
| **4. 2nd POS Screen & Native POS Print** | `Idle -> Pending (ActiveQR) -> PaidYellow (invoice: null, 5s..0s) -> Idle` / `OfflineMasked` / `SessionEnded404` | `pos_display_idle`, `pos_display_active_qr`, `pos_display_paid_kijiji_yellow`, `pos_display_paid_countdown`, `pos_display_offline_banner`, `pos_display_session_ended_card`; *(Native Android Merchant POS Paid ONLY:)* `merchant_pos_print_receipt_btn`, `merchant_pos_printer_notice` | Immediate QR unmount on `paid`; `#1E1512` on `#F9C53D` (`11.2:1`, `0` white text on yellow); `0` external URLs; `0` printer button on Web `?pos_display=`; offline masks QR at `>= 2` consecutive poll errors (`6 s` at `3 s` interval) OR `now >= expiresAtUnix`; fake-async `5 s -> 0 s` ticks via `pos_display_paid_countdown`; native printer faults strictly non-blocking. |
| **5. Classroom** | `Catalog -> CourseDetail (Mirror \| Fork \| Local) -> LessonView -> QuizSubmit (LocalE2EE)` | `kijiji_course_provenance_pill`, `kijiji_classroom_privacy_badge`, `kijiji_attachment_local_cache`, `kijiji_quiz_option_btn`, `kijiji_classroom_offline_queue_chip`, `kijiji_classroom_missing_educator_notice` | Exact pill text (`View only · Author: <Origin>` vs. `Original author: <Origin> · Edited by <Local>`); exact `#EEFBF9`/`#1E1512` privacy copy; `0` raw HTML; `0` requests to Origin X; missing educator fails closed cleanly. |

**Mandatory Cross-Surface Widget Test & Lockstep Migration Rules (`QA-M2UX-01`):**
- **Touch Target & Narrow-RTL Overflow Gate:** Because `buildKijijiTheme()` (`theme.dart:132,145`) currently defaults buttons to `Size(44, 44)`, **every Surface 1–5 widget test MUST explicitly assert `size.width >= 48 && size.height >= 48`** on all interactive controls AND **`tester.takeException() == null`** at **`Size(320, 640)`** with **`TextScaler.linear(1.3)`** and **`TextDirection.rtl`**.
- **Lockstep POS Key Migration:** Renaming `pos_display_paid_green -> pos_display_paid_kijiji_yellow` (and updating `#15803D` -> `#F9C53D`) MUST migrate [`finetune_round1_ux_test.dart:677,758,941`](../../apps/client_flutter/test/finetune_round1_ux_test.dart#L677) and [`slice6_live_boundaries_test.dart:659`](../../apps/client_flutter/test/slice6_live_boundaries_test.dart#L659) **in lockstep during the Surface 4 slice (NOT M2.1)** while preserving `pos_display_paid_countdown` (`customer_pos_display_screen.dart:1051`).

---

## 8. Gate Readiness & Cross-Role Handoff (`author != verifier`)

- **Independent `design` Review of `ADR-0006` & Roadmap (Milestone 2 Scope — [`KIJIJI_PILOT_ROADMAP_AND_ALIGNMENT.md`](../planning/KIJIJI_PILOT_ROADMAP_AND_ALIGNMENT.md#L154)):** **`PASS`** — Round 2 remediation closes `SEC-M2UX-01`, `SEC-M2UX-02`, and `QA-M2UX-01`; all 5 Milestone 2 surfaces satisfy Master-Shell v2 borderless grammar (`0` hard black borders), WCAG 2.1 AA/AAA contrast ratios, `>= 48px` `320×640` touch targets, exact 6-state matrices, and Zero-GPS trust-and-safety invariants. *(Milestone 3 `/admin/` web dashboard UX remains queued for pre-Milestone 3.)*
- **Authoring Handoff (`author != verifier` enforced — ready for Round 2 verification):**
  - **`security-auditor`:** Re-verify `SEC-M2UX-01` (user-chosen `4–12` digit Spend PIN with `0` defaults + `FLAG_SECURE` on Spend PIN, 12-word backup, and `NIP-49` export) and `SEC-M2UX-02` (`Print Receipt` strictly native Android Merchant POS only, absent from Web `?pos_display=`).
  - **`qa-strategist`:** Re-verify `QA-M2UX-01` (`>= 2` consecutive poll errors [`6 s`] / `now >= expiresAtUnix` offline QR mask, retained `pos_display_paid_countdown`, lockstep test migration scoped to Surface 4, complete locale-independent `Key` inventory, and `>= 48px` + `Size(320, 640)` + `TextScaler.linear(1.3)` + `TextDirection.rtl` widget-test gate).
  - **`implementer`:** Enforce `>= 48px` overrides on all Surface 1–5 controls, ship user-chosen Spend PIN + `FLAG_SECURE`, keep `Print Receipt` strictly native Android Merchant POS only, migrate `#15803D -> #F9C53D` + lockstep test keys in the Surface 4 slice, and keep `#0F9F8F` icon-only on `#EEFBF9`.
