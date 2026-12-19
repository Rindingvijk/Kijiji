# Kijiji — Official Design System (`DESIGN.md` v2.1)

> **Status:** Living Master-Shell Design Standard (v2.1 — Neutral Kijiji Platform + Milestone 2 Surfaces)  
> **Platform Identity:** **Kijiji** (`org.kijiji.community` — Neutral, multi-community circular-economy platform via Nostr Relays; *Bitcoin Babies · Kimbo, Ruiru* is Community #1)  
> **Logo Asset (canonical, only):** `moodboard/Logo/kijiji_combined_v2.jpeg` — hand-lettered lowercase "kijiji" wordmark with doodle crown (sprout, house with chimney smoke, smiley, Bitcoin coin, graduation cap) in bold `#1E1512` marker ink on a white die-cut sticker, on Kijiji Mustard (`#E5B22D`). Never redraw, recolor, or replace it with a generic emblem.  
> **Icon Set (canonical — Single Source of Truth):** Hand-drawn **"stift" (marker) icons** — `moodboard/icons/svg-stift/*.svg` (216 canonical filled vector shapes, variable stroke ~2.6–4.6 on a 48×48 grid, tapered ends, slight hand wobble, `fill="currentColor"`). `svg-lijn/` is a fallback only. See **§1.B (Icon Source-of-Truth & Codegen Contract)** below for the mandatory Flutter & Web pipeline.  
> **Core Principle:** Every screen shares **one exact App Shell** (Adaptive Espresso Header + Borderless Card Grammar + 7-Tab Floating Cappuccino Dock). Zero per-screen style drift, zero black card outlines, zero emoji action bars, zero AI-slop. *(Note: Typography and custom icon refinements are actively explored in Stitch before syncing back to `apps/client_flutter`.)*

---

## 1. Unified App Shell (Identical Across All 7 Tabs)

### A. Adaptive Deep Espresso Header (`#1E1512`)
Every single tab starts with the **exact same Deep Espresso (`#1E1512`) top header** curving seamlessly into the overlapping **Warm Paper (`#F7F1E8`)** body sheet (`rounded-t-[28px]`, `-mt-6`).
- **Fixed Top Row (100% identical pixel position on every tab):**
  - **Left:** Live community weather stift icon always colored **Bitcoin Orange (`#F7931A`)** (`sun.svg` / `cloud.svg` / `rain.svg` / `storm.svg` / `moon.svg`, 100% Zero-GPS via Community Relay per `SEC-P1-002`) + **Title**:
    - On **Home:** Active Community Name (e.g., `Bitcoin Babies · Kimbo, Ruiru`)
    - On **all other 6 tabs:** Tab title (`Market`, `Classroom`, `Townsquare`, `Workshop`, `Wallet`, `Settings`)
  - **Right:** `#F7F1E8` notification bell stift icon (`bell.svg`, `23px`) inside a `>= 48×48px` touch target.
- **Adaptive Header Content (Height adapts to what the tab needs):**
  - **Home (Tall):** Sats / local currency balance + eye toggle + `↑ Send` / `↓ Receive` pill buttons.
  - **Market (Medium):** Pill search bar + `Products` / `Merchants` segmented toggle.
  - **Classroom (Medium):** Active community Nostr Lessons subtitle + horizontal `#F7931A` completion progress bar.
  - **Townsquare (Medium):** Active Community ↔ `International` dual-scope switcher + DM pill button + horizontal feed filter chips (`All`, `Discounts`, `Photos`, `Events`).
  - **Workshop (Medium):** Community AI Helper prompt bar + quick-prompt pills.
  - **Wallet (Tall):** `Self-Custody` badge (never expose raw `Spark` / `L1` / `nsec` jargon in primary UI copy) + Sats / local currency balance + `↑ Send` / `↓ Receive` / `QR` scan buttons.
  - **Settings (Compact-Medium):** Member Nostr Profile strip (`avatar`, name, truncated handle, active community pill).

### B. Unified 7-Tab Floating Cappuccino Dock (`#E2D2BE`)
- **Container:** Detached rounded pill capsule (`h-16`, `rounded-full`, `bg-[#E2D2BE]`), **ZERO black outline**, soft warm shadow (`0 8px 24px rgba(30,21,18,0.14)`), inset `12px` left/right and `18px` bottom (`366px` wide inside `390px` viewport; scales cleanly down to `320×640` with `0px` horizontal overflow).
- **Fixed 7-Tab Order & Hand-Drawn Stift Icons (`moodboard/icons/svg-stift/`, `fill="currentColor"`):**
  1. **Home** — `house.svg`
  2. **Market** — `market-stall.svg`
  3. **Classroom** — `graduation-cap.svg`
  4. **Townsquare** — `megaphone.svg`
  5. **Workshop** — `wrench.svg`
  6. **Wallet** — `bitcoin.svg` *(sovereign non-custodial wallet for **all** members)*
  7. **Settings** — `gear.svg`
  - **Utility glyphs:** Notifications → `bell.svg`, QR scan / photo → `camera.svg`, Backup / security / locked states → `padlock.svg`.
  - **Icon Source-of-Truth & Codegen Contract (Mandatory Across All UIs):**
    - **Single Source of Truth:** `moodboard/icons/svg-stift/*.svg` (currently 216 canonical glyphs, 48×48 viewBox, `fill="currentColor"`). Whenever a new UI icon is needed, author or update the SVG in `moodboard/icons/svg-stift/` first; never hand-code one-off vector painters or pull in third-party icon fonts.
    - **Flutter Generation Pipeline:** Run `moodboard/icons/tools/export-flutter.ps1` to regenerate `apps/client_flutter/lib/presentation/widgets/stift_icons_data.dart` (pure Dart binary path registry, zero additional `pubspec.yaml` dependencies).
    - **Flutter Usage & CI Guard:** Every icon in `apps/client_flutter/lib/presentation/**` MUST use `KijijiStiftIcon(StiftIconId.<name>)`. `Icons.*`, `CupertinoIcons.*`, and retired legacy painters (`HandsawIcon`, `RainCloudIcon`) are strictly forbidden and automatically blocked by `apps/client_flutter/test/stift_icon_set_test.dart`.
    - **Web & Admin Dashboard Alignment (`apps/admin_web` *(planned Milestone 3)* / landing):** Web surfaces MUST render icons from the exact same `moodboard/icons/svg-stift/*.svg` canon (48×48 `fill="currentColor"` via safe DOM `createElementNS`, never `innerHTML` injection) and mirror canonical tab/semantic icon assignments (including Workshop → `wrench.svg`).
- **Strict Icon Color Invariant:**
  - **Inactive tabs:** `#261A16` stift icon (`24px`).
  - **Active tab:** Circular `#F7931A` Bitcoin-Orange medallion (`48×48px`, rising `-16px` above the top rim with subtle drop shadow) containing a **`#1E1512` Deep Espresso stift icon (`26px`)**. **NEVER white on orange!**

### C. Consistent Creation FAB (`+`)
- On tabs where members publish (**Market** → Add Product, **Townsquare** → New Note/Event/Discount), show the exact same circular `#F7931A` Floating Action Button (`52×52px`, `#1E1512` `plus.svg` stift icon, soft shadow, `bottom-[96px] right-4`, zero black border).

---

## 2. Borderless Surface, Ink & WCAG 2.1 AA/AAA Token Grammar

**ZERO hard black borders on any card, tile, or dock.** Hierarchy comes cleanly from surface contrast, consistent **`22px` card radius** (`28px` top sheet radius), generous spacing, `>= 48×48px` touch targets, and subtle warm elevation (`0 2px 10px rgba(30,21,18,0.05)`).

| Token | Hex | Usage & Contrast Rules |
| :--- | :--- | :--- |
| `surfaceEspresso` | `#1E1512` | Adaptive top header stage, primary ink (`inkPrimary`), active dark pills |
| `surfaceEspressoElevated` | `#33251F` | Secondary buttons & inputs inside Espresso headers |
| `surfacePaper` | `#F7F1E8` | Main app canvas (Warm Daylight Paper) & `inkOnEspresso` |
| `surfaceCardWhite` | `#FFFFFF` | All standard rounded cards & QR quiet zone (`>= 16px` padding, `#1E1512` modules) |
| `brandMustard` | `#E5B22D` | **Kijiji brand canvas** sampled from the logo & sticker moodboard — landing page hero/feature bands, logo backdrop, splash screen. `#1E1512` ink only (~9:1 AAA). |
| `surfaceSunGold` | `#F9C53D` | Accent tiles (`My Shop · POS`, `Backup`, `Visitor` banner, `Paid` celebration, `Builder` stamps) + **Landing Page Hero/Highlight canvas** |
| `surfaceEditorialTint` | `#FDFBF7` | Subtle matte backgrounds behind editorial thumbnails & long-form excerpts |
| `surfaceCappuccino` | `#E2D2BE` | Floating 7-tab navigation capsule & secondary/provenance pills (`View only`) |
| `accentBitcoin` | `#F7931A` | Primary CTA, live weather icon, active dock medallion, Zap highlight, progress fill |
| `statusPositive` | `#0F9F8F` | Positive deltas & icons on `#EEFBF9` (`statusPositiveTint`) — pair with `#1E1512` text |
| `statusPaidCelebration` | `#15803D` | Settled POS payment confirmation accents on `#DCFCE7` / `#F9C53D` |
| `statusCaution` | `#B45309` | `14 d` cooldown & offline banners on `#FFF6E5` (`statusCautionTint`) |
| `statusDanger` | `#C62828` | Error banners & `<= 15 s` critical QR countdown on `#FDECEC` (`statusDangerTint`) |
| `inkSecondary` / `inkMuted` | `#5D4B43` / `#7D6B62` | Supporting labels & timestamps on light surfaces |

> **WCAG Hard Rule:** **NEVER** place `#FFFFFF` text or icons on `surfaceSunGold` (`#F9C53D`, 1.6:1 FAIL) or `accentBitcoin` (`#F7931A`, 2.3:1 FAIL). Always use `inkPrimary` (`#1E1512`, 11.2:1 / 7.8:1 AAA).

---

## 3. Milestone 2 & Core App Surfaces (All 7 Tabs + Sovereign Flows)

1. **Neutral Kijiji Onboarding:** Zero pilot community strings. Displays **Kijiji** wordmark/logo + welcome village sticker, 1-step `Create My Account` (`#F7931A` pill, `#1E1512` ink), equal-weight `Scan In-Person QR` & `Enter Invite Code`, 7-field non-PII Community Preview card, and Decision A2 `12-Word Backup` (`#F9C53D` card with `FLAG_SECURE`, `1..12` `tabular-nums` grid).
2. **`90 s` Physical QR Invite & `NIP-58` Community Builder Stamps:** High-contrast `#1E1512`-on-`#FFFFFF` ephemeral QR with live `90 s` countdown bar (turns `#C62828` at `<= 15 s`), `14 d` newcomer cooldown notice (`#FFF6E5`), and non-monetary `#F9C53D` Builder Stamp medallions.
3. **Merchant-Payment Proof-of-Presence (`Visitor` vs. `Move`):** Post-payment `28px` sheet offering **`Explore as Visitor (7 days)`** (`#F7931A`) vs. **`Move to This Community`** (`#E2D2BE` + warning). Active Visitors see a persistent `#F9C53D` banner (`Visiting <Community> · <N>d left`) with 1-tap `Return Home`.
4. **Townsquare Multi-Kind Feed:** Same `rounded-[22px]` borderless `#FFFFFF` cards for Normal Posts (`kind 1`), Merchant Discounts (`kind 30402` + `4px` `#F9C53D` left strip), Community Events (`kind 31922/31923` + `#1E1512` date tile), and Long-Form Articles (`kind 30023`). Hand-drawn stift action bar (`chat-bubble.svg`, `repost.svg`, `bolt.svg`, `bookmark.svg` / `bookmark-check.svg` — zero emojis).
5. **Federated Classroom & Countertop POS Display:** Classroom supports `View only` (`#E2D2BE`) vs. `Fork` (`#F9C53D`) provenance pills, attached PDF/audio pills, and private E2EE quizzes. Countertop POS (`?pos_display=`) renders merchant branding + large `#1E1512`-on-`#FFFFFF` QR + `#F9C53D` *"Thank you · Paid"* celebration.

---

## 4. Illustration, Die-Cut Sticker & Web Marketing System

- **Die-Cut Vinyl Stickers (`moodboard/style/` → `apps/client_flutter/assets/stickers/`):**
  - **Style:** Loose, confident hand-drawn `#1E1512` marker linework (slightly wobbly, sketchbook feel), `#FFFFFF` and mustard/gold (`#E5B22D` → `#F9C53D`) fills with light hatching and dashed stitch details, doodle sparkles and motion lines, wrapped in a thick `#FFFFFF` die-cut sticker margin with a soft offset shadow.
  - **App Empty-State Mapping:**
    - *Notifications Empty* → `Gemini_Generated_Image11` | *DMs Empty* → `Gemini_Generated_Image4`
    - *Nostr Relays / Offline Sync* → `Gemini_Generated_Image15` | *Wallet Empty* → `Gemini_Generated_Image5`
    - *Onboarding / Join* → `Gemini_Generated_Image` & `Image13` | *Profile Setup* → `Image14`
    - *Townsquare Empty* → `Image1` | *Events Empty* → `Image8` | *Discounts Empty* → `Image16`
    - *Classroom Empty* → `Image3` | *Workshop Empty* → `Image2` | *Contacts Empty* → `Image10`
    - *Settings* → `Image12` | *Future Spaces* → `Image6` (Garden), `Image7` (Kitchen Café), `Image9` (Tool Library)
- **Sticker Labels & Badges:** Labels, callouts, and section eyebrows are mini die-cut stickers — `#FFFFFF` fill, `#1E1512` hand-drawn marker outline, thick white sticker margin, slight rotation (±2–4°), and a hard offset shadow (`3px 4px 0 rgba(120,80,0,.35)`). Never glassmorphism, gradients, neon, or 3D renders.
- **Web / Landing Page Visual Direction:** Bold, scroll-driven, poster-like layout anchored by **full-bleed `#E5B22D` Kijiji Mustard** bands (matching the logo/sticker backgrounds), `#1E1512` Espresso contrast sections, `#F7F1E8` Warm Paper breathing room, `#F7931A` Bitcoin Orange CTAs (`#1E1512` ink). Every section is triggered by a large hand-drawn die-cut sticker illustration (from `moodboard/style/`), hand-drawn stift icons, sticker labels, and doodle accents (sparkles, motion lines, chimney smoke swirls), alongside real app mockups.
- **Typography:** `Public Sans` baseline with mandatory `tabular-nums` on all sats, fiat amounts, timers, and numbered recovery words; all pill CTA labels `whitespace-nowrap` on wide phones (`<= 2` lines on `320×640`).
