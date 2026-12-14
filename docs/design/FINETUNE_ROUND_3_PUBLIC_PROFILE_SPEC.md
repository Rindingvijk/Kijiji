# Finetune Round 3 — Calm Public Profile & Slide-to-Full-Screen Expansion Spec

> **Owner:** `design` (`docs/design/DESIGN.md` v2 custodian)  
> **Status:** Implementation-Ready Specification (Phase 4 · Accepted Flutter/Dart + Rust Stack per `ADR-0001`–`ADR-0005`; Founder-approved 2026-12-14)  
> **Visual Baseline:** `docs/design/DESIGN.md` v2 & `docs/design/FINETUNE_ROUND_2_UX_SPEC.md` (Master-Shell v2 — Deep Espresso `#1E1512`, Warm Daylight Paper `#F7F1E8`, Borderless `#FFFFFF` Sheets, Sun-Gold `#F9C53D` Verified Merchant Grammar, Bitcoin Orange `#F7931A`)  
> **Safety & Accessibility Baseline:** `docs/design/DESIGN_AND_SAFETY_PRINCIPLES.md`, WCAG 2.1 AA (`>= 44dp` touch targets), `320×640` narrow-phone zero-overflow proof, RTL (`ur`) + LTR address/sats isolation, `SEC-P4S5-CODE-02` (4-way Shop↔Owner reciprocity), `COPY-PLAIN-01` (zero user-facing protocol jargon), `DAG-03` (zero forbidden Tier-1 imports in `lib/presentation/**`).  
> **Purpose:** Transform `PublicProfileSheet` from a crowded, tall bottom sheet into a calm, breathing, social-grade public profile that opens as a rounded `82%` slide sheet and expands smoothly into a true `100%` full-screen profile view—reclaiming `~172–218px` of vertical space so `Posts`, `Listings`, and `Shop & Deals` are immediately visible above the fold.

---

## 1. Executive Scope & Target Touchpoints

| File | Scope of Change | Tier / Guardrail |
| :--- | :--- | :--- |
| `apps/client_flutter/lib/presentation/screens/public_profile_sheet.dart` | Replace static `RoundedSheetFrame` with `DraggableScrollableSheet` (`0.82` → `1.0` snap), cover-to-white inline action strip, decluttered 4-row identity/meta hierarchy, `⋯` overflow menu (`Copy Profile ID (npub)` + `Report Profile`), profile-jump back history (`_profileHistory`), and removal of redundant `Pay Shop` CTA under `Shop & Deals`. | Tier 3 (`DAG-03`, `COPY-PLAIN-01`, `SEC-P4S5-CODE-02`) |
| `apps/client_flutter/lib/presentation/widgets/rounded_sheet.dart` | Add sibling launcher `showExpandableCommunitySheet<T>` (`useSafeArea: false`, transparent modal scaffold so `PublicProfileSheet` smoothly animates corner radius `28px → 0px` and bleeds cover under top safe area). Leave existing `showRoundedCommunitySheet` untouched for all other modals (`MODAL-CLIP-01`). | Tier 3 (`MODAL-CLIP-01`, `DAG-03`) |
| `apps/client_flutter/test/slice5_profiles_communities_dms_test.dart` | Update line `299` where removed `public_profile_pay_shop_btn` was asserted (verify `findsNothing` + top `public_profile_pay_btn` `findsOneWidget`); preserve `SEC-P4S5-CODE-02` direct `Scaffold(body: PublicProfileSheet(...))` mount compatibility (lines `739`, `763`). | Test parity |
| `apps/client_flutter/test/finetune_round_3_public_profile_test.dart` *(new, QA/Implementer)* | Deterministic verification of slide-to-full-screen snap, corner interpolation, top-left Back vs top-right Close, `_profileHistory` back navigation, `⋯` overflow menu (`Copy Profile ID (npub)` & 2-tap `Report Profile`), `320×640` zero-overflow proof, RTL (`ur`) + LTR isolation, and `COPY-PLAIN-01` / `SEC-P4S5-CODE-02`. | Verification gate |

> **Stack & Token Discipline:** Zero new pub dependencies and zero new hex tokens required. Every color and shadow comes directly from `BitcoinBabiesTokens` in `apps/client_flutter/lib/presentation/theme.dart`.

### Authoritative Token Mapping (`theme.dart`)

| Token | Hex | Usage in Calm Public Profile |
| :--- | :--- | :--- |
| `surfaceCardWhite` | `#FFFFFF` | Main sheet body surface, avatar `3px` cutout ring, circular `Message`/`⋯` buttons, `90%`-alpha top cover control pills |
| `surfacePaper` | `#F7F1E8` | Context tab bar track, `Community Member` pill, `Verified Shop Owner` jump row, avatar fallback background |
| `surfaceSunGold` | `#F9C53D` | Shop cover default, `Verified Merchant` badge, `Verified Linked Shop` jump row, active `Shop & Deals` cards *(strictly reserved for verified shop profiles)* |
| `surfaceEditorialTint` | `#FDFBF7` | Calm borderless `Posts` & `Listings` cards inside tabs |
| `surfaceEspresso` | `#1E1512` | Selected context tab pill fill, primary ink (`inkPrimary`), top overlay icons, `#F7931A` button ink (`7.2:1` AAA) |
| `surfaceCappuccino` | `#E2D2BE` | Hairline `1px` outline on `Follow` (unfollowed), `Message`, and `⋯` buttons |
| `accentBitcoin` | `#F7931A` | Primary compact `Zap` / `Pay` pill fill (`#1E1512` ink), inline Lightning bolt icon |
| `statusPositive` / `statusPositiveTint` | `#0F9F8F` / `#EEFBF9` | `Following` active pill ink/fill and brief `Copied` confirmation cue |
| `statusCaution` / `statusCautionTint` | `#B45309` / `#FFF6E5` | Preserved `72-Hour Safety Notice` banner when shop payout target changed recently |
| `statusDanger` | `#C62828` | `Report Profile` icon & text inside `⋯` overflow menu; error state icon |
| `inkPrimary` / `inkSecondary` / `inkMuted` | `#1E1512` / `#5D4B43` / `#7D6B62` | Display name (`19px`), bio & meta text (`13.5px`/`12.5px`), subtle icons & timestamps |
| `hairlineWarm` | `#EDE4D7` | Subtle `1px` border on `⋯` popup menu container |
| `sheetTopRadius` | `28.0` | Slide-sheet top radius (interpolates linearly to `0.0` at full-screen `extent = 1.0`) |

---

## 2. Slide-to-Full-Screen Expansion Architecture (`DraggableScrollableSheet`)

### A. Modal Launcher & Direct-Mount Compatibility
`PublicProfileSheet` is mounted in **two** contexts:
1. **Runtime Modal (`showPublicProfileSheet`):** Launches via `showExpandableCommunitySheet<void>` (`showModalBottomSheet` with `isScrollControlled: true`, `useSafeArea: false`, `backgroundColor: Colors.transparent`, `elevation: 0`, `isDismissible: true`, `enableDrag: true`). Because `useSafeArea: false`, dragging upward smoothly expands into the full viewport including the status-bar area while tapping the dimmed top scrim (`18%` band in slide state) dismisses cleanly.
2. **Direct Widget Mount (`Scaffold(body: PublicProfileSheet(...))` — e.g. `slice5_profiles_communities_dms_test.dart:739,763`):** `DraggableScrollableSheet(expand: false, ...)` renders deterministically inside tight `Scaffold` constraints without unbounded-height errors.

### B. Snap Geometry & Smooth Interpolation Contract
Configure `DraggableScrollableSheet` with a managed `DraggableScrollableController _sheetController` (disposed in `dispose()`):

| Property | Exact Value | Rationale |
| :--- | :--- | :--- |
| `initialChildSize` | `0.82` | Opens as an inviting rounded sheet with clear context scrim above |
| `minChildSize` | `0.50` | Prevents awkward micro-sliver collapse; dragging below/flinging down dismisses |
| `maxChildSize` | `1.0` | True `100%` edge-to-edge full-screen profile view |
| `snap` | `true` | Crisp detents—never stops halfway in an awkward limbo |
| `snapSizes` | `const <double>[0.82, 1.0]` | Exactly 2 calm resting detents: **Slide (`0.82`)** and **Full-Screen (`1.0`)** |
| `expand` | `false` | Preserves transparent scrim tap-to-dismiss in modal routes AND direct `Scaffold` test mounts |

Listen to **both** `NotificationListener<DraggableScrollableNotification>` and `_sheetController.addListener(...)` to maintain `double _sheetExtent` (initialized to `0.82`, clamped `0.50..1.0`):

```text
expandProgress   = ((_sheetExtent - 0.82) / 0.18).clamp(0.0, 1.0)
dynamicTopRadius = 28.0 * (1.0 - expandProgress)          // 28.0px @ 0.82 -> 0.0px @ 1.0
isFullScreen     = _sheetExtent >= 0.94                   // Crisp UI control threshold
effectiveTopSafe = MediaQuery.paddingOf(context).top * expandProgress
coverHeight      = 96.0 + effectiveTopSafe                // Cover glides smoothly under status bar
```

- **Corner Clipping (`MODAL-CLIP-01` Dynamic Variant):** Wrap the sheet body in `ClipRRect(clipBehavior: Clip.antiAlias, borderRadius: BorderRadius.vertical(top: Radius.circular(dynamicTopRadius)))` so scrolling content and the cover banner always clip cleanly along the live curve.
- **Scroll Handoff:** Pass `DraggableScrollableSheet`'s `scrollController` directly into `SingleChildScrollView(controller: scrollController, physics: const ClampingScrollPhysics(), ...)` so dragging upward anywhere on the profile smoothly expands `0.82 → 1.0` first before scrolling inner posts/listings.

### C. Top Cover Overlay Controls & Back-History State Machine

```mermaid
stateDiagram-v2
    [*] --> SlideRoot: Open sheet (extent=0.82, history=[])
    SlideRoot --> FullScreenRoot: Drag up >=0.94 OR tap Expand/Handle
    FullScreenRoot --> SlideRoot: Drag down <0.94 OR tap Collapse/Handle
    SlideRoot --> SlideNested: Tap Verified Linked Card (push pubkey)
    FullScreenRoot --> FullScreenNested: Tap Verified Linked Card (push pubkey)
    SlideNested --> FullScreenNested: Drag up >=0.94 OR tap Expand/Handle
    FullScreenNested --> SlideNested: Drag down <0.94 OR tap Collapse/Handle
    SlideNested --> SlideRoot: Tap Top-Left Back OR System Back (pop history)
    FullScreenNested --> FullScreenRoot: Tap Top-Left Back OR System Back (pop history)
    SlideRoot --> [*]: Tap Top-Right Close (x) OR Scrim OR Drag dismiss
    SlideNested --> [*]: Tap Top-Right Close (x) OR Scrim OR Drag dismiss
    FullScreenRoot --> [*]: Tap Top-Left Back OR System Back (pop route)
```

Exact top overlay layout (`Positioned(top: effectiveTopSafe + 6, left: 8, right: 8)` — zero overlap with system status bar):

| State | Top-Left Control | Top-Center Handle | Top-Right Controls |
| :--- | :--- | :--- | :--- |
| **Slide (`extent < 0.94`), `history.isEmpty`** | *(Empty — calm cover)* | `public_profile_drag_handle` (`36×4px` pill inside `64×44dp` tap zone; 1-tap animates to `1.0`) | `public_profile_expand_btn` (`Icons.open_in_full_outlined`) + `public_profile_close_btn` (`Icons.close`) |
| **Slide (`extent < 0.94`), `history.isNotEmpty`** | `public_profile_back_btn` (`Icons.arrow_back`, pops `_profileHistory`) | `public_profile_drag_handle` (1-tap animates to `1.0`) | `public_profile_expand_btn` (`Icons.open_in_full_outlined`) + `public_profile_close_btn` (`Icons.close`) |
| **Full-Screen (`extent >= 0.94`), any `history`** | `public_profile_back_btn` (`Icons.arrow_back`: pops `_profileHistory` if non-empty, else closes sheet) | `public_profile_drag_handle` (1-tap collapses to `0.82`) | `public_profile_expand_btn` (`Icons.close_fullscreen_outlined`, collapses to `0.82`); **`public_profile_close_btn` cleanly hidden** so full-screen has one calm primary exit (`←`) |

- **Overlay Button Styling:** Each circular cover button uses a `44×44dp` touch target (`SizedBox(width: 44, height: 44)`) wrapping a `36×36px` visual circle (`#FFFFFF` at `0.90` alpha, `#1E1512` `18–19px` icon) with subtle elevation—maintaining `>12:1` contrast over dark Espresso, custom photo, and Sun-Gold banners alike.
- **Drag Handle Contrast:** On Sun-Gold (`#F9C53D`) shop covers without a photo, render the `36×4px` pill in `#1E1512` (`0.38` alpha); on dark or photo covers, add a gentle top scrim (`#1E1512` `0.22` → `0.0` over `effectiveTopSafe + 40px`) and render the pill in `#FFFFFF` (`0.88` alpha).
- **Keyboard, Mouse & System Back Parity:**
  - `public_profile_expand_btn` and `public_profile_drag_handle` toggle `0.82 ↔ 1.0` with a single tap/click/Enter (`_sheetController.animateTo(target, duration: disableAnimations ? Duration.zero : const Duration(milliseconds: 240), curve: Curves.easeOutCubic)` — or `jumpTo(target)` when `disableAnimations == true`).
  - Wrap sheet in `PopScope(canPop: _profileHistory.isEmpty, onPopInvokedWithResult: ...)` so Android hardware Back and desktop `Escape` pop `_profileHistory` before dismissing the modal.
  - Cap `_profileHistory` to `16` entries (dropping oldest if exceeded) to prevent unbounded stack growth on repeated Owner↔Shop jumps.

---

## 3. Visual Wireframe & Cover-to-White Action Strip

```text
╭───────────────────────────────────────────────────────────╮  <- 28px (slide) -> 0px (full-screen)
│  [ ← ]*             ─────────                 [ ⤢ ] [ × ] │  <- Safe-area-aware cover overlay (* when full-screen/nested)
│                                                           │  <- Cover Banner (96px + effectiveTopSafe)
│  ╭────────╮                                               │
├──┤ Avatar ├───────────────────────────────────────────────┤  <- Cover-to-White seam (Avatar overlaps 28px into cover)
│  │ 64/68  │    [ Follow ]  ( ✉ )  [ ⚡ Pay ]  ( ⋯ )        │  <- Inline Action Strip on #FFFFFF (ZERO dead 34px gap!)
│  ╰────────╯                                               │
│                                                           │
│  Mama Grace Fresh Produce   [✓ Verified Merchant]         │  <- Row 1: 19px w800 Name + inline role badge
│  🏙 Kimbo Center · Stall #4  ·  ⚡ mamagrace@kijiji.app ❐  │  <- Row 2: Single calm meta line (Wrap, LTR lud16)
│                                                           │
│  Fresh local produce, avocado baskets, and eggs every     │  <- Row 3: Concise Bio (13.5px, height 1.4, #5D4B43)
│  morning at Kimbo Center. Pay easily with Bitcoin.        │
│                                                           │
│  ┌─────────────────────────────────────────────────────┐  │  <- (Conditional) 72-Hour Safety Notice (preserved unchanged)
│  │ ⚠ 72-Hour Safety Notice: This shop changed its      │  │     rendered ONLY when payoutTargetChangedRecently == true
│  │   payment address recently.                         │  │
│  └─────────────────────────────────────────────────────┘  │
│                                                           │
│  ┌─────────────────────────────────────────────────────┐  │  <- Row 4 (Conditional): Slim 1-line Verified Owner/Shop
│  │ 👤 Verified Shop Owner · Grace Wanjiku            › │  │     jump card (SEC-P4S5-CODE-02 strict 4-way reciprocity!)
│  └─────────────────────────────────────────────────────┘  │
│                                                           │
│  ┌─────────────────────────────────────────────────────┐  │  <- Context Tabs (IMMEDIATELY visible above the fold!)
│  │   [ Posts ]     [ Listings ]    [● Shop & Deals ●]  │  │
│  └─────────────────────────────────────────────────────┘  │
│                                                           │
│  ACTIVE DEALS                                             │  <- Redundant black "Pay Shop" CTA REMOVED!
│  ┌─────────────────────────────────────────────────────┐  │
│  │ 10% OFF · SATS                                      │  │
│  │ Fresh organic sukuma wiki & avocados today...       │  │
│  └─────────────────────────────────────────────────────┘  │
╰───────────────────────────────────────────────────────────╯
```

### Hit-Test-Safe Transition Stack Geometry
Avoid Flutter negative-`bottom` `Stack` hit-test drop by sizing the top hero `Stack` to **`height: coverHeight + 48.0`** (keeping both the avatar and the entire `44px`-tall action strip strictly inside the `Stack`'s layout bounds):
1. **Background `Column`:** Cover (`height: coverHeight`) directly above solid `#FFFFFF` transition band (`height: 48.0`).
2. **Avatar (`PositionedDirectional(start: 16, top: coverHeight - 28)`):**
   - Outer ring: `64×64px` on narrow screens (`width < 360px`), `68×68px` on standard/wide screens (`width >= 360px`); `3px` solid `#FFFFFF` border + `BitcoinBabiesTokens.cardShadow`.
   - Sits cleanly from `y = coverHeight - 28` to `y = coverHeight + 36..40` (fully inside `coverHeight + 48`).
3. **Inline Action Strip (`PositionedDirectional(start: 16 + avatarSize + gap, end: 16, top: coverHeight + 2, height: 44)`):**
   - `gap = compact ? 8.0 : 10.0`.
   - Seated cleanly on pure `#FFFFFF` directly beside the avatar's lower half, right-aligned (`MainAxisAlignment.end`), using `PositionedDirectional` for automatic Urdu (`ur`) RTL mirroring!

### Action Strip Control Specifications (4 Controls)

| # | Control & Key | Visual Spec | Behavior |
| :--- | :--- | :--- | :--- |
| **1** | **`Follow` / `Following`** (`Key('public_profile_follow_btn')`) | Compact stadium pill (`height: 36px` visual inside `44dp` tap zone). Unfollowed: `#FFFFFF` fill, `1px` `#E2D2BE` border, `#1E1512` ink. Followed: `#EEFBF9` (`statusPositiveTint`), `1px` `#0F9F8F` border (`0.35` alpha), `#0F9F8F` ink (`Icons.check` `13px` shown on `width >= 360px`; text-only `'Follow'`/`'Following'` on `< 360px`). | Calls `widget.facade.toggleFollowPubkey(profile.pubkey)` + `widget.onFollowChanged()`. |
| **2** | **`Message`** (`Key('public_profile_message_btn')`) | Circular outlined icon button (`36×36px` visual on `<360px` inside `40×44dp` slot; `40×40px` visual on `>=360px` inside `44×44dp` slot). `#FFFFFF` fill, `1px` `#E2D2BE` border, `Icons.mail_outline` (`17–18px`, `#1E1512`), tooltip `'Message'`. | Pops sheet and calls `widget.onMessageProfile(profile)` (opens Private DM thread). |
| **3** | **`Zap` / `Pay`** (`Key('public_profile_pay_btn')`) | Prominent Bitcoin-Orange (`#F7931A`) stadium pill (`height: 36px` visual inside `44dp` tap zone), `#1E1512` bold ink (`7.2:1` AAA contrast), `Icons.bolt` (`14–15px`) + **`Pay`** on Shop profiles (`isShopProfile == true`) or **`Zap`** on Personal profiles (`isShopProfile == false`). | Pops sheet and opens `BitcoinAmountSheet(mode: profileZap)` via `_openProfilePayOrZap` (preserving Decision A2, Spend PIN, Web `KEYSTORE_UNAVAILABLE`, and 72h anti-swap check!). |
| **4** | **`⋯` Overflow Menu** (`Key('public_profile_more_btn')`) | Circular outlined `PopupMenuButton` (`36×36px` visual on `<360px` inside `40×44dp` slot; `40×40px` visual on `>=360px` inside `44×44dp` slot). `#FFFFFF` fill, `1px` `#E2D2BE` border, `Icons.more_horiz` (`18px`, `#1E1512`), tooltip `'More options'`. | Opens `#FFFFFF` (`16px` radius, `#EDE4D7` `1px` border) menu with exactly 2 items (each `minHeight: 48dp`):<br>• **`Copy Profile ID (npub)`** (`Key('public_profile_copy_npub_btn')`, `Icons.copy_outlined`) → copies `profile.pubkey` & shows calm SnackBar `'Profile ID copied'`.<br>• **`Report Profile`** (`Key('public_profile_report_btn')`, `Icons.flag_outlined` `#C62828`) → closes sheet & invokes `widget.onReportProfile(profile)` (2-tap confidential reporting, zero reporter pubkey exposure). |

### Exact `320×640` Narrow-Phone Horizontal Pixel Budget Proof (`0.0px` Overflow)

| Width Allocation on `320.0px` Viewport (`textScale = 1.0`) | Exact Pixels | Formula / Notes |
| :--- | :---: | :--- |
| Left outer padding (`start`) | `16.0px` | `EdgeInsetsDirectional` |
| Circular avatar (`compact` `< 360px`) | `64.0px` | `3px` `#FFFFFF` ring + `58px` photo/monogram |
| Gap between avatar & action strip | `8.0px` | Clean breathing channel |
| Right outer padding (`end`) | `16.0px` | Symmetric outer margin |
| **Remaining Action Strip Budget** | **`216.0px`** | `320.0 - (16.0 + 64.0 + 8.0 + 16.0) = 216.0px` |
| 1. `Follow` / `Following` pill (`compact` worst-case `'Following'`, `11.5px w700`, `8px` h-pad, `2px` border) | `68.0px` | `'Following'` ≈ `50px` text + `16px` pad + `2px` border (`'Follow'` ≈ `52px`) |
| Gap 1 | `4.0px` | Clear touch separation |
| 2. `Message` circular icon button (`36px` circle inside `40×44dp` slot) | `40.0px` | `Icons.mail_outline` `17px` |
| Gap 2 | `4.0px` | Clear touch separation |
| 3. `Zap` / `Pay` `#F7931A` pill (`14px` bolt + `2px` + `'Zap'`/`'Pay'` `11.5px w800` + `9px×2` h-pad) | `56.0px` | `14 + 2 + 22 + 18 = 56.0px` |
| Gap 3 | `4.0px` | Clear touch separation |
| 4. `⋯` Overflow menu button (`36px` circle inside `40×44dp` slot) | `40.0px` | `Icons.more_horiz` `18px` |
| **Worst-Case Total Used (`'Following'` state)** | **`216.0px`** | `68 + 4 + 40 + 4 + 56 + 4 + 40 = 216.0px <= 216.0px` (**`0.0px` overflow**) |
| **Standard Phone (`390.0px` viewport, `68px` avatar, `10px` gap, `280.0px` budget)** | **`258.0px`** | `86 (icon+Following) + 6 + 44 + 6 + 66 + 6 + 44 = 258.0px` (**`+22.0px` spare headroom**, strict `>= 44×44dp` on all 4 buttons) |

- **Large-Font, Long-Locale & Headless Test (`Ahem`) Safety Guard:** Wrap the `Follow` button inside `Flexible(child: ...)` (`maxLines: 1, softWrap: false, overflow: TextOverflow.ellipsis`, `minWidth: 44`) and wrap the `Zap`/`Pay` pill label in `FittedBox(fit: BoxFit.scaleDown)` inside the `216px` `Row`. This guarantees:
  1. On real `Public Sans` (`320px`), `'Following'` (`~50px`) and `'Zap'`/`'Pay'` (`~22px`) render **completely un-truncated** with `0.0px` overflow.
  2. In headless `flutter test` (`Ahem` square-glyph font where `9 chars × 11.5px = 103.5px` at `320×640` in `slice5_profiles_communities_dms_test.dart:571`), `Flexible` absorbs Ahem's wider metrics cleanly with **`0.0px` `RenderFlex` overflow** (leaving `>= 60px >= 44px minWidth` after `Message` `40px` + `Zap` `65px` + `⋯` `40px` + `12px` gaps).
  3. When OS font scaling exceeds `1.25×` (`textScaler.scale(12) > 15`), seamlessly step down into a right-aligned `Wrap(spacing: 6, runSpacing: 6)` below the cover seam so large-text users retain `0.0px` overflow and full legibility.

### Vertical Above-the-Fold Space Reclaimed (`320×640`, `82%` Sheet = `525px`)

| Section | Pre-Round-3 Height | Round 3 Height | Net Saved |
| :--- | :---: | :---: | :---: |
| Cover (`96px`) + Post-Avatar Band | `96 + 34 = 130px` | `96 + 48 = 144px` *(includes entire Action Strip!)* | — |
| Identity + Meta Rows | `24 + 6 + 28 + 8 + 30 + 10 = 106px` | `26 + 6 + 36 + 8 = 76px` *(single calm meta line, `npub` moved to `⋯`)* | `-30px` |
| Bio (2 lines) | `38 + 10 = 48px` | `38 + 10 = 48px` | `0px` |
| Verified Linked Card (conditional) | `58 + 12 = 70px` | `44 + 12 = 56px` *(slim 1-line card)* | `-14px` |
| Separate 4-Button Action Bar | `90 + 14 = 104px` *(wraps on `320px`)* | `0px` *(merged into Cover-to-White strip!)* | `-104px` |
| Context Tabs (`Posts \| Listings \| Shop & Deals`) | `38 + 12 = 50px` | `44 + 12 = 56px` | `+6px` |
| Redundant Black `Pay Shop` CTA | `48 + 10 = 58px` | **`0px` (DELETED)** | `-58px` |
| **Total Overhead Before First Deal / Post** | **`566px` (`0px` visible on `320×640`!)** | **`380px` (Shop) / `324px` (Member)** | **`-186px` to `-218px` (`145–201px` content immediately visible!)** |

---

## 4. Decluttered Identity, Meta & Context Tabs Hierarchy

Body padding below the transition `Stack`: `EdgeInsets.fromLTRB(16, 10, 16, MediaQuery.viewInsetsOf(context).bottom + MediaQuery.viewPaddingOf(context).bottom + 24)`.

1. **Row 1 — Display Name + Inline Role Badge:**
   - `Wrap(spacing: 8, runSpacing: 4, crossAxisAlignment: WrapCrossAlignment.center)`:
     - **Display Name (`Key('public_profile_name')`):** `19px`, `FontWeight.w800`, `#1E1512`, `height: 1.2`.
     - **Inline Role Badge (`Key('public_profile_role_badge')`):**
       - *Shop (`profile.isShopProfile == true`):* `#F9C53D` (`surfaceSunGold`), `Icons.verified_outlined` (`13px`, `#1E1512`), `profile.roleBadge` (`11px`, `w800`, `#1E1512`), `padding: 8×3`, `borderRadius: 999`. **Sun-Gold is strictly forbidden on non-shop profiles.**
       - *Member (`profile.isShopProfile == false`):* `#F7F1E8` (`surfacePaper`), `profile.roleBadge` (e.g., `'Community Member'`, `11px`, `w700`, `#5D4B43`), `padding: 8×3`, `borderRadius: 999`.
2. **Row 2 — Single Calm Meta Line (`Wrap(spacing: 8, runSpacing: 4, crossAxisAlignment: WrapCrossAlignment.center)`):**
   - **Coarse Zero-GPS Neighborhood** *(when non-empty)*: `Icons.location_city_outlined` (`13px`, `#7D6B62`) + `profile.neighborhoodLabel!` (`12.5px`, `w600`, `#5D4B43`) — plain inline text (no gray pill). Zero GPS coordinates or map links (`SEC-P1-002`).
   - **Subtle Dot (`·`):** Shown only when both neighborhood and Lightning address exist (`ExcludeSemantics`, `#7D6B62`).
   - **Tap-to-Copy Lightning Address (`Key('public_profile_copy_lud16_btn')`)** *(when `profile.lud16` is non-empty)*:
     - `InkWell` (`borderRadius: 8`, `ConstrainedBox(minHeight: 36)` visual / `44dp` tap zone via `MaterialTapTargetSize.padded`) wrapping `Directionality(textDirection: TextDirection.ltr)`:
       - `Icons.bolt` (`13px`, `#F7931A`) + `3px` + `Text(_copiedLud16 ? 'Copied' : profile.lud16!, maxLines: 1, overflow: TextOverflow.ellipsis, style: 12.5px w700, color: _copiedLud16 ? #0F9F8F : #5D4B43)` + `4px` + `(_copiedLud16 ? Icons.check_circle_outline #0F9F8F : Icons.copy_outlined #7D6B62, 12px)`.
     - Copies `profile.lud16!` to clipboard and auto-reverts `_copiedLud16` to `false` after `2.5s` via a cancellable `Timer` (cancelled in `dispose()` and on `_jumpToProfile()`).
   - *Removed from hero:* Separate stacked role/location pill row and `npub` pill chip (`public_profile_npub`).
3. **72-Hour Safety Notice *(Conditional — Unchanged)*:**
   - When `profile.isShopProfile && profile.payoutTargetChangedRecently`, render `Key('public_profile_payout_guard_banner')` directly above the bio (`#FFF6E5`, `Icons.gpp_maybe_outlined` `#B45309`, `'72-Hour Safety Notice: This shop changed its payment address recently.'`). **Never hide, shorten, or weaken.**
4. **Row 3 — Concise Bio:**
   - Rendered only when `profile.about.trim().isNotEmpty`: `13.5px`, `height: 1.4`, `#5D4B43` (`inkSecondary`).
5. **Row 4 — Slim Verified Linked Shop / Owner Jump Row *(Conditional — `SEC-P4S5-CODE-02`)*:**
   - Rendered **strictly** when `widget.facade.loadVerifiedLinkedProfile(profile) != null` (unchanged 4-way bidirectional Owner↔Shop reciprocity check).
   - `Key('public_profile_linked_card')`: borderless single-line card (`padding: EdgeInsets.symmetric(horizontal: 12, vertical: 10)`, `minHeight: 44dp`, `borderRadius: 14px`):
     - Fill: `linkedProfile.isShopProfile ? #F9C53D : #F7F1E8`.
     - Content: leading `Icons.storefront_outlined` / `Icons.person_outline` (`17px`, `#1E1512`) + `8px` + `Expanded(child: Text.rich(..., maxLines: 1, overflow: TextOverflow.ellipsis))` (`'Verified Linked Shop · '` or `'Verified Shop Owner · '` in `12px w700 #5D4B43` + `linkedProfile.displayName` in `12.5px w800 #1E1512`) + trailing directional `Icons.chevron_right` (`18px`, `#1E1512`).
     - Tap pushes `_currentPubkey` onto `_profileHistory` (capped at `16`), jumps to `linkedProfile.pubkey`, resets `_copiedLud16`, and defaults tab to `2` (`Shop & Deals`) if shop else `0` (`Posts`).
6. **Bottom Context Tabs (`Posts` | `Listings` | `Shop & Deals`):**
   - `#F7F1E8` stadium pill track (`padding: 3`, `borderRadius: 999`); each tab pill has `minHeight: 38px` (`44dp` track height), selected `#1E1512` fill + `#FFFFFF` `w800` text, unselected transparent + `#5D4B43` `w700` text.
   - **`Shop & Deals` Tab:** **Redundant black full-width `Pay Shop` button (`Key('public_profile_pay_shop_btn')`) is REMOVED.** Tab opens directly on `ACTIVE DEALS` (Sun-Gold `#F9C53D` cards) and active `Listings` cards.

---

## 5. Plain-Language Copy Guardrail (`COPY-PLAIN-01`)

| Forbidden User-Facing Term | Required Plain-Human Copy in Round 3 |
| :--- | :--- |
| `Pubkey copied` / `Pubkey` | `Profile ID copied` / `Copy Profile ID (npub)` |
| `LUD-16` / `lud16` / `LNURL` | `Lightning address` (in tooltips/semantics) or direct address `mamagrace@kijiji.app` |
| `NIP-56` / `NIP-59` / `NIP-57` / `NIP-17` | `Report Profile` / `Confidential` / `Zap` / `Message` |
| `kind: 0` / `SHA-256` / `Spark` / `BOLT11` | Never rendered in `PublicProfileSheet` UI |

---

## 6. Observable Six-State Interaction Contract

Per `docs/design/DESIGN_AND_SAFETY_PRINCIPLES.md`, all six states are explicitly defined for `architect`, `security-auditor`, and `qa-strategist`:

| State | Observable UI & State Transition Contract |
| :--- | :--- |
| **`default`** | Opens at `0.82` rounded slide (`28px` radius) with avatar + inline 4-control action strip, display name + inline badge, calm single meta line, bio, conditional 4-way verified linked row, and visible context tabs (`Posts`, `Listings`, `Shop & Deals`). Dragging up or tapping `⤢`/handle smoothly snaps to `1.0` full-screen (`0px` radius, safe-area cover bleed, top-left `←` visible, top-right `×` hidden). |
| **`loading`** | While profile or feed items hydrate asynchronously, display warm-paper (`#F7F1E8`) non-shifting placeholder rows beneath the header with `Semantics(liveRegion: true, label: 'Loading profile')`. Top exit/expand controls (`←`, `⤢`, `×`) remain immediately interactive so users are never trapped. |
| **`empty`** | Unknown/unindexed pubkey falls back safely (`Member <short>…`, monogram avatar, default community bio, hides missing Lightning address & linked card cleanly). Empty bio omits bio spacing. Empty tabs render calm guidance (`No community posts from this profile yet.`, `No active market listings from this profile yet.`, `No active shop deals or listings right now.`). |
| **`error`** | If profile load or action fails, render inline `#FDECEC` banner (`Key('public_profile_error_banner')`, `Icons.error_outline` `#C62828` + plain-language message + LTR `trace_id:` when present + `Retry` action). Zero raw exceptions or protocol jargon. |
| **`permission-denied`** | Unbacked wallet (`LockedUnbacked`) or Web read-only session tapping `Zap`/`Pay` routes fail-closed into `BitcoinAmountSheet`'s Backup Check / Web `KEYSTORE_UNAVAILABLE` phone-custody gate (zero weakened custody friction). Unilateral Shop↔Owner claims silently omit `public_profile_linked_card` (`SEC-P4S5-CODE-02`). |
| **`rate-limited`** | Repeated rapid Follow/Zap/Report triggers display a calm `#FFF6E5` cooldown notice (`Icons.hourglass_empty_outlined` `#B45309`, `'Please wait a moment before trying again.'`) without discarding active tab or `_profileHistory`. |

---

## 7. WCAG 2.1 AA Accessibility, Safety & RTL Checklist

- **Keyboard Navigation & Focus Restoration:**
  - Tab order: Top overlay controls (`← Back` → Drag/Expand → `× Close`) → Action Strip (`Follow` → `Message` → `Zap`/`Pay` → `⋯ More`) → Tap-to-copy Lightning address → Conditional Linked Card → Context Tabs → Active tab cards.
  - Opening and closing the `⋯` overflow menu restores focus to `Key('public_profile_more_btn')`.
  - Dismissing the sheet restores focus to the triggering Townsquare/Market/DM element; `Escape` / system Back pops `_profileHistory` first.
- **Screen-Reader Semantics:**
  - `public_profile_back_btn`: `'Back to previous profile'` when `_profileHistory.isNotEmpty`, else `'Back'`.
  - `public_profile_expand_btn`: `'Expand profile to full screen'` when collapsed; `'Restore profile sheet size'` when full-screen.
  - `public_profile_follow_btn`: `Semantics(button: true, toggled: isFollowing, label: ...)`.
  - `public_profile_message_btn`: `'Message <DisplayName>'`; `public_profile_pay_btn`: `'Pay <DisplayName>'` (shop) / `'Zap <DisplayName>'` (member).
  - `public_profile_more_btn`: `'More profile options'`.
  - `public_profile_payout_guard_banner`: `liveRegion: true` so assistive tech announces recent payout address changes immediately.
- **Non-Color Signaling & Reduced Motion:**
  - Every status pairs color with icon and/or text (`Follow` vs `Following`, `Verified Merchant` icon + text, `72-Hour Safety Notice` shield icon + text, `Copied` check icon + text, selected tab semantic state).
  - When `MediaQuery.disableAnimationsOf(context)` is true, Expand/Collapse uses `_sheetController.jumpTo(target)` (`Duration.zero`) and header control transitions collapse to `Duration.zero`.
- **RTL (`ur`) & LTR Isolation:**
  - All horizontal insets and positioned slots use `EdgeInsetsDirectional` / `PositionedDirectional` / `AlignmentDirectional`.
  - Lightning address (`profile.lud16`), sats readouts (`formatGroupedInt(...) sats`), and `trace_id:` strings are strictly wrapped in `Directionality(textDirection: TextDirection.ltr)`.
- **Community Trust & Safety Parity (Zero Weakening):**
  - `SEC-P4S5-CODE-02`: 4-way bidirectional Owner↔Shop verification remains untouched.
  - Confidential reporting remains **2 taps** (`⋯` → `Report Profile`) with zero reporter pubkey leakage.
  - `72-Hour Safety Notice` (`public_profile_payout_guard_banner`) remains unmissable and un-dismissible when active.
  - `DAG-03`: Zero `dart:ffi`, `lib/core/security/`, `dart:io`, or `dart:js_interop` imports in `lib/presentation/**`.

---

## 8. Authoritative Widget Key Migration Table

| Widget Key | Status | Target & Exact Behavioral Contract |
| :--- | :---: | :--- |
| `public_profile_sheet` | **Preserved** | Root sheet surface inside `DraggableScrollableSheet` (clips `28px → 0px` top radius) |
| `public_profile_banner_memory_image` | **Preserved** | EXIF-stripped RAM banner `Image.memory` |
| `public_profile_avatar_memory_image` | **Preserved** | EXIF-stripped RAM avatar `Image.memory` |
| `public_profile_close_btn` | **Preserved (Scoped)** | Top-right `×` close (`44×44dp`); visible in slide state (`extent < 0.94`), hidden in full-screen (`extent >= 0.94`) |
| `public_profile_name` | **Preserved** | Row 1 display name (`19px w800 #1E1512`) |
| `public_profile_payout_guard_banner` | **Preserved** | Conditional 72-hour shop payment-address change caution banner |
| `public_profile_linked_card` | **Preserved (Slimmed)** | Slim single-line verified 4-way reciprocal Shop↔Owner jump card (`SEC-P4S5-CODE-02`) |
| `public_profile_follow_btn` | **Preserved (Relocated)** | Compact `Follow` / `Following` pill in cover-to-white action strip |
| `public_profile_message_btn` | **Preserved (Compact Icon)** | Circular outlined `Icons.mail_outline` button in cover-to-white action strip |
| `public_profile_pay_btn` | **Preserved (Relocated)** | Prominent `#F7931A` compact `Pay` (shop) / `Zap` (member) pill in cover-to-white action strip |
| `public_profile_report_btn` | **Preserved (Relocated)** | `Report Profile` item inside `⋯` overflow menu (`public_profile_more_btn`); 2-tap confidential report |
| `public_profile_tab_posts`, `public_profile_tab_listings`, `public_profile_tab_shop_deals` | **Preserved** | Bottom context tab pills (immediately visible above the fold) |
| `public_profile_back_btn` | **New** | Top-left `←` (`44×44dp`), visible when full-screen (`extent >= 0.94`) OR `_profileHistory.isNotEmpty`; pops history or closes sheet |
| `public_profile_expand_btn` | **New** | Top-right `⤢` / `⤡` (`44×44dp`), 1-tap `0.82 ↔ 1.0` full-screen toggle for mouse/web/keyboard accessibility |
| `public_profile_drag_handle` | **New** | Subtle centered `36×4px` cover handle inside `64×44dp` tap zone (`0.82 ↔ 1.0` toggle) |
| `public_profile_more_btn` | **New** | Circular `⋯` `PopupMenuButton` trigger in action strip |
| `public_profile_copy_npub_btn` | **New** | `Copy Profile ID (npub)` item inside `⋯` overflow menu (replaces removed hero chip `public_profile_npub`) |
| `public_profile_copy_lud16_btn` | **New** | Inline tap-to-copy Lightning address in Row 2 calm meta line (replaces bulky pill `public_profile_lud16`) |
| `public_profile_role_badge`, `public_profile_copied_snackbar`, `public_profile_error_banner` | **New (Observable)** | Row 1 inline role badge; clipboard copy confirmation SnackBar; error-state inline banner |
| `public_profile_pay_shop_btn` *(design alias: `public_profile_shop_pay_cta`)* | **Removed** | Deleted redundant full-width black `Pay Shop` CTA previously at `public_profile_sheet.dart:931` (`slice5_profiles_communities_dms_test.dart:299` must be updated to assert `findsNothing` + top `public_profile_pay_btn` `findsOneWidget`) |
| `public_profile_npub` | **Replaced** | Removed bulky hero chip (`public_profile_sheet.dart:478`) → replaced by `public_profile_copy_npub_btn` inside `⋯` menu |
| `public_profile_lud16` | **Replaced** | Removed bulky hero pill (`public_profile_sheet.dart:425`) → replaced by `public_profile_copy_lud16_btn` in Row 2 calm meta line |
