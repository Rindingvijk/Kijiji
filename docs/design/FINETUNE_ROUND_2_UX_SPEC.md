# Finetune Round 2 — UX, Real Nostr Market (`kind: 30402`) & Payment Request Spec

> **Owner:** `design` (`docs/design/DESIGN.md` v2 custodian)  
> **Status:** Implementation-Ready Specification (Phase 4 · Accepted Flutter/Dart + Rust Stack per `ADR-0001`–`ADR-0005`)  
> **Visual Baseline:** `docs/design/DESIGN.md` v2 & `docs/design/FINETUNE_ROUND_1_UX_SPEC.md` (Adaptive Deep Espresso `#1E1512` + Warm Daylight Paper `#F7F1E8` + Borderless `22px` Cards + 7-Tab Floating Cappuccino Dock `#E2D2BE`)  
> **Safety & Accessibility Baseline:** `docs/design/DESIGN_AND_SAFETY_PRINCIPLES.md`, WCAG 2.1 AA (`>= 44–48dp` touch targets), `320×640` narrow-phone zero-overflow guarantee, RTL (`ur`) + LTR financial/address isolation, `COPY-PLAIN-01` (zero user-facing protocol/internal jargon).  
> **Purpose:** Specify all 6 Founder-finalized UX improvements for Finetune Round 2 + Real Community-Relay Nostr Market Listings (`kind: 30402`) + Interoperable Payment Requests via DM without weakening any custody, privacy, anti-spoofing, or moderation control.

---

## Executive Scope & Target Files

| # | Workstream | Primary Presentation Files | Tier-2 Facade / Model Touchpoints |
| :--- | :--- | :--- | :--- |
| **1** | Header Weather Temperature Toggle Fix (zero optical jump) | `lib/presentation/widgets/master_chrome.dart` | None (uses existing `HomeSnapshot.cityTemperatureCelsius`) |
| **2** | Market Tab & Composer Expansion (`kind: 30402` Real Nostr Listing) | `lib/presentation/screens/compose_sheets.dart`, `lib/presentation/tabs/market_tab.dart`, `lib/presentation/app_shell.dart` | `community_models.dart`, `app_runtime_facade.dart`, reuses `image_picker_service.dart` |
| **3** | Townsquare Header Restructure + Scope Filters + DM `+` FAB Fix | `lib/presentation/app_shell.dart`, `lib/presentation/tabs/townsquare_tab.dart` | `community_models.dart` (`InternationalFilter`, `createdAtUnix`, unread DM count) |
| **4** | Wallet Header Polish (remove pill, align eye toggle with balance) | `lib/presentation/app_shell.dart` | None |
| **5** | Edit Profile 2-Button Upload + External Lightning Address Relocation | `lib/presentation/screens/profiles_settings_sheet.dart`, `lib/presentation/tabs/settings_tab.dart`, `lib/presentation/app_shell.dart` | `app_runtime_facade.dart` (revert-to-app-wallet helper) |
| **6** | Receive Static Lightning QR Default + Keyboard-Safe `+ Note` Dialog + Interoperable DM Payment Request | `lib/presentation/screens/bitcoin_amount_sheet.dart`, `lib/presentation/screens/private_dms_sheet.dart`, `lib/presentation/widgets/qr_code_view.dart`, `lib/presentation/widgets/qr_code_encoder.dart`, `lib/presentation/tabs/townsquare_tab.dart`, `lib/presentation/app_shell.dart` | `lib/application/dm_payment_request_parser.dart` (`parseDmPaymentRequest`, re-exported via `app_runtime_facade.dart`) |

> **Stack & Dependency Discipline:** Zero new pub packages or UI frameworks are introduced. Photo upload reuses the existing zero-dependency `ProfileImagePicker` / `sanitizePickedImageBytes` (`lib/application/image_picker_service.dart`). All existing `BitcoinBabiesTokens` in `lib/presentation/theme.dart` remain authoritative with zero new hex colors required.

---

## 1. Header Weather Temperature Toggle Fix (`master_chrome.dart`)

**Target File:** `apps/client_flutter/lib/presentation/widgets/master_chrome.dart` (`InteractiveHeaderWeatherSlot` & `EspressoMasterHeader`)

### Root Cause Observed
In Round 1 (`master_chrome.dart` lines `197–229`), `AnimatedSwitcher` uses `AnimatedSwitcher.defaultLayoutBuilder`, which wraps `previousChildren` and `currentChild` in `Stack(alignment: Alignment.center)`. Because the weather icon (`20px` wide) and `23°C` readout (`~34px` wide) have different intrinsic widths inside a centered `Stack`, tapping the slot makes the icon and temperature optically jump horizontally to the right/left during and after the transition.

### Rock-Steady Left-Aligned Specification
1. **Fixed Slot Dimensions & Hit Target (`>= 44dp`):**
   - Outer slot: `SizedBox(width: 48, height: 44)` (`Key('header_weather_slot')`), `InkWell(key: Key('header_weather_btn'), borderRadius: BorderRadius.circular(10))`.
   - To keep total `EspressoMasterHeader` height identical to Round 1 (preserving `320×640` above-the-fold layout on Settings), adjust `EspressoMasterHeader` outer padding from `EdgeInsets.fromLTRB(16, 10, 12, 16)` to `EdgeInsets.fromLTRB(16, 6, 12, 14)` and size the right notification bell container to `SizedBox(width: 44, height: 44)` so **both** header corner buttons meet true `44×44dp` WCAG touch targets with `0px` net vertical growth.
2. **Custom `layoutBuilder` (Mandatory):**
   - Replace default centered `Stack` with explicit start-aligned `layoutBuilder`:
     ```dart
     AnimatedSwitcher(
       duration: disableAnimations
           ? Duration.zero
           : const Duration(milliseconds: 200),
       switchInCurve: Curves.easeOut,
       switchOutCurve: Curves.easeIn,
       layoutBuilder: (Widget? currentChild, List<Widget> previousChildren) {
         return Stack(
           alignment: AlignmentDirectional.centerStart,
           children: <Widget>[
             ...previousChildren,
             if (currentChild != null) currentChild,
           ],
         );
       },
       transitionBuilder: (Widget child, Animation<double> animation) =>
           FadeTransition(opacity: animation, child: child),
       child: ...
     )
     ```
   - Wrap the `AnimatedSwitcher` inside `Align(alignment: AlignmentDirectional.centerStart)` so both the `20px` vector icon (`Key('header_weather_icon')`) and temperature readout (`Key('header_weather_temp_text')`) share the **exact same start origin (`dx`)** before, during, and after crossfade.
3. **Temperature Readout Styling:**
   - Wrapped in `FittedBox(fit: BoxFit.scaleDown, alignment: AlignmentDirectional.centerStart)` + `Directionality(textDirection: TextDirection.ltr)` so negative or 3-character temperatures (e.g., `-5°C`, `23°C`, `38°C`) never wrap, clip, or mirror in Urdu RTL.
   - Style: `13.5px`, `FontWeight.w800`, `#F7931A` (`BitcoinBabiesTokens.accentBitcoin`, `7.2:1` AAA contrast on `#1E1512`), `BitcoinBabiesTokens.tabularFigures`, `maxLines: 1`, `softWrap: false`.
4. **5-Second Auto-Revert & Timer Hygiene:**
   - Tap switches to temperature and starts `Timer(Duration(seconds: 5), ...)` reverting cleanly to the icon.
   - Tapping again before 5s cancels the timer and reverts immediately.
   - Always cancel `_revertTimer` in `dispose()`.
5. **Deterministic QA Verification Assertion (`WEATHER-STABLE-01`):**
   - Measure `titleBefore = getTopLeft(Key('header_title'))` and `iconStart = getTopLeft(Key('header_weather_icon'))`.
   - Tap `Key('header_weather_btn')`, pump `100ms` (mid-transition) and `250ms` (settled):
     - `getTopLeft(Key('header_title')).dx == titleBefore.dx` (strictly `0.0px` shift).
     - `(getTopLeft(Key('header_weather_temp_text')).dx - iconStart.dx).abs() <= 0.5` (strictly flush start-aligned, zero rightward jump).

---

## 2. Market Tab & Composer Expansion (`kind: 30402` Real Nostr Listing)

**Target Files:** `lib/presentation/screens/compose_sheets.dart` (`MarketAddProductSheet`), `lib/presentation/tabs/market_tab.dart` (`MarketTabBody`), `lib/presentation/app_shell.dart`

### A. Expanded `MarketAddProductSheet` Blueprint

```text
╭───────────────────────────────────────────────────────────╮  <- 28px Clip.antiAlias sheet
│                       ─────────                           │  <- Pinned drag handle
│  Add Market Listing                                 [ × ] │  <- Pinned header + divider
├───────────────────────────────────────────────────────────┤
│  ( 🏪 Kimbo, Ruiru · Community Market )                   │  <- Private community scope pill
│                                                           │
│  ┌────────┐   [ 📷 Upload Photo ]                         │  <- 72×72 rounded 14dp preview
│  │  🏪 /  │   (Remove)  <- shown ONLY when photo set      │     reuses image_picker_service
│  │ Photo  │                                               │
│  └────────┘                                               │
│  🛡️ Location info is automatically removed from photos.   │  <- Calm privacy caption
│                                                           │
│  [ Product Name *                                       ] │  <- Required (<= 80 chars)
│  [ Short Description (optional, up to 500 chars)        ] │  <- 2–4 lines + 0/500 counter
│                                                           │
│  [ Price (KES)                    ]   [  KES ⇄ sats  ]    │  <- Defaults to KES; 44dp toggle
│  ≈ 3,500 sats                                             │  <- Live tabular LTR preview
│                                                           │
│  Category (optional)                                      │  <- NONE forced / toggleable!
│  (Food & Groceries) (Goods) (Services)                    │
│  (Crafts) (Electronics) (Other)                           │
│                                                           │
│  [ Discount Badge (optional)                            ] │  <- Free-text (<= 28 chars)
│  e.g. 10% off, Weekend deal                               │     REPLACES -10% Sats switch!
│                                                           │
│  ┌─────────────────────────────────────────────────────┐  │
│  │                  Publish Listing                    │  │  <- 48px Espresso pill CTA
│  └─────────────────────────────────────────────────────┘  │
╰───────────────────────────────────────────────────────────╯
```

### Detailed Field & Validation Contracts

1. **Community Relay Scope Pill (`Key('market_compose_scope_badge')`):**
   - Warm Paper (`#F7F1E8`) pill: `Icons.storefront_outlined` (`#F7931A`) + **`${communityShortName} · Community Market`** (Sun-Gold `#F9C53D` is reserved strictly for verified merchant badges and `verified_merchant_discount` listings).
   - **Under the hood (`architect` / `implementer` contract — zero jargon in UI):** Broadcasts a signed Nostr Classified Listing (`kind: 30402`, NIP-99) with `["-"]` community-protected scope strictly to the active Community Relay (never leaked to public International relays).
2. **Product Photo Upload (Optional, Zero-Dep EXIF-Stripped):**
   - Reuses `ProfileImagePicker.pickImage()` / `sanitizePickedImageBytes()` (`lib/application/image_picker_service.dart`): strict `<= 2 MiB`, JPEG/PNG/WebP magic-byte allowlist, client-side EXIF/GPS/XMP stripping, and content-addressed `blossom://<64-hex-sha256>` preview reference (zero raw base64 embedded in Nostr events).
   - **Explicit RAM Zeroization (`SEC-FT2-05`):** `_pickedPhotoBytes` in `MarketAddProductSheet` MUST be explicitly zeroized (overwriting buffer bytes with `0` via `AppRuntimeFacade.zeroizeByteBuffer`) on **`Remove`** (`Key('market_remove_photo_btn')`), when replacing an existing photo, and unconditionally inside **`dispose()`**.
   - Preview tile: `72×72px`, `borderRadius: 14px`, `#FDFBF7` (`surfaceEditorialTint`) with `Icons.storefront_outlined` (`26px`, `#F7931A`) placeholder or `Image.memory(..., fit: BoxFit.cover, gaplessPlayback: true)` (`Key('market_compose_photo_preview')`).
   - Primary photo action: Outlined pill **`Upload Photo`** (`Key('market_upload_photo_btn')`, `minHeight: 44px`, `Icons.add_a_photo_outlined`).
   - Secondary clear action (shown **only** when a photo is picked): Text button **`Remove`** (`Key('market_remove_photo_btn')`, `minHeight: 44px`).
   - Privacy caption (`Key('market_photo_privacy_note')`): `Icons.shield_outlined` (`14px`, `#0F9F8F`) + *"Location info is automatically removed from photos."*
3. **Product Name (`Key('market_product_name_input')`):**
   - Required, trimmed non-empty, `maxLength: 80`. Label: **`Product Name`**, Hint: **`e.g. Fresh Avocado Crate`**.
4. **Short Description (`Key('market_product_description_input')`):**
   - Optional, `minLines: 2`, `maxLines: 4`, `maxLength: 500` (enforced via `maxLength` + server/facade validation). Label: **`Short Description`**, Hint: **`Size, quality, or pickup details…`**. Tabular counter (`0/500`).
5. **Price in Local Currency `KES ↔ sats` (Default `KES`, Live Sats Preview):**
   - Opens in **local currency (`snapshot.fiatCurrency`, e.g., `KES`)** whenever `rateFreshness != RateFreshnessBand.suppressedSatsOnly24h`.
   - Price input (`Key('market_product_price_input')`): numeric decimal keyboard when in `KES`, integer-only when in `sats`.
   - Adjacent toggle pill (`Key('market_price_unit_toggle_btn')`, `minSize: Size(44, 46)`, `#F7F1E8` fill): `Icons.swap_horiz` + **`KES`** / **`sats`** (disabled in 24h Sats-Only safety mode with amber helper `"Sats-only safety mode (rate > 24h old)"`).
   - Live conversion preview (`Key('market_price_live_preview')`, LTR-isolated, `tabularFigures`, `12.5px`, `w700`, `#5D4B43`):
     - When `KES` active: `≈ 3,500 sats` (computed via deterministic integer fixed-point `satsPerFiatMajorX100`, zero float drift!).
     - When `sats` active: `≈ 350 KES`.
   - Amber notice when `staleAmberWarn`: `"Exchange rate is over 1 hour old"`.
   - Validation (`SEC-FT2-06`): Computed `priceSats` MUST strictly satisfy **`1 <= priceSats <= 100_000_000`** (`1 sat` minimum, `1 BTC` maximum — fail-closed in `MarketAddProductSheet` and `validate_market_listing_30402`).
6. **Optional Broad Community Categories (NONE Forced):**
   - Section label: **`Category (optional)`** + quiet muted hint `"Tap to select, tap again to clear"`.
   - Default value: **`null`** (none selected by default; publishing with `category == null` is 100% valid!).
   - Exact 6 toggleable `ChoiceChip`s (`Wrap(spacing: 8, runSpacing: 6)`, `minHeight: 36px` visual / comfortable tap area):
     - `Food & Groceries` (`Key('market_cat_food_groceries')`)
     - `Goods` (`Key('market_cat_goods')`)
     - `Services` (`Key('market_cat_services')`)
     - `Crafts` (`Key('market_cat_crafts')`)
     - `Electronics` (`Key('market_cat_electronics')`)
     - `Other` (`Key('market_cat_other')`)
   - Selecting an already-selected chip toggles it back to `null` (`onSelected: (bool _) => setState(() => _selectedCategory = _selectedCategory == cat ? null : cat)`).
7. **Optional Free-Text Discount Badge (Replaces Forced `-10% Sats Deal` Switch):**
   - **REMOVED:** `SwitchListTile(key: Key('market_deal_switch'), title: 'Offer -10% Sats Deal')`.
   - **ADDED:** Optional `TextField` (`Key('market_product_discount_input')`, `maxLength: 28`):
     - Label: **`Discount Badge (optional)`**
     - Hint: **`e.g. 10% off, Weekend deal`**
     - Blank/whitespace-only submits `null` (no pill rendered on card).
     - **Anti-Impersonation Guard (`SEC-FT2-05`):** Member (`member_p2p`) free-text discount badges reject reserved trust words (**`verified`**, **`official`**, **`steward`**, **`admin`**, **`moderator`** — case-insensitive word/substring check) as well as HTML/script/`<`/`>`/BiDi/control characters, showing a plain-language inline error in `Key('market_product_error_banner')` while preserving form inputs.
8. **Error Handling & Draft Preservation:**
   - Inline `#FDECEC` banner (`Key('market_product_error_banner')`) with plain message + optional LTR monospace `trace_id:` (`Key('market_product_error_trace_id')`) for missing name, invalid price (`< 1` or `> 100,000,000` sats), disallowed trust words in discount badge, rejected image, or relay publish failure. Never clears entered fields on failure.

### B. Upgraded Product Card (`MarketTabBody` in `market_tab.dart`)

```text
┌───────────────────────────────────────────────────────────┐  <- BorderlessCard (#FFF, 22px)
│ ┌──────────┐  [ 10% off ]  [ Food & Groceries ]           │  <- Badges row ONLY if set!
│ │  64×64   │  Fresh Tomatoes (1 kg)                       │  <- 15px w800, max 2 lines
│ │  Photo   │  Morning harvest from Kimbo greenhouse,      │  <- 12.5px #5D4B43, max 2 lines
│ │  (14dp)  │  ripe and ready for pickup today.            │     (omitted if empty)
│ └──────────┘  Mama Grace ›                                │  <- Clickable PublicProfileSheet
│                                                           │
│               350 KES                                     │  <- Stacked tabular LTR prices
│               3,500 sats                       [  Pay  ]  │     (zero 320px overflow!)
└───────────────────────────────────────────────────────────┘
```

- **Thumbnail (`64×64px`, `14px` corner radius):**
  - Renders `item.photoBytes` (`Image.memory`, `BoxFit.cover`, `Key('market_product_photo_${item.id}')`), or `item.photoAssetPath`, or clean `#FDFBF7` editorial storefront placeholder (`Icons.storefront_outlined`, `26px`, `#F7931A`).
- **Conditional Badges Row:** Rendered **only** when `item.discountTag != null` or `item.category != null`:
  - **Discount pill (`Key('market_product_discount_${item.id}')`) — Verified vs. Member Anti-Impersonation (`SEC-FT2-05`):**
    - **Verified Merchant Exclusivity (`verified_merchant_discount` / NIP-43 Verified Merchant badges ONLY):** Solid **Sun-Gold `#F9C53D`** fill with `#1E1512` `10.5px` `w800` text (and verified icon). Sun-Gold `#F9C53D` is **strictly reserved** for Verified Merchant trust cues and `verified_merchant_discount` listings!
    - **Member Listing Discount (`member_p2p` free-text discount):** Styled distinctly using **Warm Paper `#F7F1E8`** fill + subtle **`#F7931A` `1px` border** + `Icons.local_offer_outlined` (`12px`, `#F7931A`) + `#1E1512` `10.5px` `w700` text so an unverified member can **NEVER** visually impersonate a Verified Merchant. Reserved trust words (`verified`, `official`, `steward`, `admin`, `moderator`) are rejected on member discount badges.
  - **Category chip (`Key('market_product_category_${item.id}')`):** Warm Paper `#F7F1E8` fill (borderless), `#5D4B43` `10.5px` `w700`.
- **Product Name:** `15px`, `w800`, `#1E1512`, `maxLines: 2`, `overflow: TextOverflow.ellipsis`.
- **2-Line Description Preview (`Key('market_product_desc_${item.id}')`):** Shown **only** when `item.description` is non-empty (`12.5px`, `height: 1.35`, `#5D4B43`, `maxLines: 2`, `overflow: TextOverflow.ellipsis`).
- **Clickable Seller Name (`Key('market_product_merchant_${item.id}')`):** Shows `item.merchantName` + `Icons.chevron_right` (`14px`, `#7D6B62`), opening `PublicProfileSheet` (never concatenates category text onto the seller name).
- **Tabular Price + `Pay` Row (`320px`-safe proof):**
  - Card inner width at `320px`: `320 - 32 (ListView) - 32 (card padding) = 256px`.
  - Thumbnail (`64px`) + gap (`12px`) = `76px` → right column = `180px` (or full `256px` when the bottom price+Pay row spans card width below the thumbnail+meta row — **recommended:** place Price + `Pay` across the full `256px` bottom row below a `10px` spacer so even `100,000,000 sats` (`1 BTC` ceiling) + `Pay` button have generous breathing room at `320px`!).
  - Authoritative price range: `1 <= item.priceSats <= 100_000_000` (`1 BTC` max, matching `MarketAddProductSheet` and `validate_market_listing_30402`).
  - Stacked LTR tabular readout: primary **`350 KES`** (`14.5px`, `w800`, `#1E1512`) over secondary **`3,500 sats`** (`12px`, `w700`, `#5D4B43`) — or primary `3,500 sats` alone in 24h Sats-Only mode.
  - **`Pay` button (`Key('market_pay_btn_${item.id}')`):** `FilledButton`, `minimumSize: Size(56, 44)` (`>= 44dp` target!). Opens `BitcoinAmountSheet(mode: marketPay)` **staying cleanly on Market** with inline green `✓ Paid!` confirmation.
- **Search Scope:** Null-safe match across `name`, `description`, `merchantName`, `category`, and `discountTag`.

---

## 3. Townsquare Header Restructure + Scope Filters + DM `+` FAB Fix

**Target Files:** `lib/presentation/app_shell.dart`, `lib/presentation/tabs/townsquare_tab.dart`, `lib/application/community_models.dart`

### A. Header Layout Restructure (2-Way Feed Switch + Standalone DM Button)

Replace the crowded 3-way tab bar (`Community | International | DMs`) with a clean **2-way feed segmented switch** on the left plus a **standalone Messages / DM button** on the right of the exact same row:

```text
COMMUNITY ACTIVE:
┌───────────────────────────────────────────────────────────┐
│ [ (Kimbo, Ruiru) |  International  ]        [ 💬 DMs (2) ]│  <- 44dp row
│  (All)  (Discounts)  (Photos)  (Events)                   │  <- Community filters
└───────────────────────────────────────────────────────────┘

INTERNATIONAL ACTIVE:
┌───────────────────────────────────────────────────────────┐
│ [  Kimbo, Ruiru  | (International) ]        [ 💬 DMs (2) ]│  <- 44dp row
│  (All)  (Following)  (Trending)  (24h)                    │  <- International filters
└───────────────────────────────────────────────────────────┘
  [ 🌐 International · Public Worldwide ]                      <- Non-dismissible warning banner

DMs VIEW ACTIVE:
┌───────────────────────────────────────────────────────────┐
│ [  Kimbo, Ruiru  |  International  ]        [(💬 DMs · 2)]│  <- Standalone DM btn highlighted
│  [ ← Back to Feed ]                 🔒 Private Inbox      │  <- ZERO feed filter chips!
└───────────────────────────────────────────────────────────┘
```

### Exact `320px` Narrow-Viewport Pixel Proof
- Viewport width: `320px`. `EspressoMasterHeader` horizontal padding (`16px` start + `12px` end) = `292px` inner width.
- **Standalone DM button (`Key('townsquare_dms_btn')`):**
  - `minWidth: 44px`, `minHeight: 44px`, `borderRadius: 999`.
  - When `screenWidth >= 356px`: `padding: EdgeInsets.symmetric(horizontal: 12, vertical: 10)`, `Icons.chat_bubble_outline` (`17px`) + `5px` + **`DMs`** (`12px`, `w800`) + optional unread count pill (`Key('townsquare_dms_unread_badge')`). Total `~74–92px`.
  - When `screenWidth < 356px` (including `320px` narrow phones): compact `padding: EdgeInsets.symmetric(horizontal: 10, vertical: 10)`, `Icons.chat_bubble_outline` (`18px`) + optional unread count pill (if `unread > 0`, width `~56px`; if `unread == 0`, icon-only inside `48×44px` pill with full `Semantics(button: true, label: 'Direct messages')` and `Tooltip(message: 'Direct messages')`).
- **2-Way Segmented Switch (`Key('townsquare_scope_switcher')`, `Expanded`):**
  - At `320px`: `292 - 8 (gap) - 56 (DM btn) = 228px` → `~111px` per segment inside the `3px`-padded capsule.
  - Segment 1 (`Key('townsquare_scope_community')`): `snapshot.communityShortName` (e.g., `Kimbo, Ruiru`), `12px` (`11.5px` when `< 356px`), `w800`, `maxLines: 1`, `overflow: TextOverflow.ellipsis`, `minHeight: 38px` inside `44px` capsule.
  - Segment 2 (`Key('townsquare_scope_international')`): `International`, `12px` (`11.5px` when `< 356px`), `w800`, `maxLines: 1`, `overflow: TextOverflow.ellipsis`.
  - Result: **Zero overflow and zero clipped labels at `320×640`!**

### B. Scope-Aware Filter Chips & DMs Inbox Header
1. **Community Feed Filter Chips (`Key('townsquare_community_filters')`):**
   - Shown **ONLY** when `_townsquareScope == TownsquareScope.community`:
   - `All` (`Key('townsquare_filter_all')`) · `Discounts` (`Key('townsquare_filter_discounts')`) · `Photos` (`Key('townsquare_filter_photos')`) · `Events` (`Key('townsquare_filter_events')`).
2. **International Feed Filter Chips (`Key('townsquare_international_filters')`):**
   - Shown **ONLY** when `_townsquareScope == TownsquareScope.international`:
   - `All` (`Key('townsquare_intl_filter_all')`): all public international posts.
   - `Following` (`Key('townsquare_intl_filter_following')`): posts where `authorPubkey != null && facade.isFollowingPubkey(authorPubkey)`. If empty, renders `townsquare_empty.png` sticker with `"No posts from people you follow yet"` + `"Show All Posts"` CTA.
   - `Trending` (`Key('townsquare_intl_filter_trending')`): posts sorted descending by engagement (`zapsSats + (repostsCount * 100) + (repliesCount * 50)`).
   - `24h` (`Key('townsquare_intl_filter_24h')`): posts published within the last 24 hours (`nowUnix - createdAtUnix <= 86400`).
   - Non-dismissible `Key('international_public_warning_banner')` remains strictly intact below the Espresso header (`ZERO` close buttons!).
3. **DMs View Active (`_townsquareScope == TownsquareScope.dms`):**
   - **ALL feed filter chips are completely hidden** (neither Community nor International chips exist in the widget tree!).
   - In their place inside the Espresso header renders a clean **Inbox Header Bar** (`Key('townsquare_dms_inbox_bar')`):
     - Left: Outlined/tinted pill **`← Back to Feed`** (`Key('townsquare_dms_back_to_feed_btn')`, `minHeight: 40px` inside `44px` tap region) returning immediately to the user's previous feed scope (`_lastFeedScope`: `community` or `international`).
     - Right: Quiet `Icons.lock_outline` (`14px`, `#F7931A`) + **`Private Inbox`** (`12px`, `w700`, `#CBBBAE`).
   - Tapping either `Kimbo, Ruiru` or `International` in the 2-way switch also exits DMs cleanly.

### C. Floating `+` Action Button Fix (`Key('primary_add_fab')`)
- **State Machine:**
  - `AppTab.market` → Tooltip: **`Add Listing`**, `onPressed`: opens `MarketAddProductSheet`.
  - `AppTab.townsquare` + `TownsquareScope.community` → Tooltip: **`New Post`**, `onPressed`: opens `TownsquareComposeSheet(scope: community)`.
  - `AppTab.townsquare` + `TownsquareScope.international` → Tooltip: **`New Post`**, `onPressed`: opens `TownsquareComposeSheet(scope: international)`.
  - `AppTab.townsquare` + `TownsquareScope.dms` → Tooltip: **`New Chat`**, `onPressed`: opens **`PrivateDmsSheet(initialPeerPubkey: null)`** (recipient picker / New Chat) — **NEVER** `TownsquareComposeSheet`!
- Keep `Key('townsquare_new_dm_btn')` on the empty-inbox CTA (`"New Chat"`) so both the `+` FAB and empty-state CTA open the exact same New Chat flow.

---

## 4. Wallet Header Polish (`app_shell.dart`)

**Target File:** `apps/client_flutter/lib/presentation/app_shell.dart` (`_buildWalletHeaderContent`)

### Visual Blueprint (Before vs. After)

```text
BEFORE (Round 1 — cluttered extra pill row):
┌───────────────────────────────────────────────────────────┐
│  ( 🛡️ Self-Custody Bitcoin )                         [👁] │  <- REMOVED!
│  124,500 sats                                             │
│  ≈ 12,450 KES                                             │
│  [ ↑ Send ]        [ ↓ Receive ]            [ ⊞ QR ]     │
└───────────────────────────────────────────────────────────┘

AFTER (Round 2 — crisp, balanced, matches Home):
┌───────────────────────────────────────────────────────────┐
│  124,500 sats                                       [ 👁 ] │  <- Exact same row/height!
│  ≈ 12,450 KES                                             │
│                                                           │
│  [ ↑ Send ]        [ ↓ Receive ]            [ ⊞ QR ]     │
└───────────────────────────────────────────────────────────┘
```

### Exact Layout Rules
1. **Complete Pill Removal:** Delete the `"Self-Custody Bitcoin"` pill (`Icons.verified_user_outlined` + container) from `_buildWalletHeaderContent` completely.
2. **Same-Row Eye Toggle Alignment:**
   - Place the primary balance (`Key('wallet_tab_balance_ltr')`) and the hide/show eye icon button (`Key('wallet_hide_balance_toggle')`) inside a single `Row(crossAxisAlignment: CrossAxisAlignment.center)`:
     - Left (`Expanded`): `Directionality(textDirection: TextDirection.ltr)` → `FittedBox(fit: BoxFit.scaleDown, alignment: AlignmentDirectional.centerStart)` → `Text(_hideBalance ? '•••••• sats' : '${formatGroupedInt(snapshot.balanceSats)} sats')` (`26px`, `w800`, `#FFFFFF`, `tabularFigures`).
     - Right: `IconButton(key: Key('wallet_hide_balance_toggle'), tooltip: _hideBalance ? 'Show balance' : 'Hide balance', constraints: BoxConstraints(minWidth: 44, minHeight: 44), padding: EdgeInsets.zero, icon: Icon(_hideBalance ? Icons.visibility_off_outlined : Icons.visibility_outlined, size: 21, color: inkOnEspresso))`.
   - Directly below that `Row` (when `balanceFiat != null`): secondary fiat estimate (`≈ 12,450 KES` / `≈ ••••• KES`, LTR-isolated, `13px`, `w600`, `#CBBBAE`, `tabularFigures`).
   - Because the eye button sits on the exact `Row` of the primary balance (not centered across two lines), its visual centerline locks directly to the vertical midpoint of `124,500 sats` regardless of whether fiat is shown or suppressed.
3. **Wallet Action Pills:**
   - `Send` (`Key('wallet_action_send_btn')`) → `BitcoinAmountSheet(mode: send)`.
   - `Receive` (`Key('wallet_action_receive_btn')`) → `BitcoinAmountSheet(mode: receive)` (opens on default **Static Lightning Address QR**).
   - `QR` (`Key('wallet_action_qr_btn')`) → `BitcoinAmountSheet(mode: receive)` (opens directly on default **Static Lightning Address QR**, with `Lightning | On-Chain` toggle 1 tap away at the top). *(Note for `qa-strategist`: update any legacy Round 1 test that asserted `wallet_action_qr_btn` jumped directly to `On-Chain`; `On-Chain` chunked address remains verified via `receive_mode_onchain_btn` → `chunked_l1_address_ltr`.)*

---

## 5. Edit Profile Upload Buttons + External Lightning Address Relocation

**Target Files:** `lib/presentation/screens/profiles_settings_sheet.dart` (`EditProfilePage`), `lib/presentation/tabs/settings_tab.dart` (`SettingsTabBody`), `lib/presentation/app_shell.dart`

### A. Edit Profile — Exactly 2 Consistent Photo Upload Buttons

```text
┌───────────────────────────────────────────────────────────┐
│  ┌─────────────────────────────────────────────────────┐  │
│  │  Warm gradient / uploaded cover photo (116px tall)  │  │  <- ZERO overlaid pill!
│  └──────╭──────╮───────────────────────────────────────┘  │
│         │  GW  │                                          │  <- 76px avatar, 3px #FFF ring
│         ╰──────╯                                          │     ZERO camera badge overlay!
│                                                           │
│  [ 📷 Upload Profile ]         [ 🖼️ Upload Cover ]        │  <- 2 consistent 44dp buttons
│     Remove Profile                Remove Cover            │  <- Clean links ONLY when set
│                                                           │
│  🛡️ Private by default — photo location metadata is       │
│     automatically removed.                                │
└───────────────────────────────────────────────────────────┘
```

1. **Eliminate Mixed Affordances:**
   - **REMOVE** the floating dark `"Change Cover"` pill overlaid on top-right of the cover image.
   - **REMOVE** the overlapping `28×28px` orange camera badge (`Icons.camera_alt_outlined`) from the bottom-end of the circular avatar.
   - **REMOVE** the misaligned side `"Upload Photo"` button (`start: 102`).
2. **Two Clean, Consistent Buttons (`Row` below avatar clear space `SizedBox(height: 36)`):**
   - `Expanded`: Outlined pill **`Upload Profile`** (`Key('profile_upload_avatar_btn')`, `minHeight: 44px`, `Icons.person_outline` `16px`, `12.5px` `w700`, `maxLines: 1`, `overflow: TextOverflow.ellipsis`).
   - `SizedBox(width: 8)`
   - `Expanded`: Outlined pill **`Upload Cover`** (`Key('profile_upload_cover_btn')`, `minHeight: 44px`, `Icons.photo_outlined` `16px`, `12.5px` `w700`, `maxLines: 1`, `overflow: TextOverflow.ellipsis`).
   - **`320px` Width Proof:** Page padding `32px` + Card padding `28px` = `260px` inner width → `(260 - 8) / 2 = 126px` per button → both `"Upload Profile"` and `"Upload Cover"` fit cleanly on 1 line with `padding: EdgeInsets.symmetric(horizontal: 10, vertical: 10)`.
3. **Optional Clean `Remove` Links (Shown ONLY When Photo Is Set):**
   - Rendered in a calm row/wrap directly below the 2 upload buttons:
     - **`Remove Profile`** (`Key('profile_remove_avatar_btn')`, `minHeight: 40px` / `44dp` tap zone, muted `#7D6B62` text) — shown **only** when `hasAvatarBytes == true`.
     - **`Remove Cover`** (`Key('profile_remove_cover_btn')`, `minHeight: 40px` / `44dp` tap zone, muted `#7D6B62` text) — shown **only** when `hasCoverBytes == true`.
4. **EXIF Privacy Notice (`Key('profile_exif_badge')`):** Preserved cleanly below the buttons.

### B. Edit Profile — Automatic Wallet-Bound Lightning Address ONLY
1. **In `EditProfilePage` (`Key('profile_lud16_section')`):**
   - Displays **ONLY** the user's automatic community-domain Lightning Address tied directly to this app's Bitcoin wallet.
   - Plain subtitle: *"Linked directly to your Bitcoin wallet in this app. Friends and customers can send you Bitcoin or zap your posts using this address."*
   - Keeps: Current address pill + Copy button (`Key('profile_copy_lud16_btn')`), plain status chip (`Ready to receive` / `Complete backup to activate` / `Not set yet`), `Demo domain` chip (when fallback domain), Shop owner-only 72-hour notice & Shop PIN input (on Shop tab), and simple username claim row (`Choose your name` + `@${activeCommunity.lnurlDomain}` + `Claim`/`Reserve` button).
   - **If an External Lightning Address is currently active** (`lud16State == Lud16States.activeByoOverride`):
     - Show a calm read-only amber notice (`Key('profile_external_address_active_notice')`) inside the card:
       - `Icons.open_in_new_outlined` + *"Using external address `${_activeProfile.lud16}`. Payments go to that other wallet. Change or turn this off in Settings → Advanced Wallet Settings."*
   - **COMPLETELY REMOVED from `EditProfilePage`:**
     - `Key('profile_toggle_own_address_btn')` (*"Already have your own Lightning Address?"*)
     - `Key('profile_byo_lud16_input')`
     - `Key('profile_set_byo_btn')`

### C. Relocated External Lightning Address → `Settings → Advanced Wallet Settings`

> **Above-the-Fold Invariant (`SETTINGS-FOLD-01`):** On `320×640` mobile viewports, `Key('toggle_dock_labels')` MUST remain strictly visible without scrolling! Therefore, **`Advanced Wallet Settings`** is placed **below** the Preferences Group Card and starts **collapsed by default**.

```text
  [ Sovereign Backup Kit card (compact) ]
  [ Preferences Group Card: Show Dock Labels (ABOVE THE FOLD!), Profiles, Community, My Shop, Language ]
  ┌─────────────────────────────────────────────────────────┐
  │  ⚙️  Advanced Wallet Settings                       ▾   │  <- Collapsed by default!
  │      Use a Lightning Address from another wallet        │
  ├─────────────────────────────────────────────────────────┤  <- When expanded:
  │  ┌───────────────────────────────────────────────────┐  │
  │  │ ⚠️ Payments will go to your other wallet          │  │  <- Mandatory plain warning
  │  │ Payments sent to an external Lightning Address go │  │     (#FFF6E5 / #B45309)
  │  │ directly to that other wallet, not this app.      │  │
  │  └───────────────────────────────────────────────────┘  │
  │  Use External Lightning Address              [ (●) ]    │  <- Explicit toggle switch
  │  (If Merchant: [ Personal | Shop ] selector + Shop PIN) │
  │  [ External Lightning Address   you@yourwallet.com    ] │
  │  [               Save External Address                ] │
  │  (If active: [ Switch Back to App Wallet ])             │
  └─────────────────────────────────────────────────────────┘
```

- **Collapsible Card (`Key('settings_advanced_wallet_card')`):**
  - Header button (`Key('settings_advanced_wallet_toggle')`, `minHeight: 52px`): `Icons.tune_outlined`, title **`Advanced Wallet Settings`**, subtitle **`Use a Lightning Address from another wallet`** (or **`External address active`** badge when enabled).
- **Mandatory Plain-Language Warning (`Key('settings_external_ln_warning')`):**
  - Always visible whenever expanded (cannot be dismissed):
  - Warm caution box (`#FFF6E5`, `14px` radius, `Icons.warning_amber_outlined` `#B45309`):
    - Headline: **`Payments will go to your other wallet`**
    - Body: *"Bitcoin payments and zaps sent to an external Lightning Address go directly to that other wallet — not to your wallet in this app."*
- **Explicit Toggle (`Key('settings_external_ln_switch')`):**
  - Off by default unless an external address is currently active (`activeByoOverride`).
  - Turning OFF when an external address was active invokes `facade.resetToCommunityLightningAddress(isShop: ..., shopPin: ...)` to cleanly restore the automatic app-wallet address (subject to the identical Shop Spend PIN, 72-hour notice, and Web hard-block rules below!).
- **External Address Form & Custody Parity (`SEC-FT2-03`):**
  - **Hard-Block on Web (`KEYSTORE_UNAVAILABLE`):** On Web (`kIsWeb`), ALL external-address mutations (`Save External Address`, `Switch Back to App Wallet`, and toggle state changes) are **hard-blocked** (fail-closed `KEYSTORE_UNAVAILABLE`) and replaced/accompanied by a calm phone-custody notice (*"Lightning Address changes require your phone app where your wallet keys are stored."*).
  - **Merchant Slot Selector + Shop Spend PIN Parity:** If `snapshot.isMerchantOrStaff`, show a compact 2-pill selector (`Key('settings_external_ln_slot_personal')` / `Key('settings_external_ln_slot_shop')`). When `Shop` is selected:
    - **BOTH** **`Save External Address`** (`Key('settings_external_ln_save_btn')`) **and** **`Switch Back to App Wallet`** (`Key('settings_external_ln_reset_btn')` / toggling OFF -> `resetToCommunityLightningAddress(isShop: true, shopPin: ...)`) **unconditionally require the Shop Spend PIN** (`Key('settings_external_ln_shop_pin_input')`) across both live FFI and `FakeAppRuntimeFacade`!
    - **72-Hour Customer Safety Notice:** Shown and preserved on **both** Shop external address changes **and** Shop reverts (`Switch Back to App Wallet`) so anti-swap / customer protection remains 100% intact in both directions.
    - **Immediate PIN Buffer Hygiene:** `_shopPinController` MUST be immediately cleared inside a **`finally`** block after every Save or Switch Back attempt **AND** cleared + disposed inside **`dispose()`** so the PIN never lingers in controller state.
  - Input (`Key('settings_external_ln_input')`, LTR-isolated, `autocorrect: false`): label **`External Lightning Address`**, hint **`you@yourwallet.com`**.
  - Primary button (`Key('settings_external_ln_save_btn')`, `minHeight: 44px`): **`Save External Address`**.
  - Revert action (`Key('settings_external_ln_reset_btn')`, shown whenever an external override is active): **`Switch Back to App Wallet`** (calls `resetToCommunityLightningAddress(isShop: ..., shopPin: ...)`).
  - Status/Error banner (`Key('settings_external_ln_status_banner')`) with LTR monospace `trace_id:` (`Key('settings_external_ln_error_trace_id')`) on invalid format, Web `KEYSTORE_UNAVAILABLE`, or Shop PIN failure.

---

## 6. Receive Bitcoin + Keyboard-Safe `+ Note` + Interoperable DM Payment Request

**Target Files:** `lib/presentation/screens/bitcoin_amount_sheet.dart`, `lib/presentation/screens/private_dms_sheet.dart`, `lib/presentation/widgets/qr_code_view.dart`, `lib/presentation/widgets/qr_code_encoder.dart`, `lib/presentation/tabs/townsquare_tab.dart`, `lib/presentation/app_shell.dart`

### A. Receive Bitcoin State Machine (Static Lightning QR Default)

```mermaid
stateDiagram-v2
    [*] --> WalletLockedCard: !isWalletUnlocked (Decision A2 Gate)
    [*] --> StaticLightningQR: Default (Receive / QR)
    StaticLightningQR --> OnChainAddressView: Tap On-Chain toggle
    OnChainAddressView --> StaticLightningQR: Tap Lightning toggle
    StaticLightningQR --> OneTimeAmountKeypad: Tap Set Amount
    OneTimeAmountKeypad --> StaticLightningQR: Tap Back to Lightning Address
    OneTimeAmountKeypad --> NoteAlertDialog: Tap + Note chip
    NoteAlertDialog --> OneTimeAmountKeypad: Save / Clear / Cancel
    OneTimeAmountKeypad --> OneTimeInvoiceQR: Tap Create Request
    OneTimeInvoiceQR --> DmRecipientPicker: Tap Send Request via DM
    DmRecipientPicker --> OneTimeInvoiceQR: Recipient tapped (NIP-17 DM sent!) / Cancel
    OneTimeInvoiceQR --> OneTimeAmountKeypad: Tap New Amount
```

#### 1. Default View — Static Lightning Address QR (`Key('receive_static_ln_view')`)
```text
╭───────────────────────────────────────────────────────────╮
│                       ─────────                           │
│  [ ↓ Receive Bitcoin ]                              [ × ] │
├───────────────────────────────────────────────────────────┤
│  [       Lightning       |        On-Chain        ]       │  <- Concise 2-pill toggle
│                                                           │
│                 ┌─────────────────────┐                   │
│                 │   #FFFFFF QR Card   │                   │  <- qrQuietZoneBackground
│                 │   ┌─────────────┐   │                   │     168×168px dark modules
│                 │   │   QR Code   │   │                   │     (148px on height < 660)
│                 │   └─────────────┘   │                   │
│                 └─────────────────────┘                   │
│                  Scan to pay any amount                   │
│                                                           │
│  ┌─────────────────────────────────────────────────────┐  │
│  │  ⚡ grace@kijiji.app                                │  │  <- LTR monospace address
│  └─────────────────────────────────────────────────────┘  │
│                                                           │
│  [ 📋 Copy Address ]            [ 🔢 Set Amount ]         │  <- 48px equal-width pills
╰───────────────────────────────────────────────────────────╯
```
- **Top Toggle (`_buildReceiveModeToggle`):**
  - Left (`Key('receive_mode_lightning_btn')`): **`Lightning`** (default active).
  - Right (`Key('receive_mode_onchain_btn')`): **`On-Chain`**.
  - Both pills have `minHeight: 40px` inside a `46px` capsule (`>= 44dp` touch target), zero truncation at `320px`.
- **High-Contrast Static QR Card (`Key('receive_static_qr_card')`) & Zero-Dep `QrCodeView` Standard:**
  - Replaces placeholder `Icons.qr_code_2` across Receive (Static Lightning Address, Created BOLT11 Invoice, On-Chain L1 Address) and Shop POS / 2nd-Screen Customer Display with **`QrCodeView`** (`lib/presentation/widgets/qr_code_view.dart` + `qr_code_encoder.dart`): a real scannable zero-dependency pure-Dart **ISO/IEC 18004** QR matrix encoder (**Versions 1–17**, **ECC Level M**, mandatory **4-module `#FFFFFF` quiet zone**, `#1E1512` crisp modules, fail-closed copy-text fallback if payload exceeds Version 17 capacity).
  - **Encoding Mode Contract (`SEC-FT2-06`):**
    - **Static Lightning Address QR:** Encodes lowercase `lightning:<lud16>` using **ISO/IEC 18004 Byte mode** (required because `@` is outside the Alphanumeric charset); copied text also remains lowercase (`<lud16>` / `lightning:<lud16>`).
    - **On-Chain Bitcoin QR (`Key('receive_mode_onchain_btn')` view):** QR matrix encodes **uppercase `BITCOIN:<BC1_UPPER>`** for compact ISO/IEC 18004 Alphanumeric QR codes, while displayed chunked text (`Key('chunked_l1_address_ltr')`) and copied text remain lowercase (`bc1...`).
  - Pure `#FFFFFF` (`BitcoinBabiesTokens.qrQuietZoneBackground`), `20px` radius, `16px` container padding + `4`-module quiet zone inside `QrCodeView`.
  - Subtitle: **`Scan to pay any amount`** (`12.5px`, `w700`, `#5D4B43`).
  - If the user's Lightning Address is **unclaimed/empty**: display a calm empty card inside the QR slot (*"Set up your Lightning Address in Edit Profile to accept any-amount scans, or tap Set Amount to create a one-time request."* + compact **`Open Edit Profile`** link `Key('receive_setup_address_btn')`), while keeping **`Set Amount`** fully enabled.
  - If the user has an **external Lightning Address** active (`activeByoOverride`): display a compact amber tag **`Goes to external wallet`** below the address pill so there is zero ambiguity.
- **Address Pill (`Key('receive_own_lud16_text')`):** Soft `#F7F1E8` container, `Icons.bolt_outlined` (`#F7931A`), LTR-isolated monospace address (`13.5px`, `w800`).
- **Action Buttons (`Row`, `minHeight: 48px`, `10px` gap):**
  - Left (Outlined pill): **`Copy Address`** (`Key('receive_copy_lud16_btn')`, `Icons.copy_outlined` → `Icons.check` **`Copied`**).
  - Right (Primary Bitcoin-Orange `#F7931A` pill, `#1E1512` ink): **`Set Amount`** (`Key('receive_set_amount_btn')`, `Icons.dialpad_outlined`) → opens the One-Time Amount Keypad inside the same sheet.

#### 2. One-Time Amount Keypad Sub-View (`Key('receive_amount_keypad_view')`)
- Compact top back button: **`← Back to Lightning Address`** (`Key('receive_back_to_static_btn')`, `minHeight: 40px` / `44dp` tap zone).
- Standard `BitcoinAmountSheet` giant `KES ↔ sats` display + `⇅` swap + slim **`+ Note`** chip (opens dialog!) + 3×4 keypad + **`Create Request · 350 KES`** CTA (`Key('amount_sheet_primary_cta')`).

#### 3. Created Invoice QR Sub-View (`Key('amount_sheet_receive_qr_card')`) + `"Send Request via DM"`
- High-contrast `#FFFFFF` **`QrCodeView`** (`156×156px`, Versions 1–17, ECC Level M, 4-module `#FFFFFF` quiet zone, `#1E1512` modules — replacing placeholder `Icons.qr_code_2`) encoding **uppercase `LIGHTNING:<BOLT11_UPPER>`** for compact **ISO/IEC 18004 Alphanumeric** QR codes (drastically lowering module density for fast camera scans in low-light market stalls).
- Copied text (`Copy Request`) and outbound DM wire URIs (`Send Request via DM`) remain strictly **lowercase** (`lightning:<bolt11>`).
- Tabular LTR amount header (`350 KES · 3,500 sats`) + optional note caption (if entered).
- Truncated LTR monospace invoice box (`Key('receive_invoice_text')`, max 2 lines).
- **Action Stack:**
  1. **Full-width Primary Bitcoin-Orange Pill (`minHeight: 48px`):**
     **`Send Request via DM`** (`Key('receive_send_dm_request_btn')`, `Icons.send_outlined`, `#F7931A` bg, `#1E1512` ink).
  2. **Inline Sent Confirmation (after DM sent, `Key('receive_dm_request_sent_banner')`):**
     `#EEFBF9` pill banner with `Icons.check_circle_outline` (`#0F9F8F`) + **`Request sent to Amina O.`** + compact **`Open Chat`** button (`Key('receive_open_dm_thread_btn')`).
  3. **Secondary Equal-Width Row (`minHeight: 44px`, `10px` gap):**
     - Left (Outlined): **`Copy Request`** (`Key('receive_copy_invoice_btn')` → `Copied`).
     - Right (Outlined): **`New Amount`** (`Key('receive_new_amount_btn')`).

---

### B. Compact Keyboard-Safe `+ Note` Dialog (All `BitcoinAmountSheet` Modes)

To prevent the mobile soft keyboard from ever covering the 3×4 keypad or primary CTA:
1. **REMOVE** the inline expanding `_showMemoEditor` `TextField` (`Key('amount_sheet_note_input')` inside the sheet body) completely.
2. **Slim Inline Chip (`Key('amount_sheet_note_chip')`):**
   - Rendered in `_buildRecipientAndNoteRow()` alongside `To:` (in `send` mode) or centered (in `receive`, `marketPay`, `profileZap`, `shopPos`).
   - Unset label: **`+ Note`**
   - Set label: **`Note: Fresh mangoes`** (`maxLines: 1`, `overflow: TextOverflow.ellipsis`, constrained `maxWidth: 210px` so it never crowds `320px` rows).
   - Hit target: `minHeight: 40px` / `44dp` tap zone.
3. **Compact `AlertDialog` (`Key('amount_note_dialog')`):**
   - Opened on tap of `Key('amount_sheet_note_chip')`.
   - `backgroundColor: BitcoinBabiesTokens.surfaceCardWhite`, `shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(22))`.
   - Title: **`Payment Note`** (`16px`, `w800`, `#1E1512`).
   - Content: Single autofocus `TextField` (`Key('amount_note_dialog_input')`, `autofocus: true`, `maxLength: 120`, `minLines: 1`, `maxLines: 2`, `textInputAction: TextInputAction.done`, hint `"e.g. Fresh mangoes"`, filled `#F7F1E8`, `14px` radius). Pressing keyboard `Done` saves and closes.
   - Actions:
     - **`Clear`** (`TextButton`, `Key('amount_note_clear_btn')`, `minSize: Size(44, 44)`): clears note to `''` and closes dialog.
     - **`Save`** (`FilledButton`, `Key('amount_note_save_btn')`, `minSize: Size(72, 44)`): trims & saves note to `_memoController` and closes dialog.
   - **Focus Restoration:** Dismissing the dialog closes the OS soft keyboard cleanly and returns focus to `BitcoinAmountSheet` so hardware/touch keypad entry continues seamlessly.

---

### C. Interoperable DM Payment Request (Sender Picker + Receiver Verified Card)

#### 1. Contact Picker Dialog / Sheet (`Key('dm_payment_request_picker')`)
- Triggered from `Key('receive_send_dm_request_btn')` on the created invoice QR view.
- Sources contacts by merging **Wallet Contacts** (`facade.loadWalletContacts()` with non-empty `pubkey`) + **Recent DM Peers** (`facade.loadPrivateDms()` / `facade.loadKnownProfiles()` excluding own pubkey), deduplicated by `pubkey`, sorted with recent DM peers and saved contacts first.
- Header: **`Send Payment Request`** + compact pill showing the amount (`350 KES · 3,500 sats`).
- List items (`Key('dm_request_peer_${peer.pubkey}')`, `minHeight: 52px`): Circular avatar/initials + Display Name + role/neighborhood + `Icons.send_outlined` (`18px`).
- Empty state (`Key('dm_request_picker_empty')`): *"No messaging contacts yet. Visit a neighbor's profile in Townsquare or Market to start a chat."* + **`Close`**.
- **Standard Interoperable NIP-17 DM Wire Payload (Unified with `NOSTR_MARKET_LISTINGS_30402.md` §3.1):**
  ```text
  Payment request: 350 KES (3,500 sats) — Fresh mangoes

  lightning:lnbc35000n1p...
  ```
  *(Omit ` — Fresh mangoes` if no note was entered; omit `350 KES (...)` if 24h Sats-Only safety mode is active so it becomes `Payment request: 3,500 sats[ — Fresh mangoes]\n\nlightning:lnbc...`. Outbound `sanitized_note` is trimmed `<= 120` chars and stripped of `\r`/`\n`, ASCII control chars, BiDi/zero-width chars, `<`/`>`, and any `lightning:` / `lnbc` / `lntb` / `lnbcrt` substring. DM wire URIs always stay lowercase `lightning:<bolt11>`.)*
- **External Client Interoperability Guarantee:** Standard encrypted NIP-17 DM containing readable human text + standard lowercase `lightning:lnbc...` URI — natively clickable/copyable in Damus, Primal, Amethyst, Coracle, Zeus, and Phoenix with zero proprietary schema dependencies!

#### 2. Fail-Closed BOLT11 Verification & Anti-Spoofing Contract (`SEC-FT2-01`, `SEC-FT2-BOLT11`)
> **Security Invariant (NON-NEGOTIABLE):** A DM message may contain untrusted sender-authored text claiming any fake amount (e.g., `"Payment request: 10 sats\n\nlightning:lnbc500000n1..."`). The UI MUST **NEVER** render a Payment Request Card using text-scraped amounts!

- Implement a pure-Dart fail-closed parser **`parseDmPaymentRequest(String dmBody)`** in Tier-2 **`lib/application/dm_payment_request_parser.dart`** (re-exported via **`app_runtime_facade.dart`** to preserve `DAG-03`, zero external deps):
  1. **Strict Mainnet `lnbc` Only & BIP-173 Case Rules:** Locate a standalone `lightning:` token preceded by start-of-string or whitespace whose invoice starts strictly with **Mainnet `lnbc`** (case-insensitive prefix, enforcing uniform BIP-173 ASCII case — all lowercase OR all uppercase, rejecting mixed-case `LnBc...`, `rawInvoice.length <= 2048`). **Fail closed (return `null` → plain text bubble, NO `Pay Now` card)** on any non-mainnet prefix (testnet `lntb`, regtest `lnbcrt`, signet `lntbs`).
  2. **Unconditional Real BIP-173 Bech32 Polymod Checksum Verification (`0` Test Bypasses):** Verify the full **BIP-173 Bech32 polymod checksum** unconditionally across all runtime modes — zero test-only bypasses or mock shortcuts! Both Rust `SparkWalletAdapter` and Dart `FakeAppRuntimeFacade` emit real BIP-173 Bech32 checksummed mainnet `lnbc` invoices.
  3. **Strict Fail-Closed Rejections (return `null` → plain text bubble, NO `Pay Now` card):**
     - **Multi-invoice DMs:** More than `1` `lightning:` or `lnbc` token anywhere in the DM body (strictly fail-closed so an attacker cannot bury or race a second invoice).
     - **Amount bounds & precision:** Amountless invoices (`lnbc1...`), zero amount, leading-zero digits (`lnbc0500n1...`), sub-satoshi remainders (`n % 10 != 0`, `p % 10000 != 0`), or amounts exceeding the unified **`100_000_000` sats (`1 BTC`)** ceiling.
     - **Charset / syntax:** Any non-Bech32 data char outside `[02-9ac-hj-np-z]`, `< 6` checksum chars, or invalid BIP-173 checksum.
  4. **Authoritative HRP Amount Extraction:** Compute **`verifiedAmountSats`** deterministically via `decodeMainnetBolt11Sats` from the BOLT11 HRP multiplier (`m` = `100,000` sats, `u` = `100` sats, `n` = `0.1` sats [exact multiple of 10], `p` = `0.0001` sats [exact multiple of 10,000]) using pure integer arithmetic.
  5. **Free-Text Spoof & BiDi Detection (`hasAmountMismatchWarning`):** Strip the extracted `lightning:...` token and inspect surrounding free text for satoshi (`sats`/`satoshis`) or BTC (`btc`) numeric claims AND Unicode BiDi override/isolate characters (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`). If **any** free-text claimed satoshi/BTC value disagrees with `verifiedAmountSats`, OR any BiDi override character is present, set **`hasAmountMismatchWarning = true`**.
  6. **Sanitized Note Separation:** Extract optional sender note strictly as clearly separated secondary text (never allowed to override or impersonate `verifiedAmountSats`).

#### 3. Interactive Payment Request Card inside `PrivateDmsSheet`

```text
INCOMING UNPAID REQUEST:                              OUTGOING REQUEST:
┌────────────────────────────────────────┐            ┌────────────────────────────────────────┐
│▌ ⚡ Payment Request                    │            │ ⚡ Payment Request Sent                │
│▌                                       │            │                                        │
│▌ [⚠️ Message text disagrees with the   │  <- ONLY   │ 350 KES                                │
│▌  invoice amount. Only the invoice-    │  when      │ 3,500 sats · Verified from invoice     │
│▌  verified amount below will be paid.] │  mismatch  │                                        │
│▌ ┌──────────────────────────────────┐  │            │ "Fresh mangoes"                        │
│▌ │  350 KES                         │  │            │                                        │
│▌ │  3,500 sats · Verified invoice   │  │            │ [ 📋 Copy Request ]                    │
│▌ └──────────────────────────────────┘  │            │ 14:22 · Private · End-to-End Encrypted │
│▌ "Fresh mangoes"                       │            └────────────────────────────────────────┘
│▌                                       │
│▌ ┌──────────────────────────────────┐  │
│▌ │             Pay Now              │  │
│▌ └──────────────────────────────────┘  │
│▌ 14:22 · Private · End-to-End Encrypted│
└────────────────────────────────────────┘
```

- **Incoming Card (`Key('dm_payment_request_card_${msg.id}')`):**
  - Borderless `#FFFFFF` card (`18px` radius, `3px` `#F7931A` left accent strip) inside the `#FDFBF7` thread canvas (`maxWidth: 272px` so it never overflows `320px`!).
  - Eyebrow: `Icons.bolt_outlined` (`16px`, `#F7931A`) + **`Payment Request`** (`12px`, `w800`, `#1E1512`).
  - **Spoof-Mismatch Warning Banner (`Key('dm_payment_request_mismatch_warning_${msg.id}')` — MANDATORY whenever `parsed.hasAmountMismatchWarning == true`):**
    - Rendered directly above the Verified Amount Box inside `#FFF6E5` warm caution container (`12px` radius, `Icons.warning_amber_outlined` `16px` `#B45309`, `12px` `w700` `#B45309`, non-color-only cue + semantic alert):
    - Exact copy: **`"Message text disagrees with the invoice amount. Only the invoice-verified amount below will be paid."`**
  - **Verified Amount Box (`#F7F1E8`, `12px` radius, `padding: 10px 12px`, LTR-isolated, `tabularFigures`):**
    - Primary: **`350 KES`** (`18px`, `w800`, `#1E1512`) — computed locally from `verifiedAmountSats` (or `3,500 sats` if 24h Sats-Only mode).
    - Verification line (`Key('dm_payment_request_verified_sats_${msg.id}')`): `Icons.verified_outlined` (`13px`, `#0F9F8F`) + **`3,500 sats · Verified from invoice`** (`11.5px`, `w700`, `#0F9F8F`).
  - Optional sender note (stripped of raw `lightning:...` URI and stripped of any duplicate `"Payment request: ..."` prefix line, `maxLines: 2`, `overflow: TextOverflow.ellipsis`, `12.5px`, `#5D4B43`).
  - **Primary CTA (`Key('dm_pay_request_btn_${msg.id}')`):**
    - Unpaid: Full-width `#F7931A` pill (`minHeight: 44px`, `#1E1512` ink, `w800`) **`Pay Now`**.
    - Tapping **`Pay Now`** opens **`BitcoinAmountSheet`** pre-filled with:
      - `mode`: `BitcoinAmountSheetMode.send`
      - `recipientTarget`: `parsed.normalizedInvoice` (verified lowercase `lnbc...` invoice string, read-only/locked)
      - `recipientDisplayName`: `msg.peerName`
      - `itemTitle`: `parsed.sanitizedNote`
      - `initialAmountSats`: **`parsed.verifiedAmountSats`** (exact BOLT11-verified sats)
      - **`lockAmountToInvoice: true`** (locks the amount display and disables keypad edits so the payable amount can NEVER diverge from `verifiedAmountSats`!)
      - Preserves Decision A2 backup lock, Spend PIN, Web `KEYSTORE_UNAVAILABLE` guard, and 120s duplicate-payment guard 100%!
    - Paid (after successful settlement callback): Replaces `Pay Now` with a calm `#EEFBF9` badge (`Key('dm_payment_request_paid_badge_${msg.id}')`, `Icons.check_circle_outline` `#0F9F8F` + **`Paid`**).
- **Outgoing Card (`Key('dm_payment_request_card_${msg.id}')`):**
  - Deep Espresso (`#1E1512`) rounded `18px` card, `#F7931A` `Icons.bolt_outlined` + **`Payment Request Sent`**, white tabular LTR amount (`350 KES` / `3,500 sats`), optional note, compact outlined **`Copy Request`** button (`minHeight: 38px` / `44dp` tap zone), and timestamp. No self-pay CTA.
- **DM Thread List Preview (`TownsquareTabBody` when `scope == TownsquareScope.dms`):**
  - When a thread's latest message contains a valid verified payment request, render a clean inline icon + text preview (`Icons.bolt_outlined`, `14px`, `#F7931A` + **`Payment request · 3,500 sats`** or **`Sent request · 3,500 sats`**) instead of raw `lightning:lnbc1...` characters!

---

## 7. Plain-Language Copy Guardrail Audit (`COPY-PLAIN-01` Round 2)

> **Strict Rule:** None of the forbidden terms below may appear in **any user-facing Flutter `Text`, hint, label, tooltip, badge, dialog, or snackbar**. Keep technical identifiers strictly in Dart/Rust symbols, code comments, audit logs, and monospace `trace_id:` diagnostics.

| Forbidden User-Facing Term | Required Plain-Human Replacement in Round 2 UI |
| :--- | :--- |
| `Spark` | `Bitcoin wallet`, `built-in wallet`, `this app's wallet` |
| `Set BYO` / `BYO` | `Use External Lightning Address`, `Save External Address`, `Advanced Wallet Settings` |
| `NIP-17` / `NIP-99` / `NIP-70` / `NIP-42` / `NIP-04` / `NIP-*` | `Private · End-to-End Encrypted`, `Community Market`, `Private Inbox`, `Members Only` |
| `LUD-16` / `lud16` | `Lightning Address` |
| `kind: 30402` / `kind: 0` | `Market Listing` / `Community Market` / `Personal Profile` |
| `BOLT11` | `Payment Request` / `Verified from invoice` |
| `EXIF` | `photo location info` / `photo location metadata` |
| `Decision A1` / `Decision A2` | `Cashier Staff` / `Back up your 12 recovery words first` |
| `Chunked L1` | `Bitcoin Address (On-Chain)` |

---

## 8. Observable Six-State Interaction Matrix (+ `pending-verification`)

Per `docs/design/DESIGN_AND_SAFETY_PRINCIPLES.md`, every Round 2 surface defines all observable interaction states for `architect`, `security-auditor`, and `qa-strategist`:

| Surface | `default` | `loading` | `empty` | `error` | `permission-denied` | `rate-limited` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Header Weather Slot (`master_chrome.dart`)** | `#F7931A` vector icon; tap crossfades in-place (`centerStart`) to `23°C` for 5s with `0px` shift | Muted static weather icon placeholder (`48×44px`) | Fallback `RainCloudIcon` + `--°C` on tap | Keeps last cached city weather silently | N/A (public city-level broadcast) | Respects relay cache TTL |
| **Market Composer (`MarketAddProductSheet`) & Cards** | Photo upload (EXIF-stripped + zeroized on Remove/`dispose()`) + Name + Desc (`<=500`) + `KES↔sats` (`1..=100,000,000` sats) + optional 6 categories + optional member discount badge (Warm Paper + `#F7931A` outline; Sun-Gold reserved for Verified Merchants) | `Publish Listing` disabled with compact spinner; photo upload disables button while stripping metadata | Market empty shows `discounts_empty.png` sticker + `"Publish first listing"` / `"Show All Products"`; composer defaults with no category/badge forced | Inline `#FDECEC` banner + LTR `trace_id:` (invalid image, missing name, price `< 1` or `> 100,000,000` sats, reserved trust word in member discount badge, relay error); draft preserved | Web unauthenticated / non-member shows `"Join community to publish listings"`; Web spend shows phone-custody notice | Plain cooldown banner (`"Please wait a moment before posting another listing"`); form draft intact |
| **Townsquare Header + Filters + DMs Inbox** | 2-way `Kimbo, Ruiru \| International` switch + standalone DM button (with unread badge); scope-matched filters; `+` FAB opens Post (feeds) or New Chat (DMs) | Centered `#F7931A` spinner on Warm Paper canvas | Feed filter empty shows `townsquare_empty.png` + `"Show All Posts"`; DMs empty shows `direct_messages_empty.png` + `"New Chat"` + `"Back to Community"` | `nostr_relay_sync.png` sticker + Retry + `trace_id:` | International shows non-dismissible public warning banner; Community posts locked to members | Cooldown banner preserving unsent DM/post draft |
| **Wallet Header (`app_shell.dart`)** | Primary balance (`124,500 sats`) aligned on exact same row as `44×44px` eye toggle + fiat line below + `Send`/`Receive`/`QR` | Shimmer/muted `--- sats` preserving row height | `0 sats` + `wallet_empty.png` in body | Inline `#FDECEC` status card + `trace_id:` | Locked wallet shows friendly Sun-Gold Backup Quiz banner | Plain cooldown banner; **plus `pending-verification`:** amber badge `"Pending Verification — do not pay again"` |
| **Edit Profile & Settings → Advanced Wallet Settings** | Edit Profile: 2 clean buttons (`Upload Profile`, `Upload Cover`) + wallet-bound address only. Settings: collapsed `Advanced Wallet Settings` below Preferences | Disabled Save / Upload pill with spinner while stripping photo metadata | Monogram avatar + warm gradient cover (no `Remove` links); External toggle OFF | Inline `#FDECEC` banner + LTR `trace_id:` (bad address format, image rejected, wrong Shop PIN — `_shopPinController` cleared immediately in `finally` & `dispose()`) | Shop Save & Revert BOTH require Shop owner + Spend PIN + 72h customer safety notice; hard-blocked on Web (`KEYSTORE_UNAVAILABLE`, calm phone-custody notice) | Cooldown banner preserving typed address/bio |
| **Receive Static QR + `+ Note` Dialog + DM Payment Request** | Receive opens on real scannable `#FFFFFF` `QrCodeView` (Byte-mode `lightning:<lud16>`; uppercase `LIGHTNING:<BOLT11_UPPER>` / `BITCOIN:<BC1_UPPER>` Alphanumeric QR) + `Copy Address` + `Set Amount`; `+ Note` opens `AlertDialog`; incoming valid mainnet `lnbc` (BIP-173 checksum verified) renders `Pay Now` card (`lockAmountToInvoice: true`) + mismatch warning banner when text disagrees | Spinner on `Create Request` / `Send Request via DM` while generating invoice or sending NIP-17 DM | Unclaimed address shows guidance + `Set Amount` still active; empty DM picker shows guidance; non-mainnet (`lntb`/`lnbcrt`), multi-invoice, bad-checksum, zero-amount, or `> 1 BTC` `lightning:` DM fails closed to plain text bubble | Inline `#FDECEC` banner + `trace_id:` (invoice gen failure, DM send failure, insufficient balance on `Pay Now`) without losing QR or amount | Locked wallet (`!isWalletUnlocked`) renders Sun-Gold Backup Check card inside `BitcoinAmountSheet` for both Receive and `Pay Now` | Cooldown banner + duplicate-payment guard + **`pending-verification`:** amber verification card blocking double-pay |

---

## 9. WCAG 2.1 AA Accessibility, Narrow-Phone (`320×640`) & Safety Checklist

### A. Accessibility & Ergonomics
- **Touch Targets (`>= 44–48dp`):**
  - Header weather button (`48×44px`) & notification bell (`44×44px`).
  - Townsquare 2-way switch (`44px` tall), standalone DM button (`>= 44×44px`), Back-to-Feed button (`44dp` tap zone).
  - Wallet header eye icon button (`44×44px`).
  - Edit Profile `Upload Profile` & `Upload Cover` (`minHeight: 44px`), `Remove` links (`44dp` tap height).
  - Market `Pay` button (`minSize: Size(56, 44)`), `Upload Photo` / `Remove` (`44px`), price unit toggle (`44×46px`).
  - Receive `Copy Address` & `Set Amount` (`48px`), `Send Request via DM` (`48px`), DM `Pay Now` (`44px`), `+ Note` dialog `Clear` & `Save` (`44px`).
- **Keyboard Navigation & Focus Restoration:**
  - Opening `AlertDialog` (`Key('amount_note_dialog')`) autofocuses the note `TextField` and restores focus cleanly to `BitcoinAmountSheet` on `Save`/`Clear`/`Escape`.
  - Opening `dm_payment_request_picker` traps focus inside the picker and restores focus to `Key('receive_send_dm_request_btn')` on dismiss.
  - Opening `BitcoinAmountSheet` from a DM `Pay Now` button restores focus to the triggering DM card on close.
- **Screen-Reader Semantics:**
  - `InteractiveHeaderWeatherSlot`: announces condition, temperature, and toggle hint.
  - `townsquare_dms_btn`: announces `'Direct messages'` + unread count (`', 2 unread'`) + selected state.
  - `dm_payment_request_card_*`: announces `'Payment request from <Peer>, verified invoice amount <X> sats, approximately <Y> KES'`. When `dm_payment_request_mismatch_warning_*` is visible, announces the mismatch warning alert before the `Pay Now` action.
  - `settings_external_ln_warning`: marked as semantic header/alert so screen readers announce the external-wallet warning before the toggle switch.
- **LTR BiDi Isolation (Urdu `ur` RTL):**
  - Mandatory `Directionality(textDirection: TextDirection.ltr)` wrapping `23°C`, all `KES`/`sats` amounts, Lightning addresses, BOLT11 invoices, `trace_id:` lines, and chunked on-chain addresses.
- **Non-Color Signaling & Reduced Motion:**
  - Every status indicator pairs color with an icon and text (`Verified from invoice`, `Paid`, `Payments will go to your other wallet`, mismatch warning icon + text, `member_p2p` offer icon + `#F7931A` outline vs. solid Sun-Gold verified badges, unread numeric count).
  - `MediaQuery.disableAnimationsOf(context)` collapses weather crossfade (`Duration.zero`) and sheet/dialog transitions cleanly while retaining functional 5-second auto-revert timers.

### B. Preserved Trust & Safety Controls (Zero Weakening)
- **Zero-GPS (`SEC-P1-002`):** Weather remains city-level only; Market product photos pass through strict client-side EXIF/GPS/XMP stripping (`image_picker_service.dart`, 2 MiB ceiling, JPEG/PNG/WebP magic-byte allowlist, explicit `_pickedPhotoBytes` zeroization on `Remove` and `dispose()`).
- **Community Relay Privacy Firewall (NIP-70):** Market `kind: 30402` listings publish strictly to the active private Community Relay — never to public International relays.
- **Market Anti-Impersonation & Price Cap (`SEC-FT2-05`, `SEC-FT2-06`):** Enforces `1 <= priceSats <= 100_000_000` (`1 BTC` max), reserves Sun-Gold `#F9C53D` strictly for Verified Merchant badges / `verified_merchant_discount` (member `member_p2p` discounts use Warm Paper `#F7F1E8` + `#F7931A` subtle outline/icon), and rejects reserved trust words (`verified`, `official`, `steward`, `admin`, `moderator`) on member discount badges.
- **Anti-Spoofing BOLT11 Verification (`SEC-FT2-01`, `SEC-FT2-BOLT11`):** `parseDmPaymentRequest` enforces mainnet `lnbc`-only prefix, unconditional real BIP-173 Bech32 polymod checksum verification (`0` test bypasses), `<= 100_000_000` sats ceiling, strict fail-closed rejection on multi-invoice DMs (`> 1` `lightning:`/`lnbc` tokens), mismatch warning banner (`dm_payment_request_mismatch_warning_<id>`) on text/BiDi spoofing, and `lockAmountToInvoice: true` in `BitcoinAmountSheet`.
- **Custody & Anti-Swap Controls (`SEC-FT2-03`):** Decision A2 backup lock gates Receive/Send/`Pay Now`; relocated External Lightning Address retains plain warning, requires Shop Spend PIN on **BOTH** `Save External Address` and `Switch Back to App Wallet` (`resetToCommunityLightningAddress`), clears `_shopPinController` immediately in `finally` & `dispose()`, preserves the 72-hour customer safety notice on Shop changes/reverts, and hard-blocks mutations on Web (`KEYSTORE_UNAVAILABLE`, calm phone-custody notice).
- **Settings Fold Guarantee:** `Key('toggle_dock_labels')` stays strictly visible above the fold at `320×640`.

---

## 10. Authoritative Widget Key Inventory (For `implementer`, `qa-strategist`, `security-auditor` & `code-reviewer`)

| Widget Key | Status | File & Contract |
| :--- | :--- | :--- |
| `header_weather_slot`, `header_weather_btn`, `header_weather_icon`, `header_weather_temp_text`, `header_weather_temp`, `header_title`, `header_notifications_btn` | **Preserved** | `master_chrome.dart` — custom `AlignmentDirectional.centerStart` `layoutBuilder`; `48×44` & `44×44` targets; `0.0px` horizontal shift |
| `market_compose_scope_badge`, `market_compose_photo_preview`, `market_upload_photo_btn`, `market_remove_photo_btn`, `market_photo_privacy_note` | **New** | `compose_sheets.dart` — EXIF-stripped product photo upload/remove |
| `market_product_name_input`, `market_product_description_input`, `market_product_price_input`, `market_price_unit_toggle_btn`, `market_price_live_preview`, `market_product_discount_input` | **New / Updated** | `compose_sheets.dart` — Name, `<=500` Desc, `KES↔sats` default `KES` + live preview, optional free-text discount badge |
| `market_cat_food_groceries`, `market_cat_goods`, `market_cat_services`, `market_cat_crafts`, `market_cat_electronics`, `market_cat_other` | **New** | `compose_sheets.dart` — 6 optional toggleable community categories (default `null`, none forced) |
| `market_deal_switch` | **Removed** | `compose_sheets.dart` — forced `-10% Sats Deal` switch deleted |
| `market_product_error_banner`, `market_product_error_trace_id`, `market_publish_product_btn` | **Preserved / New** | `compose_sheets.dart` — validation/publish error + `trace_id:` + Publish CTA |
| `market_product_card_<id>`, `market_product_photo_<id>`, `market_product_discount_<id>`, `market_product_category_<id>`, `market_product_desc_<id>`, `market_product_merchant_<id>`, `market_pay_btn_<id>` | **Preserved / New** | `market_tab.dart` — thumbnail, conditional badges (`member_p2p` discount uses Warm Paper `#F7F1E8` + `#F7931A` outline/icon; Sun-Gold `#F9C53D` reserved strictly for Verified Merchant badges / `verified_merchant_discount`), 2-line desc, clickable seller, stacked `KES`/`sats` (`1..=100_000_000` sats), `>=44dp` `Pay` button |
| `townsquare_scope_switcher`, `townsquare_scope_community`, `townsquare_scope_international`, `townsquare_dms_btn`, `townsquare_dms_unread_badge` | **Updated / New** | `app_shell.dart` — 2-way feed switch + standalone `>=44dp` DM button with optional unread badge |
| `townsquare_community_filters`, `townsquare_filter_all`, `townsquare_filter_discounts`, `townsquare_filter_photos`, `townsquare_filter_events` | **Preserved / New** | `app_shell.dart` — Community feed filters ONLY |
| `townsquare_international_filters`, `townsquare_intl_filter_all`, `townsquare_intl_filter_following`, `townsquare_intl_filter_trending`, `townsquare_intl_filter_24h` | **New** | `app_shell.dart` — International feed filters ONLY |
| `townsquare_dms_inbox_bar`, `townsquare_dms_back_to_feed_btn`, `townsquare_new_dm_btn` | **New / Preserved** | `app_shell.dart`, `townsquare_tab.dart` — DMs inbox header (zero filter chips!) + empty-state New Chat |
| `primary_add_fab` | **Preserved (Behavior Fixed)** | `app_shell.dart` — opens `MarketAddProductSheet` on Market, `PrivateDmsSheet` (New Chat) on DMs, `TownsquareComposeSheet` on Community/International feeds |
| `wallet_tab_balance_ltr`, `wallet_hide_balance_toggle` | **Preserved / New** | `app_shell.dart` — aligned on exact same row; `"Self-Custody Bitcoin"` pill deleted |
| `profile_upload_avatar_btn`, `profile_upload_cover_btn`, `profile_remove_avatar_btn`, `profile_remove_cover_btn`, `profile_external_address_active_notice` | **Updated / New** | `profiles_settings_sheet.dart` — exactly 2 consistent buttons (`Upload Profile`, `Upload Cover`) + optional `Remove` links; zero camera badge on avatar |
| `profile_avatar_tap_target`, `profile_toggle_own_address_btn`, `profile_byo_lud16_input`, `profile_set_byo_btn` | **Removed / Relocated** | Removed from `EditProfilePage`; external LN address relocated to Settings |
| `toggle_dock_labels` | **Preserved (Above Fold!)** | `settings_tab.dart` — MUST remain visible without scrolling at `320×640` |
| `settings_advanced_wallet_card`, `settings_advanced_wallet_toggle`, `settings_advanced_wallet_body`, `settings_external_ln_warning`, `settings_external_ln_switch`, `settings_external_ln_slot_personal`, `settings_external_ln_slot_shop`, `settings_external_ln_shop_pin_input`, `settings_external_ln_input`, `settings_external_ln_save_btn`, `settings_external_ln_reset_btn`, `settings_external_ln_status_banner`, `settings_external_ln_error_trace_id` | **New** | `settings_tab.dart` — collapsed below Preferences; plain external-wallet warning + explicit toggle + Shop Spend PIN on BOTH Save & Revert (`_shopPinController` cleared in `finally`/`dispose()`) + 72h notice + Web `KEYSTORE_UNAVAILABLE` hard-block |
| `receive_mode_lightning_btn`, `receive_mode_onchain_btn`, `receive_static_ln_view`, `receive_static_qr_card`, `receive_own_lud16_text`, `receive_copy_lud16_btn`, `receive_set_amount_btn`, `receive_setup_address_btn`, `receive_amount_keypad_view`, `receive_back_to_static_btn`, `receive_new_amount_btn`, `chunked_l1_address_ltr` | **Updated / New / Preserved** | `bitcoin_amount_sheet.dart` — real scannable `QrCodeView` (ISO/IEC 18004 V1–V17, ECC M, 4-module `#FFFFFF` quiet zone; Byte-mode `lightning:<lud16>`, uppercase Alphanumeric `LIGHTNING:<BOLT11_UPPER>` & `BITCOIN:<BC1_UPPER>`) + 1-tap `Set Amount` + `On-Chain` tab |
| `amount_sheet_note_chip`, `amount_note_dialog`, `amount_note_dialog_input`, `amount_note_clear_btn`, `amount_note_save_btn` | **Updated / New** | `bitcoin_amount_sheet.dart` — slim `+ Note` chip launching compact keyboard-safe `AlertDialog` |
| `amount_sheet_note_input` *(inline sheet TextField)* | **Removed** | Replaced by `amount_note_dialog_input` inside `AlertDialog` |
| `receive_send_dm_request_btn`, `receive_dm_request_sent_banner`, `receive_open_dm_thread_btn`, `dm_payment_request_picker`, `dm_request_peer_<pubkey>`, `dm_request_picker_empty` | **New** | `bitcoin_amount_sheet.dart` — interoperable NIP-17 DM payment request sender picker & confirmation |
| `dm_payment_request_card_<id>`, `dm_payment_request_mismatch_warning_<id>`, `dm_payment_request_verified_sats_<id>`, `dm_pay_request_btn_<id>`, `dm_payment_request_paid_badge_<id>` | **New** | `private_dms_sheet.dart` — interactive mainnet BIP-173-verified Payment Request Card (`parseDmPaymentRequest`), mandatory spoof-mismatch warning banner, and `Pay Now` (`lockAmountToInvoice: true`) |
