# Finetune Round 1 — UX, Visual Polish & Plain-Language Spec

> **Owner:** `design` (`docs/design/DESIGN.md` v2 custodian)  
> **Status:** Implementation-Ready Specification (Phase 4 · Accepted Flutter/Dart Stack per `ADR-0001`–`ADR-0005`)  
> **Visual Baseline:** `docs/design/DESIGN.md` v2 (Master-Shell v2 — Adaptive Deep Espresso `#1E1512` + Warm Daylight Paper `#F7F1E8` + Borderless `22px` Cards + 7-Tab Floating Cappuccino Dock `#E2D2BE`)  
> **Safety & Accessibility Baseline:** `docs/design/DESIGN_AND_SAFETY_PRINCIPLES.md`, WCAG 2.1 AA, `320×640` narrow-phone safety, RTL (`ur`) + LTR financial/address isolation.  
> **Purpose:** Directly resolve all 9 visual, ergonomic, navigation, and jargon flaws identified during live phone testing without weakening a single security, custody, or privacy control.

---

## New & Confirmed Semantic Tokens (`BitcoinBabiesTokens`)

All existing Master-Shell v2 tokens in `apps/client_flutter/lib/presentation/theme.dart` remain authoritative, with two additions for the 2nd-screen Customer POS celebration and subtle surface dividers:

| Token | Hex | Contrast Pairing | Usage |
| :--- | :--- | :--- | :--- |
| `surfaceEspresso` | `#1E1512` | `#FFFFFF` (17.9:1), `#F7931A` (7.2:1) | Universal header, full-screen page top bars, active Personal pill, POS idle/invoice backdrop |
| `surfacePaper` | `#F7F1E8` | `#1E1512` (16.1:1), `#5D4B43` (7.6:1) | Rounded `28px` body sheet canvas, soft-filled inputs, keypad button fill |
| `surfaceCardWhite` | `#FFFFFF` | `#1E1512` (17.9:1) | Borderless `22px` cards, modal sheets, QR quiet zone (`qrQuietZoneBackground`) |
| `surfaceSunGold` | `#F9C53D` | `#1E1512` (11.5:1) | Shop profile header/segment, Shop POS pill, backup warning card |
| `accentBitcoin` | `#F7931A` | `#1E1512` (7.2:1) | Weather icon & `23°C` readout, primary Pay/Send/Charge CTA, camera badge |
| `statusPaidCelebration` *(new)* | `#15803D` | `#FFFFFF` (5.1:1), `#DCFCE7` (4.6:1) | Full-screen Customer POS `"Payment Received!"` celebration & inline `✓ Paid!` icon fill |
| `statusPaidCelebrationSub` *(new)* | `#DCFCE7` | on `#15803D` | Secondary sats readout (`3,500 sats`) on the full-screen green Paid screen |
| `hairlineWarm` *(existing divider)* | `#EBE1D5` | on `#FFFFFF` / `#F7F1E8` | Pinned modal header hairline divider & card row separators |

---

## 1. Universal Clean Header (`EspressoMasterHeader`)

**Target Files:** `lib/presentation/widgets/master_chrome.dart`, `lib/presentation/app_shell.dart`, `lib/presentation/tabs/settings_tab.dart`

### Layout Contract (Identical Across All 7 Tabs)
The fixed top row of `EspressoMasterHeader` contains **strictly 3 elements** — zero extra icons, pills, or platform chrome:

```text
┌───────────────────────────────────────────────────────────┐
│  [ ☁️ / 23°C ]   Bitcoin Babies · Kimbo, Ruiru      [ 🔔 ] │  <- Fixed 3-element row
│   #F7931A slot    Expanded (1 line, ellipsis)       #FFF  │
├───────────────────────────────────────────────────────────┤
│  ... Adaptive Header Content (unchanged per DESIGN.md) ... │
└───────────────────────────────────────────────────────────┘
```

1. **Left — Interactive Weather Slot (`InteractiveHeaderWeatherSlot`):**
   - Colored `#F7931A` Bitcoin Orange (`7.2:1` AAA contrast on `#1E1512`).
   - Fixed compact width (`minWidth: 44px`, `height: 36px`, `AlignmentDirectional.centerStart`) so toggling between icon and `23°C` causes **zero horizontal shift** of the title.
2. **Middle — Title (`Expanded`, `Key('header_title')`):**
   - On `Home`: Active community name (e.g., `Bitcoin Babies · Kimbo, Ruiru`).
   - On `Market`, `Classroom`, `Townsquare`, `Workshop`, `Wallet`, `Settings`: Localized tab title (`AppStrings.tabLabel`).
   - `16px`, `FontWeight.w800`, `#FFFFFF`, `maxLines: 1`, `TextOverflow.ellipsis`.
3. **Right — Notification Bell (`Key('header_notifications_btn')`):**
   - White outlined bell (`Icons.notifications_outlined`, `22px`, `#FFFFFF`) inside a `44×36px` touch target (`AlignmentDirectional.centerEnd`).

### Removed Header Elements & Exact Relocation
- **Language Switcher (`_LanguageCompactMenu`):** **REMOVED** from `EspressoMasterHeader` across all 7 authenticated tabs.
  - Lives solely in **Settings → Preferences → Language** (keeping `Key('language_switcher')` on the Settings language control group so users and automated checks have one canonical location).
  - *Exception:* The unauthenticated pre-login **Web Companion Gate** (`_buildWebOnboardingGate`) is outside the 7-tab shell and retains its compact language selector so new web visitors can pick their language before pairing.
- **Web Lock & Wipe Button (`Icons.lock_outline`):** **REMOVED** from `EspressoMasterHeader`.
  - When `isWebSurface == true`, renders as a dedicated **Browser Session Security** borderless card in **Settings** (placed below Preferences so `Key('toggle_dock_labels')` remains above the fold on `320×640` mobile viewports) preserving `Key('lock_and_wipe_web_session')` and `OQ-EXP-04` security parity:
    - Icon: `Icons.lock_outline` (`#C62828` on `#FDECEC` rounded `12px` container)
    - Title: **`Lock & Wipe Browser Session`**
    - Subtitle: *"Clear your temporary web session from this browser. Your phone keys and wallet are untouched."*
    - Action button: Full-width danger-outlined pill **`Lock & Wipe Session`** (`Key('lock_and_wipe_web_session')`).

---

## 2. Weather Icon (5 Vector Conditions + 5-Second Temperature Reveal)

**Target Files:** `lib/presentation/widgets/master_chrome.dart` (new `InteractiveHeaderWeatherSlot` + `RainCloudIcon` painter), `lib/application/app_runtime_facade.dart` (`cityTemperatureCelsius`)

### Exact 5 Weather Vector Icons (`#F7931A`, `20px` visual, uniform open-line weight)

| Condition | Accepted Codes (`cityWeatherCode`) | Vector Asset / Painter | Semantic Label (`en`) |
| :--- | :--- | :--- | :--- |
| **Sunny** | `sunny`, `clear` | `Icons.wb_sunny_outlined` | `Sunny` |
| **Cloudy** | `cloudy`, `overcast`, `partly_cloudy` | `Icons.cloud_outlined` | `Cloudy` |
| **Rainy** | `rainy`, `rain`, `showers`, *default fallback* | **Custom `RainCloudIcon` (`CustomPainter`)** — **NEVER** `Icons.water_drop_outlined`! | `Rainy` |
| **Night / Moon** | `night`, `clear_night`, `moon` | `Icons.nights_stay_outlined` | `Clear night` |
| **Storm** | `storm`, `stormy`, `thunderstorm` | `Icons.thunderstorm_outlined` | `Stormy` |

### `RainCloudIcon` Vector Geometry Contract (`24×24` viewBox, `1.8px` rounded stroke, matching `HandsawIcon`)
- **Cloud Outline (`y: 4.5..14.0`):** Single continuous open-line puffy cloud silhouette with flat base (`x: 6.0..18.0, y: 14.0`), left lobe (`radius ~3.5` around `(6.5, 10.5)`), tall central dome (`radius ~4.5` around `(11.5, 8.5)`), and right lobe (`radius ~3.0` around `(17.5, 11.0)`). `PaintingStyle.stroke`, `strokeCap: StrokeCap.round`, `strokeJoin: StrokeJoin.round`.
- **3 Diagonal Raindrop Strokes (`y: 16.5..20.5`):** Three crisp parallel slanted strokes angled `~-18°` beneath the cloud base:
  - Drop 1: `(8.5, 16.8) -> (7.3, 20.2)`
  - Drop 2: `(12.5, 16.8) -> (11.3, 20.8)` *(slightly staggered lower for natural rhythm)*
  - Drop 3: `(16.5, 16.8) -> (15.3, 20.2)`
- Never uses solid fills; matches Material Outlined `FILL 0` stroke density at `20px`.

### 5-Second Temperature Reveal State Machine

```mermaid
stateDiagram-v2
    [*] --> IconVisible
    IconVisible --> TempVisible: Tap weather slot (start 5s Timer)
    TempVisible --> IconVisible: 5s Timer expires (auto-revert)
    TempVisible --> IconVisible: Tap again before 5s (cancel Timer)
    TempVisible --> [*]: Unmount / dispose (cancel Timer)
```

- **Transition:** `AnimatedSwitcher(duration: disableAnimations ? Duration.zero : const Duration(milliseconds: 220))` using `FadeTransition` only (zero jarring scale/bounce).
- **Temperature Readout:**
  - Wrapped in `Directionality(textDirection: TextDirection.ltr)` so `23°C` never mirrors in Urdu RTL.
  - Text: `${temp}°C` (fallback `--°C` if null), `fontSize: 13.5`, `fontWeight: FontWeight.w800`, `color: #F7931A`, `fontFeatures: tabularFigures`, `Key('header_weather_temp_text')`.
- **Zero-GPS Data Invariant (`SEC-P1-002`):** Temperature (`cityTemperatureCelsius`, e.g., `23` for Kimbo, `29` for Kilifi) is sourced strictly from the active Community Server city-level broadcast — never device GPS.
- **Timer Hygiene:** Store `Timer? _revertTimer` in `_InteractiveHeaderWeatherSlotState`; cancel before creating a new timer and always cancel in `dispose()` so widget tests finish with zero pending timers.
- **Accessibility:** `Semantics(button: true, label: 'Community weather: Rainy, 23 degrees Celsius. Tap to show temperature.')` and live announcement when toggled.

---

## 3. Full-Screen `EditProfilePage` (Complete Anti-Slop Redesign)

**Target Files:** Replace modal body in `lib/presentation/screens/profiles_settings_sheet.dart` with full-screen **`EditProfilePage`** (keep `openEditProfilePage` / route wrapper on `showProfilesSettingsSheet` if backward signature helps).

### Visual Architecture & Keyboard Safety
No more cramped bottom sheet! Tapping **Settings → Profiles (Personal & Shop)** (or **Settings → My Shop → Edit Shop Profile**) pushes a full-screen Master-Shell v2 page:

```text
┌───────────────────────────────────────────────────────────┐
│  [ ← ]   Edit Profile                            [ Save ] │  <- #1E1512 Deep Espresso bar
├───────────────────────────────────────────────────────────┤
│ ╭───────────────────────────────────────────────────────╮ │  <- #F7F1E8 Warm Paper (top 28px)
│ │  [    Personal    ]  [      Shop      ]               │ │  <- Segmented pill (if merchant)
│ ╰───────────────────────────────────────────────────────╯ │
│  (When Shop active: Sun-Gold "Verified Merchant · Owner Only" strip)
│                                                           │
│  ┌─────────────────────────────────────────────────────┐  │
│  │  ┌───────────────────────────────────────────────┐  │  │  <- Section 1: Cover & Photo
│  │  │  Warm gradient / cover photo  [Change Cover]  │  │  │     (22px radius, 116px tall)
│  │  └──────╭──────╮─────────────────────────────────┘  │  │
│  │         │  GW  │📷   [ 📷 Upload Photo ]             │  │     76px overlapping avatar
│  │         ╰──────╯                                    │  │     ZERO 4 sticker chips!
│  │  🛡️ Private by default — photo location metadata    │  │
│  │     is automatically removed.                       │  │
│  └─────────────────────────────────────────────────────┘  │
│                                                           │
│  ┌─────────────────────────────────────────────────────┐  │
│  │  About You   (or "About Your Shop")                 │  │  <- Section 2: Clean Metadata
│  │  [ Display Name                                   ] │  │
│  │  [ Bio (3–4 lines, focus scroll-into-view!)       ] │  │
│  │  [ Neighborhood  "e.g. Kimbo Main Market — never  ] │  │
│  │  [                GPS"                            ] │  │
│  │  [ Website (optional)                             ] │  │
│  └─────────────────────────────────────────────────────┘  │
│                                                           │
│  ┌─────────────────────────────────────────────────────┐  │
│  │  ⚡ Lightning Address                               │  │  <- Section 3: Zero "BYO" Jargon
│  │  Friends and customers can send you Bitcoin or zap  │  │
│  │  your posts using this address.                     │  │
│  │  ┌───────────────────────────────────────────────┐  │  │
│  │  │ grace@kijiji.app                         [📋] │  │  │
│  │  └───────────────────────────────────────────────┘  │  │
│  │  (✓ Ready to receive)   (Demo domain)               │  │
│  │  [ Choose your name     @kijiji.app ]  [  Claim  ]  │  │
│  │  ▸ Already have your own Lightning Address?         │  │  <- Collapsible disclosure!
│  └─────────────────────────────────────────────────────┘  │
│                                                           │
│  [                Save Personal Profile                 ] │  <- Full-width Espresso pill CTA
└───────────────────────────────────────────────────────────┘
```

### Detailed Section Contracts
1. **Scaffold & Keyboard Ergonomics:**
   - `Scaffold(backgroundColor: BitcoinBabiesTokens.surfaceEspresso, resizeToAvoidBottomInset: true)`.
   - Body sheet: `Expanded(child: ClipRRect(borderRadius: BorderRadius.vertical(top: Radius.circular(28)), child: ColoredBox(color: surfacePaper, child: SingleChildScrollView(...))))`.
   - `SingleChildScrollView(keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag, padding: EdgeInsets.fromLTRB(16, 16, 16, MediaQuery.viewPaddingOf(context).bottom + 40))`.
   - **Zero Covered Bio Guarantee:** Every `TextField` sets `scrollPadding: const EdgeInsets.only(bottom: 120)` AND binds a `FocusNode` whose focus-gained listener invokes `Scrollable.ensureVisible(nodeContext, alignment: 0.35, duration: disableAnimations ? Duration.zero : const Duration(milliseconds: 220))`.
2. **Personal vs. Shop Segmented Switcher:**
   - Shown when `snapshot.isMerchantOrStaff` (or `initialShopTab == true`).
   - Two equal segments inside a `#FFFFFF` pill capsule (`padding: 4px`, `borderRadius: 999`):
     - **`Personal`** (`Key('profile_tab_personal')`): Active fill `#1E1512`, ink `#FFFFFF`.
     - **`Shop`** (`Key('profile_tab_shop')`): Active fill `#F9C53D` (Sun-Gold), ink `#1E1512`.
   - When **`Shop`** is active, display a compact **Sun-Gold (`#F9C53D`) banner card** (`Key('profile_header_shop')`) directly beneath the toggle:
     - Pill badge (`Key('shop_owner_only_badge')`): `#1E1512` bg + `#F7931A` `Icons.verified_outlined` + **`Verified Merchant · Owner Only`**.
     - 1-line subtitle: *"Shown on your Market stall and Shop QR. Only the shop owner can edit this page."*
3. **Section 1 — Cover & Photo Card (`#FFFFFF` BorderlessCard, `22px` radius, `padding: 14px`):**
   - **Cover Photo Preview (`116px` tall, `borderRadius: 22px`, `clipBehavior: Clip.antiAlias`):**
     - Unset Personal default: subtle warm linear gradient (`#33251F` → `#5D4B43`) with subtle diagonal warm highlight (clean, editorial, zero noisy pattern).
     - Unset Shop default: warm Sun-Gold gradient (`#F9C53D` → `#F7B733`).
     - Uploaded photo: `BoxFit.cover` with subtle dark top-right scrim behind the action pill.
     - Top-right button (`Key('profile_change_cover_btn')`): Semi-opaque Espresso pill (`rgba(30,21,18,0.78)`), `Icons.photo_camera_outlined` (`15px`, `#FFFFFF`) + **`Change Cover`** (`12px`, `w700`, `#FFFFFF`, `minHeight: 36px` inside `44px` tap area).
   - **Overlapping Circular Avatar (`76×76px`, `bottom: -28px`, `start: 16px`):**
     - Outer `3px` pure `#FFFFFF` border + `cardShadow`.
     - Unset default: `#F7F1E8` (Personal) or `#F9C53D` (Shop) circle with crisp bold 2-letter monogram (`22px`, `w800`, `#1E1512`).
     - Uploaded photo: `BoxFit.cover` clipped circularly.
     - Overlapping bottom-end `28×28px` Bitcoin-Orange (`#F7931A`) camera badge (`Icons.camera_alt_outlined`, `15px`, `#1E1512`).
     - To the right of the overlapping avatar (below the cover right side): clean outlined pill button **`Upload Photo`** (`Key('profile_upload_photo_btn')`, `Icons.add_a_photo_outlined`, `minHeight: 40px`).
     - Tapping either `"Upload Photo"` or `"Change Cover"` opens a clipped rounded picker sheet (*Choose Photo from Phone* / *Take Photo* / *Remove Photo*; in offline/demo facade mode cleanly updates a real local photo preview without stickers).
   - **STRICT REMOVAL:** **ZERO 4 hardcoded sticker chips** (`Portrait`, `Market Stall`, `Savings Circle`, `Village`). Remove `_curatedAvatars` completely!
   - **Privacy Caption (`Key('profile_exif_badge')`):** Quiet inline row below avatar with `Icons.shield_outlined` (`15px`, `#0F9F8F`) + *"Private by default — photo location metadata is automatically removed."* (`12px`, `#5D4B43`).
4. **Section 2 — About You / About Your Shop Card (`#FFFFFF` BorderlessCard, `22px` radius, `padding: 16px`):**
   - Header: **`About You`** (Personal) or **`About Your Shop`** (Shop) (`15px`, `w800`, `#1E1512`).
   - Four spaced fields (`14px` vertical spacing, filled `#F7F1E8`, rounded `14px`, borderless):
     - **Display Name** (`Key('profile_display_name_input')`): label `"Display Name"` / `"Shop Name"`.
     - **Bio** (`Key('profile_about_input')`): label `"Bio"`, `minLines: 3`, `maxLines: 4`, hint `"Tell neighbors a little about yourself…"` / `"What do you sell and when is your stall open?"`.
     - **Neighborhood** (`Key('profile_neighborhood_input')`): label `"Neighborhood"`, hint **`"e.g. Kimbo Main Market — never GPS"`**, helper `"General area or stall name only."`.
     - **Website (optional)** (`Key('profile_website_input')`): label `"Website (optional)"`, hint `"https://…"`, `keyboardType: TextInputType.url`.
5. **Section 3 — Lightning Address Card (`#FFFFFF` BorderlessCard, `22px` radius, `padding: 16px`, `Key('profile_lud16_section')`):**
   - Headline: `Icons.bolt_outlined` (`18px`, `#F7931A`) + **`Lightning Address`** (`15px`, `w800`).
   - 1-line plain subtitle: *"Friends and customers can send you Bitcoin or zap your posts using this address."* (`12.5px`, `#5D4B43`).
   - **Prominent Address Pill (`#F7F1E8`, `14px` radius, `padding: 12px 14px`):**
     - Left: LTR-isolated monospace address (`Key('profile_current_lud16')`, e.g., `grace@kijiji.app` or `"Not chosen yet"`), `14px`, `w800`, `#1E1512`.
     - Right: `44×36px` copy button (`Icons.copy_outlined` → `Icons.check` for 2s).
   - **Status & Domain Chip Row (`Wrap`, `spacing: 8`, `runSpacing: 6`):**
     - Status pill (`Key('profile_lud16_status_badge')`):
       - `activeSparkBound` / `activeByoOverride`: `#EEFBF9` bg, `#0F9F8F` ink, `Icons.check_circle_outline` + **`Ready to receive`**.
       - `reservedPendingBackup`: `#FFF6E5` bg, `#B45309` ink, `Icons.lock_clock_outlined` + **`Complete backup to activate`**.
       - `unclaimed`: `#F7F1E8` bg, `#5D4B43` ink, `Icons.alternate_email` + **`Not set yet`**.
     - Demo-domain chip (`Key('profile_domain_label')`, shown only when `activeCommunity.isMockupFallbackDomain == true`): `#F7F1E8` bg, `#7D6B62` ink + **`Demo domain`**.
   - **Shop Owner-Only + 72-Hour Safety Notice (Shop tab only):**
     - Warm caution container (`#FFF6E5`, `14px` radius, `padding: 12px`, `Key('shop_72h_antiswap_badge')`):
       - `Icons.verified_user_outlined` (`16px`, `#B45309`) + *"Owner-only setting: Changing your shop's payment address requires your Shop PIN and shows customers a 72-hour verification notice so nobody can secretly swap your stall's payout."*
     - When `payoutTargetChangedRecently == true`, show `Key('shop_payout_changed_warning')`: *"Verification notice active: Your shop's payment address changed recently. Customers see a safety note for 72 hours."*
   - **Username Claim Row:**
     - Input (`Key('profile_handle_input')`): label **`Choose your name`**, LTR suffix `@${activeCommunity.lnurlDomain}`, `fillColor: surfacePaper`.
     - Adjacent button (`Key('profile_reserve_handle_btn')`): Espresso pill **`Claim`** (`minHeight: 46px`).
     - If `_isShop && !supportsDemoBackupUnlock`: compact numeric field (`Key('profile_shop_pin_input')`) labeled **`Shop PIN (owner confirmation)`** directly below.
   - **Collapsible Custom Address Disclosure (ZERO `"BYO"` Jargon!):**
     - Subtle divider (`#EBE1D5`) + tappable row (`Key('profile_custom_address_toggle')`, `minHeight: 44px`):
       - Text: **`Already have your own Lightning Address?`** (`13px`, `w700`, `#5D4B43`) + `Icons.expand_more` / `Icons.expand_less`.
     - Default collapsed (auto-expanded when `lud16State == activeByoOverride`).
     - Expanded drawer:
       - Helper text: *"Use a Lightning Address from another Bitcoin wallet you already have."*
       - Input (`Key('profile_byo_lud16_input')`): label **`Your Lightning Address`**, hint `"you@yourwallet.com"`, `autocorrect: false`.
       - Button (`Key('profile_set_byo_btn')`): full-width outlined pill **`Use My Own Address`** (`minHeight: 44px`).

---

## 4. 1 Active Community + Organic Switch + Full-Screen `CommunityRelaysPage`

**Target Files:** Replace `lib/presentation/screens/communities_relays_sheet.dart` modal with full-screen **`CommunityRelaysPage`** + add **`OrganicCommunitySwitchSheet`**.

### Information Architecture (1 Active Community Model)
Members have **one active community at a time** — never a confusing multi-row `"JOINED COMMUNITIES"` list competing for attention.

```text
┌───────────────────────────────────────────────────────────┐
│  [ ← ]   My Community & Relays                            │  <- #1E1512 Deep Espresso bar
├───────────────────────────────────────────────────────────┤
│  ┌─────────────────────────────────────────────────────┐  │  <- Card 1: My Community (Active)
│  │  [village]  MY COMMUNITY                            │  │
│  │             Bitcoin Babies · Kimbo, Ruiru           │  │
│  │  (Active) (Kimbo, Ruiru) (~420 neighbors) (34 shops)│  │
│  │  You belong to one home community at a time. It     │  │
│  │  powers your local Market, Townsquare, Classroom,   │  │
│  │  and city weather.                                  │  │
│  └─────────────────────────────────────────────────────┘  │
│                                                           │
│  ┌─────────────────────────────────────────────────────┐  │  <- Card 2: Switch Community
│  │  Switch Community                                   │  │
│  │  Visiting or moving to another community? Ask a     │  │
│  │  local member or merchant for an invite code. Your  │  │
│  │  chats, posts, and wallet history always stay       │  │
│  │  safely on your phone.                              │  │
│  │  [ Invite Code                                    ] │  │
│  │  ▸ Custom community server address (optional)       │  │
│  │  [ Preview Community ]   [   Switch Community    ]  │  │
│  └─────────────────────────────────────────────────────┘  │
│                                                           │
│  ┌─────────────────────────────────────────────────────┐  │  <- Card 3: Relays & Sync
│  │  [ostrich]  Relays & Sync                           │  │
│  │  Your Community Server keeps neighborhood posts     │  │
│  │  private to local members. Public Nostr Relays      │  │
│  │  connect you to global Bitcoin discussions when     │  │
│  │  you browse International.                          │  │
│  │  ┌───────────────────────────────────────────────┐  │  │
│  │  │ 🔒 Community Server (Private) · Members Only  │  │  │
│  │  │    wss://relay.kimbo.example                  │  │  │
│  │  └───────────────────────────────────────────────┘  │  │
│  │  PUBLIC NOSTR RELAYS (INTERNATIONAL)                │  │
│  │  🌐 wss://relay.damus.io                      [🗑]  │  │
│  │  🌐 wss://nos.lol                             [🗑]  │  │
│  │  [ wss://relay.example.org            ]  [ Add ]    │  │
│  └─────────────────────────────────────────────────────┘  │
└───────────────────────────────────────────────────────────┘
```

### Section Specifications
1. **Card 1 — `My Community` (`Key('active_community_card')`, `#FFFFFF` BorderlessCard):**
   - Compact `48×48px` `assets/stickers/welcome_village.png` spot art + small Bitcoin-Orange eyebrow **`MY COMMUNITY`**.
   - Active community title (`17px`, `w800`, `#1E1512`), e.g. **`Bitcoin Babies · Kimbo, Ruiru`**.
   - Warm info chips (`Wrap`): Espresso/Gold **`Active`** pill, **`~420 neighbors`**, **`34 local shops`**, **`KES`**.
   - Friendly 2-sentence explanation: *"You belong to one home community at a time. It shapes your local Market, Townsquare feed, Classroom lessons, and city weather."*
2. **Card 2 — `Switch Community` (`Key('join_community_section')`, `#FFFFFF` BorderlessCard):**
   - Headline: **`Switch Community`** (`15px`, `w800`).
   - Reassuring copy: *"Visiting or moving to another community? Ask a local member or merchant for an invite code. Your chats, posts, and wallet history always stay safely on your phone."*
   - Input (`Key('community_invite_code_input')`): label **`Invite Code`**, hint `"Ask a local member or merchant"` (in demo mode: `"Demo code: KIMBO-KILIFI-2026"`).
   - Collapsible optional server URL (`Key('community_relay_url_toggle')` → reveals `Key('community_relay_url_input')` labeled `"Community Server Address"`, pre-filled from invite preview so everyday users never need to type `wss://`).
   - Action row: Outlined **`Preview Community`** (`Key('community_preview_invite_btn')`) + Filled Espresso **`Switch Community`** (`Key('community_join_btn')`).
   - **Preview Card (`Key('community_closed_preview_card')`):** Eyebrow **`COMMUNITY PREVIEW`** (ZERO `"7 NON-PII FIELDS"` / `"NIP-42"`!), community name, welcome summary, neighbor/shop/currency chips, and quiet reassurance *"Only basic public details are shown before you switch."*
   - **Atomic Switch Behavior:** Submitting a valid invite joins and immediately activates that community as the single active community, updating the Home header, weather icon/temperature, local currency, and community-managed Lightning Address domain (while preserving any user-entered external Lightning Address and never wiping local chats, posts, or wallet history!).
3. **Organic Post-Payment Switch Prompt (`OrganicCommunitySwitchSheet`):**
   - **Trigger:** Right after a successful payment to a merchant whose `communityId` differs from the user's current active community (e.g., paying a merchant in `Kilifi Circular Economy` while active in `Kimbo, Ruiru`).
   - **Presentation:** Clipped `28px` rounded bottom sheet (or inline follow-up card inside the Market/Wallet receipt view) — completely non-blocking and never switches automatically without invite auth:
     - Compact `48×48px` `welcome_village.png` icon.
     - Headline: **`Switch to Kilifi Circular Economy?`** (`17px`, `w800`).
     - Body copy: *"You paid a merchant in Kilifi Circular Economy. Switch to this community?"*
     - Reassurance note: *"Your chats, posts, and wallet history always stay safely on your phone."* (`12px`, `#5D4B43`).
     - Side-by-side pill actions (`minHeight: 46px`):
       - Left (Outlined): **`Keep Kimbo`** (`Key('organic_switch_keep_btn')`, dynamically uses active community short name).
       - Right (Filled Espresso): **`Switch with Invite Code`** (`Key('organic_switch_open_btn')`) → closes modal and opens `CommunityRelaysPage` scrolled directly to `Switch Community` with the target community pre-hinted.
4. **Card 3 — `Relays & Sync` (`Key('relays_sync_section')`, `#FFFFFF` BorderlessCard):**
   - Header with `44×44px` `assets/stickers/nostr_relay_sync.png` + **`Relays & Sync`**.
   - Friendly 2-sentence explanation: *"Your **Community Server (Private)** keeps local Townsquare posts and Market updates private to members of your community. **Public Nostr Relays (International)** connect you to the wider global Bitcoin community only when you open the International tab."*
   - **Community Server (Private) Row (`Key('locked_community_relay_card')`):** Soft `#F7F1E8` inner card, green lock icon (`#0F9F8F`), title **`Community Server (Private)`**, pill **`Members Only`**, LTR monospace URL.
   - **Public Nostr Relays (International) List:** Editable list of `wss://` relays with accessible `44×44px` delete button + input (`Key('public_relay_url_input')`) + **`Add`** button (`Key('add_public_relay_btn')`). Security guard remains fail-closed (`wss://` only; blocks adding private community server into public relays with plain-English message: *"Your private community server stays separate from international public relays to protect local posts."*).

---

## 5. Rounded-Corner Modal Clipping Rule (`Screenshot #5` Fix — `MODAL-CLIP-01`)

### Root Cause Observed in Current Flutter Code
Every `showModalBottomSheet` call across `app_shell.dart` and `lib/presentation/screens/*.dart` currently omits `clipBehavior: Clip.antiAlias` AND places its drag handle + title inside `SingleChildScrollView`. As a result, scrolling cards or colored banners paint flat square top edges directly across the `28px` rounded corners.

### Mandatory Implementation Standard (`showRoundedCommunitySheet`)
Introduce a single shared helper in `lib/presentation/widgets/rounded_modal_sheet.dart` used by **100%** of remaining modal bottom sheets:

1. **Modal Route Clipping (Non-Negotiable):**
   ```dart
   showModalBottomSheet<T>(
     context: context,
     isScrollControlled: true,
     useSafeArea: true,
     clipBehavior: Clip.antiAlias, // REQUIRED — fixes Screenshot #5!
     backgroundColor: backgroundColor, // default: surfaceCardWhite
     shape: const RoundedRectangleBorder(
       borderRadius: BorderRadius.vertical(
         top: Radius.circular(BitcoinBabiesTokens.sheetTopRadius), // 28.0
       ),
     ),
     builder: (BuildContext ctx) => ClipRRect(
       borderRadius: const BorderRadius.vertical(
         top: Radius.circular(BitcoinBabiesTokens.sheetTopRadius),
       ),
       child: child,
     ),
   );
   ```
2. **Pinned Non-Scrolling Header Layout:**
   - Every scrollable modal MUST separate its top chrome from its scroll body:
     - **Pinned Top Region (never scrolls):** Centered `40×4px` `#E2D2BE` drag handle (`top: 12px`, `bottom: 10px`) + Title/Close row (`minHeight: 44px`) + `1px` `#EBE1D5` hairline divider.
     - **Scrollable Body Region:** `Flexible(child: SingleChildScrollView(padding: EdgeInsets.fromLTRB(16, 12, 16, viewInsets.bottom + 24), ...))`.
   - Scrolling cards slide cleanly **underneath** the pinned header and NEVER touch or flatten the `28px` curved corners!

### Sheet-by-Sheet Migration Audit
| Surface | New Presentation | Clip & Pinned Header Status |
| :--- | :--- | :--- |
| `EditProfilePage` (was `ProfilesSettingsSheet`) | Full-screen `Scaffold` page | Full-screen `28px` Warm Paper sheet under Espresso bar |
| `CommunityRelaysPage` (was `CommunitiesRelaysSheet`) | Full-screen `Scaffold` page | Full-screen `28px` Warm Paper sheet under Espresso bar |
| `BitcoinAmountSheet` (replaces Send/Receive/POS input) | `showRoundedCommunitySheet` | `clipBehavior: Clip.antiAlias` + pinned handle/mode pill |
| `OrganicCommunitySwitchSheet` *(new)* | `showRoundedCommunitySheet` | `clipBehavior: Clip.antiAlias` + pinned handle |
| `ShopManagementPage` / Staff sheet | Full-screen `Scaffold` or `showRoundedCommunitySheet` | Full-screen recommended; if modal, pinned header + antiAlias |
| `PublicProfileSheet` | `showRoundedCommunitySheet` | `clipBehavior: Clip.antiAlias` + `ClipRRect(28)` around cover banner |
| `WalletContactsSheet` | `showRoundedCommunitySheet` | `clipBehavior: Clip.antiAlias` + pinned header above list |
| `PrivateDmsSheet` | `showRoundedCommunitySheet` | `clipBehavior: Clip.antiAlias` + pinned header + pinned compose bar |
| `SovereignBackupSheet` | `showRoundedCommunitySheet` | `clipBehavior: Clip.antiAlias` + pinned step header |
| `TownsquareComposeSheet` & `MarketAddProductSheet` | `showRoundedCommunitySheet` | `clipBehavior: Clip.antiAlias` + pinned header |
| `ReportContentSheet` & `ClassroomLessonSheet` | `showRoundedCommunitySheet` | `clipBehavior: Clip.antiAlias` + pinned header |

---

## 6. Universal `BitcoinAmountSheet` (1 Shared Payment & Till Component)

**Target Files:** New `lib/presentation/widgets/bitcoin_amount_sheet.dart`; wired into `app_shell.dart`, `market_tab.dart`, `townsquare_tab.dart`, `public_profile_sheet.dart`, `wallet_contacts_sheet.dart`, `wallet_tab.dart`, and `home_tab.dart`.

### Single Shared Component Across All 5 Modes

| Mode (`BitcoinAmountMode`) | Entrypoints | Top Context Pill | Primary CTA Label | Post-Submit Transition |
| :--- | :--- | :--- | :--- | :--- |
| `send` | Home `Send`, Wallet `Send` | `↑ Send Bitcoin` (`#F7F1E8`) | `Pay 350 KES` | Inline green `✓ Paid!` receipt (+ Organic Switch if cross-community) |
| `receive` | Home `Receive`, Wallet `Receive`, Wallet `QR` | `↓ Receive Bitcoin` (`#F7F1E8`) + `[Lightning \| On-Chain]` toggle | `Create Request` | Inline high-contrast `#FFFFFF` Lightning QR + copyable invoice |
| `marketPay` | Market Product `Pay`, Townsquare `Claim Deal` | `🏪 Pay Mama Grace · Fresh Tomatoes` (`#F7F1E8`) | `Pay 350 KES` | **Stays on Market/Townsquare!** Inline green `✓ Paid!` confirmation |
| `profileZap` | Public Profile `Zap / Pay`, Contacts `Pay` | `⚡ Pay Amina O.` (`#F7F1E8`) | `Pay 150 KES` | Stays on current tab! Inline green `✓ Paid!` confirmation |
| `shopPos` | Home `My Shop · Open Till`, Wallet `Shop POS` | `🏪 Charge Customer · Mama Grace` (`#F9C53D` Sun-Gold) | `Charge 350 KES` | Inline POS QR + updates `CustomerPosDisplayScreen` + 1-tap Preview |

### Visual Wireframe (Built-In 3×4 Keypad — Zero Jumping OS Keyboard)

```text
╭───────────────────────────────────────────────────────────╮  <- 28px Clip.antiAlias sheet
│                       ─────────                           │  <- Pinned drag handle
│  [ 🏪 Pay Mama Grace · Fresh Tomatoes ]             [ × ] │  <- Pinned mode/recipient pill
├───────────────────────────────────────────────────────────┤
│                                                           │
│                       350 KES                             │  <- Giant 38px w800 tabular LTR
│                  [ ≈ 3,500 sats ]  ( ⇅ )                  │  <- Live conversion + swap button
│                                                           │
│          (Optional: To: recipient / + Add note)           │  <- Collapsed by default
│                                                           │
│       ┌───────────┐  ┌───────────┐  ┌───────────┐         │  <- Built-in 3x4 keypad
│       │     1     │  │     2     │  │     3     │         │     Each key >= 52px tall
│       └───────────┘  └───────────┘  └───────────┘         │     (>= 48px WCAG target!)
│       ┌───────────┐  ┌───────────┐  ┌───────────┐         │     #F7F1E8 fill, 16px radius
│       │     4     │  │     5     │  │     6     │         │     ZERO OS keyboard jump!
│       └───────────┘  └───────────┘  └───────────┘         │
│       ┌───────────┐  ┌───────────┐  ┌───────────┐         │
│       │     7     │  │     8     │  │     9     │         │
│       └───────────┘  └───────────┘  └───────────┘         │
│       ┌───────────┐  ┌───────────┐  ┌───────────┐         │
│       │     .     │  │     0     │  │     ⌫     │         │
│       └───────────┘  └───────────┘  └───────────┘         │
│                                                           │
│  ┌─────────────────────────────────────────────────────┐  │  <- 52px full-width Stadium CTA
│  │                    Pay 350 KES                      │  │     #F7931A bg / #1E1512 ink
│  └─────────────────────────────────────────────────────┘  │
╰───────────────────────────────────────────────────────────╯
```

### Ergonomics, Math & Edge-Case Rules
1. **Local Currency Default + Instant `⇅` Swap:**
   - Opens with **Local Currency** (e.g., `KES` from `snapshot.fiatCurrency`) as primary input whenever `snapshot.rateFreshness != RateFreshnessBand.suppressedSatsOnly24h`.
   - Tapping the circular **`⇅`** (`Key('amount_sheet_unit_swap_btn')`, `44×44px` hit target, `Icons.swap_vert`) smoothly flips primary ↔ secondary (`KES` ↔ `sats`) using deterministic integer fixed-point conversion (`satsPerFiatMajorX100`) with zero float drift.
   - **Rate Freshness Guardrails (Preserved):**
     - `staleAmberWarn` (>60m): Shows quiet amber pill `"Exchange rate is over 1 hour old"` below conversion; swap still allowed.
     - `suppressedSatsOnly24h` (>24h): Locks primary input strictly to **`sats`**, hides fiat conversion, disables `⇅` swap button, and shows amber pill `"Sats-only safety mode (rate > 24h old)"`.
2. **Keypad Rules (`Key('keypad_0')`..`Key('keypad_9')`, `Key('keypad_dot')`, `Key('keypad_backspace')`):**
   - Hit targets: `minHeight: 52px` (on `320×640` compact height `< 660px`, scales smoothly to `48px` — **never below `48px`**!).
   - Max digits cap: 8 digits in `sats` / 7 digits + optional `.XX` in local currency so amount display never overflows `320px`.
   - In `sats` primary mode (whole numbers only), `.` key stays visually in place at `opacity: 0.32` (non-tappable) so the 3×4 muscle-memory grid never shifts.
   - Long-pressing `⌫` clears the amount to `0`.
   - Physical/external keyboard parity (Desktop & Web): bind `Focus` + `KeyEvent` handler mapping `0–9`, `.`, `Backspace`, `Enter` to the keypad so keyboard-only users achieve 100% WCAG parity without opening a software IME!
3. **Optional Recipient / Note Collapse:**
   - In `send`: compact recipient selector pill above keypad (`To: Choose contact or paste address` or prefilled contact name). Tapping opens an inline text input + horizontal quick-contact pills (so OS keyboard only opens when typing an address!).
   - In `receive` & `shopPos`: compact `+ Add note` chip above keypad; tapping reveals a single-line optional memo field.
   - In `marketPay` & `profileZap`: recipient is pre-bound in the top pill (if merchant `payoutTargetChangedRecently == true`, displays the warm amber 72-hour verification notice right above the amount!).
4. **Market Pay Stays on Market (Inline Green `✓ Paid!` State):**
   - `MarketTabBody.onPayProduct` and `TownsquareTabBody.onClaimDeal` and `PublicProfileSheet.onPayProfile` **MUST NOT** call `setState(() => _activeTab = AppTab.wallet)`!
   - Upon tapping `Pay 350 KES`, execute `facade.executeSendPayment(...)` and transition **inside** `BitcoinAmountSheet` to the Inline Receipt View (`Key('amount_sheet_paid_view')`):
     - `64×64px` `#15803D` circle with white `Icons.check` (`36px`).
     - **`Paid!`** (`24px`, `w800`, `#15803D`).
     - Amount summary: **`350 KES`** (`18px`, `w800`, `#1E1512`) · **`3,500 sats`** (`13.5px`, `w700`, `#5D4B43`).
     - Recipient line: `Paid to Mama Grace · Fresh Tomatoes`.
     - If recipient's community differs from active community → embed the **Organic Switch** prompt card (`[Keep Kimbo]` / `[Switch with Invite Code]`) directly below the receipt!
     - Full-width Espresso **`Done`** pill dismissing back to Market at the exact prior scroll offset.
5. **Receive Mode Toggle (`Lightning` | `On-Chain Bitcoin`):**
   - Inside `BitcoinAmountSheet(mode: receive)`, show a crisp 2-pill toggle right below the pinned header:
     - **`Lightning (Instant)`** (default): shows the universal keypad + **`Create Request`** CTA → transitions inline to high-contrast `#FFFFFF` QR + copyable invoice.
     - **`On-Chain Bitcoin`**: swaps keypad cleanly for the relocated **Bitcoin Address (On-Chain)** view (see §8).
6. **Wallet Locked Guardrail (Friendly Backup Gate):**
   - If `!snapshot.isWalletUnlocked`, opening `BitcoinAmountSheet` in any payment mode renders a calm Sun-Gold card inside the sheet: `sovereign_key_door.png` (`56×56px`), *"Back up your wallet first"*, *"Write down your 12 recovery words and pass the quick 3-word check to send and receive Bitcoin."*, and primary CTA **`Start Backup Quiz`** (opening `SovereignBackupSheet`). Preserves Decision A2 security gate 100% with zero raw error-code dumps!

---

## 7. Shop POS Location & Countertop 2nd-Screen (`CustomerPosDisplayScreen`)

**Target Files:** `lib/presentation/tabs/settings_tab.dart`, `lib/presentation/tabs/wallet_tab.dart`, `lib/presentation/tabs/home_tab.dart`, `lib/presentation/screens/shop_management_page.dart` *(new, replaces POS till inside Settings)*, `lib/presentation/screens/customer_pos_display_screen.dart` *(new)*

### Strict Separation of Shop Surfaces

| Location | Who Sees It | Exact Contents | Explicitly Forbidden |
| :--- | :--- | :--- | :--- |
| **Settings → My Shop** | Merchant owners (`isMerchantOrStaff`) | 1. **Shop Profile** (jumps to `EditProfilePage(initialShopTab: true)`)<br>2. **Cashier Staff** (issue 5-min receive-only pairing code, pair staff, view/revoke cashiers)<br>3. **Customer Display Setup** (copyable read-only `?pos_display=<token>` link, rotate link, 1-tap `Preview Customer Screen`) | **ZERO POS charge keypad / invoice generator inside Settings!** |
| **Wallet Tab → `Shop POS`** | Merchants & paired cashiers (`isMerchantOrStaff`) | Crisp Sun-Gold **`Shop POS`** pill button (`Key('wallet_open_pos_btn')`, `Icons.point_of_sale_outlined`) placed right alongside **`Contacts`** in the Wallet quick-actions row (guarantees zero `320px` header overflow!). Opens `BitcoinAmountSheet(mode: shopPos)`. | No staff revocation or shop profile editing inside the till keypad |
| **Home Tab → `My Shop · Open Till`** | Merchants & paired cashiers | Existing Sun-Gold Bento tile (`Key('home_open_till_btn')`) opens the **exact same** `BitcoinAmountSheet(mode: shopPos)`! | — |

### Shop POS 2nd-Screen Integration Bar (Inside `BitcoinAmountSheet(mode: shopPos)`)
Right below the primary CTA (or inside the active POS invoice QR state), include a compact soft-paper **Countertop Display** strip:
- Left: `Icons.tv_outlined` + **`Customer Display`** + subtle caption *"Read-only link · No balance or keys"*.
- Right action buttons (`Wrap` / compact row):
  - **`Copy Link`** (`Key('pos_copy_display_link_btn')`): copies read-only URL (`https://<app-origin>/?pos_display=<opaque_readonly_token>`) and shows `"Link Copied"`.
  - **`Preview Customer Screen`** (`Key('pos_preview_customer_screen_btn')`): pushes full-screen `CustomerPosDisplayScreen` immediately on the same phone so Ramon can test the full Idle → Invoice → Paid 2nd-screen loop in 1 tap!

### `CustomerPosDisplayScreen` — Full-Screen Countertop 2nd-Screen Blueprint
Mountable **both** via 1-tap `"Preview Customer Screen"` AND directly as a standalone web/tablet view when opened at `/?pos_display=<token>`!

```text
  STATE 1: IDLE (READY)          STATE 2: ACTIVE INVOICE         STATE 3: PAID (5s AUTO-RESET)
┌───────────────────────┐      ┌───────────────────────┐      ┌───────────────────────┐
│ #1E1512 Deep Espresso │      │ #1E1512 Deep Espresso │      │ #15803D Vibrant Green │
│                  [☀]  │      │                       │      │                       │
│                       │      │       350 KES         │      │                       │
│        ╭─────╮        │      │      3,500 sats       │      │        ╭─────╮        │
│        │  MG │        │      │    Fresh Tomatoes     │      │        │  ✓  │        │
│        ╰─────╯        │      │  ┌─────────────────┐  │      │        ╰─────╯        │
│      Mama Grace       │      │  │   #FFFFFF Card  │  │      │   Payment Received!   │
│     Fresh Produce     │      │  │   ┌─────────┐   │  │      │                       │
│      Kimbo, Ruiru     │      │  │   │  QR 240 │   │  │      │        350 KES        │
│                       │      │  │   └─────────┘   │  │      │      3,500 sats       │
│  ( ● Ready for        │      │  └─────────────────┘  │      │                       │
│    Bitcoin payment )  │      │  Scan with any        │      │  Thank you for        │
│                       │      │  Bitcoin wallet       │      │  supporting Mama      │
│  [Preview controls]   │      │  Expires in 04:52     │      │  Grace!               │
└───────────────────────┘      └───────────────────────┘      │  Returning in 5s…     │
                                                              └───────────────────────┘
```

#### Exact Visual & Behavioral Specs for All 3 States
1. **State 1 — Idle (`Key('customer_pos_idle')`):**
   - Full-bleed **Deep Espresso (`#1E1512`)** canvas by default (with subtle top-right daylight contrast toggle icon switching to **Warm Paper `#F7F1E8`** for bright outdoor market stalls!).
   - Centered shop avatar (`88×88px`, `3px` `#F9C53D` Sun-Gold ring), bold shop name (`26px`, `w800`), neighborhood (`Kimbo, Ruiru`, `14px`), and warm pill badge with Bitcoin-Orange indicator dot: **`Ready for Bitcoin payment`**.
   - Zero wallet balance, zero transaction history, zero navigation dock, zero settings menu.
2. **State 2 — Active Invoice (`Key('customer_pos_invoice')`):**
   - Full-bleed Deep Espresso (`#1E1512`) canvas maximizing visual focus on price + QR.
   - **Giant Price Header (LTR isolated, `tabularFigures`):**
     - Primary fiat: **`350 KES`** (`42px`, `w800`, `#FFFFFF`) — or `3,500 sats` if Sats-Only 24h mode active.
     - Secondary sats: **`3,500 sats`** (`18px`, `w700`, `#F9C53D`).
     - Optional item description (`14px`, `#CBBBAE`, max 1 line).
   - **Massive High-Contrast QR Card (`Key('customer_pos_qr_card')`):**
     - Pure **`#FFFFFF`** (`qrQuietZoneBackground`) card, `28px` radius, `24px` quiet-zone padding, dark `#1E1512` (`qrQuietZoneModules`) QR code sized `min(viewportWidth * 0.68, 280px)` (minimum `220px` on `320px` phones).
   - **Customer Guidance Footer:**
     - `Icons.qr_code_scanner_outlined` + **`Scan with any Bitcoin wallet`** (`16px`, `w800`, `#FFFFFF`).
     - Tabular countdown (`Expires in 04:52`, `13px`, `#CBBBAE`).
     - In cashier/preview mode: subtle outlined pill **`Cancel`** (and in demo/preview mode, a compact **`Simulate Payment Received`** test button `Key('customer_pos_simulate_paid_btn')` so Ramon can immediately trigger and inspect the green Paid screen!).
3. **State 3 — Paid Celebration (`Key('customer_pos_paid')`):**
   - Instant full-screen **vibrant green (`#15803D`)** backdrop (`statusPaidCelebration`).
   - Centered crisp **white checkmark circle** (`96×96px`, pure `#FFFFFF` fill, `Icons.check`, `54px`, `#15803D`; gentle `260ms` ease-out scale when animations enabled, instant when `disableAnimations` is true).
   - Headline: **`Payment Received!`** (`30px`, `w800`, `#FFFFFF`).
   - Amount confirmation (LTR isolated, `tabularFigures`): **`350 KES`** (`24px`, `w800`, `#FFFFFF`) + **`3,500 sats`** (`16px`, `w700`, `#DCFCE7`).
   - Friendly thank-you line: *"Thank you for supporting Mama Grace!"* (`14px`, `#FFFFFF`).
   - **Auto-Reset Timer (5 Seconds):** Displays quiet footer `"Ready for next customer in 5s…"` (counting down `5..1`) and automatically returns to **State 1 (Idle)** after **5 seconds**. Timer MUST be cancelled cleanly in `dispose()`.
4. **Standalone Security Isolation (`?pos_display=<token>`):**
   - Read-only session token scopes access **strictly** to `{ shopName, shopAvatar, activeInvoice, paymentStatus }`.
   - Zero wallet keys, zero balance, zero transaction list, zero back-navigation into owner shell when launched standalone. Only shows a small `"← Exit Preview"` pill when pushed from inside the merchant's own app.

---

## 8. Decluttered Wallet & Complete Plain-Language Copy Replacement Table

### Decluttered `WalletTabBody` (`lib/presentation/tabs/wallet_tab.dart`)
1. **DELETE** the raw `"Chunked L1 Address Preview (LTR Isolated)"` card from `WalletTabBody` completely!
2. **Wallet Header (`_buildWalletHeaderContent`):**
   - Replace badge **`Spark · Self-Custody`** → **`Self-Custody Bitcoin`** (`Icons.verified_user_outlined`, `#F7931A`).
   - Keep Sats + KES balance + eye toggle + `Send` / `Receive` / `QR` pills cleanly spaced.
3. **Wallet Body Quick Row (Zero Clutter, `320px`-Safe):**
   - Row 1: Compact **Lightning Address card** (`Key('wallet_lud16_card')`, `grace@kijiji.app` + status `"Ready to receive"` or `"Complete backup to activate"` — tapping opens `EditProfilePage` scrolled to Lightning Address).
   - Row 2 (Horizontal equal-width pair):
     - **`Contacts`** (`#FFFFFF` BorderlessCard, `Icons.contacts_outlined`, `Key('wallet_open_contacts_btn')`)
     - **`Shop POS`** *(shown when `snapshot.isMerchantOrStaff`)* (`#F9C53D` Sun-Gold BorderlessCard, `Icons.point_of_sale_outlined`, `Key('wallet_open_pos_btn')` → opens `BitcoinAmountSheet(mode: shopPos)`)
4. **Relocated On-Chain Address (`Receive` → `On-Chain Bitcoin`):**
   - Lives cleanly inside `BitcoinAmountSheet(mode: receive)` under the **`On-Chain Bitcoin`** tab:
     - Title: **`Bitcoin Address (On-Chain)`**
     - Pure `#FFFFFF` QR card (`qrQuietZoneBackground`)
     - LTR-isolated address formatted in 4-character safety chunks (`Key('chunked_l1_address_ltr')` preserved for QA & security regression verification!)
     - Plain helper: *"Grouped in 4-character blocks so you can double-check easily."*
     - Full-width **`Copy Bitcoin Address`** button.
5. **Recent Activity List:**
   - Clean card list with plain-English status badges (`Paid` / `Received`, `Checking payment…`, `Not completed`) and `wallet_empty.png` sticker when empty.

### Mandatory Forbidden-Jargon → Plain Human Copy Replacement Table

> **Rule (`COPY-PLAIN-01`):** None of the forbidden internal terms in Column 1 may appear in **any user-facing Flutter `Text` widget, hint, label, tooltip, badge, or snackbar**. Keep exact technical names strictly in Dart/Rust symbols, code comments, audit logs, and monospace `trace_id:` diagnostics.

| Forbidden User-Facing Jargon | Current File(s) Observed | Required Plain-Human Replacement |
| :--- | :--- | :--- |
| `Spark` / `Spark · Self-Custody` / `Spark Wallet` / `Spark sats` / `Spark POS` / `Receive Spark Sats` / `Send Spark Sats` / `Generate Spark Invoice` / `Active · Spark bound` / `via Spark` | `app_shell.dart`, `wallet_tab.dart`, `settings_tab.dart`, `market_tab.dart`, `merchant_pos_sheet.dart`, `sovereign_backup_sheet.dart`, `wallet_contacts_sheet.dart`, `notifications_screen.dart`, `profiles_settings_sheet.dart`, `app_runtime_facade.dart` | `Self-Custody Bitcoin` / `your Bitcoin wallet` / `Bitcoin` / `instant Bitcoin` / `Shop POS` / `Receive Bitcoin` / `Send Bitcoin` / `Create Request` / `Ready to receive` |
| `BYO` / `Set BYO` / `Optional Custom BYO lud16` / `Active · Custom BYO Address` / `Shop BYO Lightning Address` | `profiles_settings_sheet.dart`, `app_runtime_facade.dart` | `Already have your own Lightning Address?` / `Use My Own Address` / `Your Lightning Address` / `Ready to receive` / `Your shop's Lightning Address updated.` |
| `Chunked L1 Address Preview (LTR Isolated)` | `wallet_tab.dart` | *(Removed from Wallet body)* → Inside Receive → On-Chain: `Bitcoin Address (On-Chain)` |
| `Decision A2` / `Decision A2 Self-Custody · Zero Cloud Copies` / `Blocked Receive & Send (WALLET_BACKUP_REQUIRED)` | `sovereign_backup_sheet.dart`, `wallet_tab.dart`, `app_shell.dart` | `Self-Custody Backup · Stored only on your phone` / `Back up your 12 recovery words to unlock sending and receiving.` |
| `Decision A1` / `Staff · Decision A1` / `POS Till & Decision A1 Staff Delegation` / `Decision A1 Receive-Only Cashiers` | `settings_tab.dart`, `merchant_pos_sheet.dart`, `app_runtime_facade.dart` | `Cashier Staff` / `Shop Profile, Cashiers & Customer Display` / `Receive-Only Cashiers` |
| `NIP-42` / `NIP-42 invite auth` / `NIP-42 + NIP-70` / `via NIP-42 invite` | `communities_relays_sheet.dart`, `app_runtime_facade.dart` | `Invite-only access` / `Members Only` / `Joined [Community Name].` |
| `NIP-70` / `NIP-70 Scope Firewall` / `NIP-70 Relay Firewall` / `NIP-42 + NIP-70 Locked` | `settings_tab.dart`, `communities_relays_sheet.dart`, `app_runtime_facade.dart` | `Community Privacy Protection` / `Members Only · Locked` / `Local posts stay private to your community.` |
| `7-field non-PII` / `CLOSED COMMUNITY PREVIEW (7 NON-PII FIELDS)` | `communities_relays_sheet.dart` | `Community Preview` / `Only basic public info is shown before you switch.` |
| `LUD-16` / `lud16` / `Wallet-Linked Lightning Address (lud16)` / `Lightning Address (lud16)` | `profiles_settings_sheet.dart`, `settings_tab.dart`, `wallet_contacts_sheet.dart` | `Lightning Address` |
| `kind: 0` / `Personal Identity · kind: 0` / `published (kind: 0)` | `profiles_settings_sheet.dart`, `app_runtime_facade.dart` | `Personal Profile` / `Personal profile saved.` / `Shop profile saved.` |
| `kind 30023` / `OFFLINE NOSTR · KIND 30023` / `Nostr kind 30023` | `classroom_tab.dart`, `classroom_lesson_sheet.dart` | `Offline Lesson` / `Offline Community Lesson` |
| `NIP-17 Gift-Wrapped · E2EE · NIP-04 Blocked` / `Private NIP-17 chats` / `Write an encrypted NIP-17 message…` | `townsquare_tab.dart`, `private_dms_sheet.dart`, `community_models.dart` | `Private · End-to-End Encrypted` / `Private chats with neighbors stay encrypted on your device.` / `Write a private message…` |
| `NIP-49` / `Backup & NIP-49 Card` / `Optional · Encrypted Nostr Backup Card (NIP-49)` / `Copy ncryptsec` | `settings_tab.dart`, `sovereign_backup_sheet.dart`, `app_runtime_facade.dart` | `Backup & Recovery Card` / `Optional · Encrypted Recovery Card` / `Copy Recovery Code` |
| `NIP-56 / NIP-59` / `Double-ephemeral Gift-Wrap to Stewards · Your npub is never exposed` | `report_content_sheet.dart` | `Anonymous Steward Alert` / `Sent confidentially to community stewards — your identity is never shared.` |
| `EXIF-Stripped Media` | `profiles_settings_sheet.dart` | `Private by default — photo location metadata is automatically removed.` |
| `Zero-GPS` / `Neighborhood Label (Zero-GPS)` / `Bio / About (Zero-GPS, plain text)` | `profiles_settings_sheet.dart`, `settings_tab.dart` | `Neighborhood` (hint: `e.g. Kimbo Main Market — never GPS`) / `Bio` / `City-level weather · Your location is never tracked` |
| `Mockup fallback · kijiji.app` | `community_models.dart` (`displayDomainLabel`) | `Demo domain` chip alongside address (plain `kilifi.circular.example` when live) |
| `72h Anti-Swap Guard` | `profiles_settings_sheet.dart`, `public_profile_sheet.dart` | `72-Hour Safety Notice` (*"Shop payout address changed recently — customers see a safety notice for 72 hours."*) |
| `Zero-Content Blind Push` | `notifications_screen.dart` | `Private notifications · No message text leaves your community` |
| `(DAG-02)` / `(R1.1 Sandbox)` / `(CLASSROOM_DRIP_LOCKED)` | `workshop_placeholder.dart`, `master_chrome.dart`, `classroom_lesson_sheet.dart` | `Community Tools · Preview` / `Unlocks in Week 2 — finish your active lessons first.` |
| `NIP-46 QR` / `NIP-07` *(Web Onboarding Gate)* | `app_shell.dart` | `Pair Mobile App (QR Code)` / `Connect Browser Signer Extension` |

---

## 9. Observable Six-State Contract, WCAG Accessibility & Safety Matrix

Per `docs/design/DESIGN_AND_SAFETY_PRINCIPLES.md`, every redesigned surface defines all observable interaction states for `architect`, `security-auditor`, and `qa-strategist`:

### A. Observable 6-State Interaction Matrix (+ Payment `pending-verification`)

| Surface | `default` | `loading` | `empty` | `error` | `permission-denied` | `rate-limited` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Header Weather Slot** | `#F7931A` vector icon (5 conditions); tap reveals `23°C` for 5s | Static muted icon placeholder (no layout shift) | Falls back to `RainCloudIcon` + `--°C` on tap | Reverts silently to last cached city weather | N/A (public city-level broadcast) | Respects relay cache TTL; no manual hammer |
| **`EditProfilePage`** | Populated Personal/Shop cards + Cover/Photo + Lightning Address | Disabled `Save` pill with compact spinner | Monogram avatar + warm default cover gradient + `"Not set yet"` address | Inline `#FDECEC` banner with plain message + LTR monospace `trace_id:` + Retry | Shop tab/PIN changes denied cleanly on Web or non-owner (*"Only the shop owner on their phone can change this."*) | Plain cooldown banner; form draft preserved |
| **`CommunityRelaysPage`** | 1 Active Community card + Switch Community card + Relays & Sync card | Disabled `Preview`/`Switch` buttons with inline progress | Empty public relays list shows friendly `"Add a public relay to browse International"` | Inline danger banner with plain message (`wss://` required / invalid invite) + `trace_id:` | Blocked private-relay-in-public-list shows clear privacy explanation | Cooldown banner preserving typed invite code |
| **`BitcoinAmountSheet`** | Giant local-currency amount + sats conversion + `⇅` swap + 3×4 keypad + CTA | Primary CTA disabled with spinner; keypad locked during submit | `0 KES` / `0 sats` keeps primary CTA disabled cleanly | Inline error banner (e.g. insufficient balance / invalid address) + `trace_id:` without clearing entered amount | Wallet locked (`lockedUnbacked`) shows friendly Sun-Gold Backup Quiz card inside sheet; Web spend/POS shows phone-custody notice | Cooldown banner; **plus `pending-verification`:** amber card *"Checking payment — do not pay again until confirmed"* |
| **`CustomerPosDisplayScreen`** | Idle shop welcome → Active Invoice QR → 5s Green `Payment Received!` | Subtle centered spinner on initial `?pos_display=` token bind | Idle welcome screen (*"Ready for Bitcoin payment"*) | *"Connection paused — reconnecting to till…"* (never shows stack trace or owner data) | Invalid/expired `?pos_display=` token shows *"Display link expired — ask the shop owner for a new link"* (zero data leak) | Throttled polling backs off gracefully |
| **Wallet Tab Body** | Lightning Address row + Contacts/Shop POS row + Activity list | Centered `#F7931A` spinner on Warm Paper canvas | `wallet_empty.png` sticker + plain Bitcoin CTA | `nostr_relay_sync.png` sticker + Retry + `trace_id:` | Friendly Sun-Gold backup card if wallet locked | Plain cooldown banner |

### B. WCAG 2.1 AA, Narrow-Phone (`320×640`) & RTL Checklist
- **Hit Targets:** Header weather & bell `>= 44×36px` (`44×44px` on buttons); numeric keypad buttons `>= 48px` tall (`52px` default); all modal close buttons `44×44px`.
- **Keyboard & Focus Order:**
  - Full-screen `EditProfilePage` & `CommunityRelaysPage` restore focus to their triggering `Settings` tile on pop.
  - `BitcoinAmountSheet` traps focus while open, supports hardware keyboard digits (`0–9`, `.`, `Backspace`, `Enter`, `Escape`), and restores focus to the triggering `Pay`/`Send`/`Receive`/`Open Till` button on dismiss.
- **LTR BiDi Isolation (`SEC-EXP-05` / Urdu `ur` RTL):** Mandatory `Directionality(textDirection: TextDirection.ltr)` wrapping temperature (`23°C`), currency/sats amounts (`350 KES`, `3,500 sats`), Lightning addresses (`grace@kijiji.app`), chunked on-chain Bitcoin addresses, relay URLs (`wss://...`), and `trace_id:` diagnostics.
- **Non-Color Signaling:** Every status state pairs color with an icon + plain-English label (e.g. green check + `"Ready to receive"`, amber lock + `"Complete backup to activate"`, vibrant green + giant white checkmark + `"Payment Received!"`).
- **Reduced Motion (`MediaQuery.disableAnimations`):** Weather 5s swap, modal transitions, and Customer POS green Paid celebration gracefully fall back to instant opacity/state switches (`Duration.zero`) while keeping the 5-second auto-return timers intact.

### C. Preserved Trust & Safety Controls (Zero Weakening)
- **Zero-GPS (`SEC-P1-002`):** Weather icon + temperature remain strictly city-level from Community Server; Neighborhood input retains Zero-GPS validation + friendly reminder (`"never GPS"`).
- **Backup Before Funds (Decision A2):** Sending, receiving, Market Pay, and POS invoice creation remain strictly gated behind the 12-word backup & 3-word quiz.
- **Shop Owner Isolation & 72h Notice:** Shop profile editing, payout address updates (PIN + 72h customer notice), and cashier revocation remain strictly owner-only.
- **Web Session Lock & Wipe (`OQ-EXP-04`):** Relocated intact to Settings Security card when `isWebSurface == true`.
- **Countertop Display Isolation:** `?pos_display=<token>` is strictly read-only — zero keys, zero balance, zero history, zero owner navigation.
- **Private vs. Public Relay Firewall:** Private community server cannot be added to international public relays; only `wss://` allowed; invite codes required for switching communities (never silent auto-switch).
- **Confidential Reporting & EXIF Removal:** Reporter anonymity intact (`ReportContentSheet`); photo upload privacy notice prominent on `EditProfilePage`.

---

## 10. Widget Key Migration Reference (For `implementer` & `qa-strategist`)

| Widget Key | Status | Location & Purpose |
| :--- | :--- | :--- |
| `header_weather_icon`, `header_title`, `header_notifications_btn` | **Preserved** | Only 3 top-row elements in `EspressoMasterHeader` |
| `header_weather_btn`, `header_weather_temp_text` | **New** | Interactive 5s temperature reveal button & `23°C` readout |
| `language_switcher` | **Relocated** | Moved from `EspressoMasterHeader` → Settings Preferences Language section (still present on pre-auth Web Gate) |
| `lock_and_wipe_web_session` | **Relocated** | Moved from `EspressoMasterHeader` → Settings Browser Session Security card (`isWebSurface == true`) |
| `edit_profile_page`, `profile_change_cover_btn`, `profile_upload_photo_btn`, `profile_custom_address_toggle` | **New** | Full-screen `EditProfilePage` + Cover/Photo upload + collapsible external Lightning Address |
| `profile_avatar_*` *(4 sticker ChoiceChips)* | **Removed** | Deleted per anti-slop redesign (replaced by Cover + Avatar photo upload) |
| `community_relays_page`, `active_community_card`, `organic_switch_sheet`, `organic_switch_keep_btn`, `organic_switch_open_btn` | **New** | Full-screen `CommunityRelaysPage` (1 Active Community) + post-payment organic switch prompt |
| `bitcoin_amount_sheet`, `amount_sheet_unit_swap_btn`, `keypad_0`..`keypad_9`, `keypad_dot`, `keypad_backspace`, `amount_sheet_primary_cta`, `amount_sheet_paid_view` | **New** | Universal keypad bottom sheet & inline green `✓ Paid!` confirmation |
| `chunked_l1_address_ltr` | **Relocated** | Removed from `WalletTabBody` → lives inside `BitcoinAmountSheet(mode: receive)` → `On-Chain Bitcoin` tab |
| `wallet_open_pos_btn` | **New** | Sun-Gold `Shop POS` pill in `WalletTabBody` alongside `Contacts` (merchants/staff) |
| `pos_copy_display_link_btn`, `pos_preview_customer_screen_btn`, `customer_pos_idle`, `customer_pos_invoice`, `customer_pos_qr_card`, `customer_pos_paid`, `customer_pos_simulate_paid_btn` | **New** | Countertop 2nd-screen Display link & full-screen `CustomerPosDisplayScreen` states |
