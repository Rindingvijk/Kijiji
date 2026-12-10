# Bitcoin Babies · Kimbo, Ruiru — Official Design System (`DESIGN.md` v2)

> **Status:** Master-Shell Design Standard (v2 — Strict Cross-Tab Uniformity)  
> **Community:** Bitcoin Babies · Kimbo, Ruiru (Multi-community capable via Nostr Relays)  
> **Core Principle:** Every screen shares **one exact App Shell** (Adaptive Espresso Header + Borderless Card Grammar + 7-Tab Outlined Cappuccino Dock). Zero per-screen style drift, zero black card outlines, zero emoji action bars, zero AI-slop.

---

## 1. Unified App Shell (Identical Across All 7 Tabs)

### A. Adaptive Deep Espresso Header (`#1E1512`)
Every single tab starts with the **exact same Deep Espresso (`#1E1512`) top header** curving seamlessly into the overlapping **Warm Paper (`#F7F1E8`)** body sheet (`rounded-t-[28px]`, `-mt-6`).
- **Fixed Top Row (100% identical pixel position on every tab):**
  - **Left:** Live community weather icon always colored **Bitcoin Orange (`#F7931A`)** (`rainy` / `sunny` / `thunderstorm`, 100% Zero-GPS via Community Relay per `SEC-P1-002`) + **Title**:
    - On **Home:** `Bitcoin Babies · Kimbo, Ruiru`
    - On **all other 6 tabs:** Tab title (`Market`, `Classroom`, `Townsquare`, `Workshop`, `Wallet`, `Settings`)
  - **Right:** Outlined white notification bell (`notifications`, `22px`) inside a `36×36px` touch target.
- **Adaptive Header Content (Height adapts to what the tab needs):**
  - **Home (Tall):** Sats/KES balance + eye toggle + `↑ Send` / `↓ Receive` pill buttons.
  - **Market (Medium):** Pill search bar + `Products` / `Merchants` segmented toggle.
  - **Classroom (Medium):** `Kimbo, Ruiru · Nostr Lessons` + horizontal `#F7931A` completion progress bar.
  - **Townsquare (Medium):** `Kimbo, Ruiru` ↔ `International` dual-scope switcher + DM pill button + horizontal feed filter chips (`All`, `Discounts`, `Photos`, `Events`).
  - **Workshop (Medium):** Community AI Helper prompt bar + quick-prompt pills.
  - **Wallet (Tall):** `Spark · Self-Custody` badge + Sats/KES balance + `↑ Send` / `↓ Receive` / `QR` scan buttons.
  - **Settings (Compact-Medium):** Member Nostr Profile strip (`avatar`, name, `npub1…`, `Kimbo, Ruiru` pill).

### B. Unified 7-Tab Floating Cappuccino Dock (`#E2D2BE`)
- **Container:** Detached rounded pill capsule (`h-16`, `rounded-full`, `bg-[#E2D2BE]`), **ZERO black outline**, soft warm shadow (`0 8px 24px rgba(30,21,18,0.14)`), inset `12px` left/right and `18px` bottom (`366px` wide inside `390px` viewport).
- **Fixed 7-Tab Order & Outlined Icons (`Material Symbols Outlined`, `FILL 0`, `wght 450` — uniform open-line weight):**
  1. **Home** — `home`
  2. **Market** — `storefront`
  3. **Classroom** — `school`
  4. **Townsquare** — `campaign` *(open outlined megaphone — matches line openness of all sibling icons)*
  5. **Workshop** — `carpenter` / custom open 24px handsaw SVG *(open outlined hand saw with clear teeth & D-handle)*
  6. **Wallet** — `account_balance_wallet` *(sovereign non-custodial Spark wallet for **all** members)*
  7. **Settings** — `settings`
- **Strict Icon Color Invariant:**
  - **Inactive tabs:** `#261A16` outlined (`21px`).
  - **Active tab:** Circular `#F7931A` Bitcoin-Orange medallion (`48×48px`, rising `-16px` above the top rim with subtle drop shadow) containing a **`#1E1512` Deep Espresso OUTLINED (`FILL 0`) icon (`23px`)**. **NEVER white on orange, NEVER solid filled!**

### C. Consistent Creation FAB (`+`)
- On tabs where members publish (**Market** → Add Product, **Townsquare** → New Note/Event/Discount), show the exact same circular `#F7931A` Floating Action Button (`52×52px`, `#1E1512` outlined `add` icon, soft shadow, `bottom-[96px] right-4`, zero black border).

---

## 2. Borderless Surface & Card Grammar (Option A)

**ZERO hard black borders on any card, tile, or dock.** Hierarchy comes cleanly from surface contrast, consistent **`22px` corner radius**, generous spacing, and subtle warm elevation (`0 2px 10px rgba(30,21,18,0.05)`):

| Surface Token | Hex | Usage |
| :--- | :--- | :--- |
| `surfaceEspresso` | `#1E1512` | Adaptive top header stage, primary ink typography, active dark pills |
| `surfaceEspressoElevated` | `#33251F` | Secondary buttons & inputs inside Espresso headers |
| `surfacePaper` | `#F7F1E8` | Main app canvas (Warm Daylight Paper) |
| `surfaceCardWhite` | `#FFFFFF` | All standard rounded cards (Rate, Market products, Classroom tracks, Townsquare posts, Settings group card, Workshop tools) |
| `surfaceSunGold` | `#F9C53D` | Accent tiles (`My Shop · POS`, `Sovereign Backup Kit`, `BTCMap · Kimbo`) and small discount pills |
| `surfaceEditorialTint` | `#FDFBF7` | Subtle matte backgrounds behind editorial thumbnails & long-form excerpts |
| `surfaceCappuccino` | `#E2D2BE` | Floating 7-tab navigation capsule & inactive soft pills |
| `accentBitcoin` | `#F7931A` | Primary CTA, live weather icon, active dock medallion, Zap active highlight, progress fill |
| `statusPositive` | `#0F9F8F` | Positive deltas (`+2.4%`) & incoming sats on `#EEFBF9` soft tint |

---

## 3. Townsquare Multi-Kind Feed Standard

Townsquare uses the **exact same `rounded-[22px]` borderless `#FFFFFF` cards** as the rest of the app (never edge-to-edge divider lines, never giant boxy yellow ad blocks):
- **Every card has:** Circular profile photo (`38×38px`), author name, timestamp, and a small pill tag indicating the **Nostr event kind** when special:
  - **Normal Post (`kind 1`):** Clean `#FFFFFF` card with profile photo, readable copy, and optional `rounded-2xl` inset photo.
  - **Merchant Discount (`kind 30402`/discount tag):** Clean `#FFFFFF` card with a subtle `4px` `#F9C53D` sun-gold accent strip on the left + compact `#F9C53D` `15% OFF · SATS` pill + single-line dark `Pay & Claim` pill (harmonious, never loud).
  - **Community Event (`kind 31922/31923`):** Clean `#FFFFFF` card featuring a compact `#1E1512` date tile (`SAT 14`), time/location (`10:00 · Kimbo Center`), and `Going` pill.
  - **Long-Form Article (`kind 30023`):** Clean `#FFFFFF` card with `#FDFBF7` inset preview block (`ARTICLE · 4 MIN READ`), thumbnail illustration, and headline.
- **Strictly Outlined Vector Action Bar (ZERO emojis!):**
  - Under every post: `chat_bubble` (reply), `repeat` (repost), `bolt` (Zap — `#F7931A` accent with tabular sats count), and `bookmark` (save) — all `Material Symbols Outlined (FILL 0)`.

---

## 4. Illustration & Die-Cut Sticker System

- **Die-Cut Vinyl Stickers (`moodboard/style/` → `apps/client_flutter/assets/stickers/`):**
  - **Style:** Confident bold `#1E1512` black-ink linework, pure white & sun-gold (`#F9C53D`) fills, wrapped in a crisp white die-cut sticker outline (`#FFFFFF`) exported with **transparent outer background** (`PNG`/`WebP`) and subtle warm elevation shadow (`drop-shadow(0 12px 20px rgba(30,21,18,0.12))`) floating directly on `#F7F1E8` Warm Paper.
  - **Primary Use:** Centered hero visuals on **empty states** (Notifications, First Wallet Balance, Empty Townsquare/DMs, Empty Search/Discounts, Relay Sync, Onboarding/Join Community, Sovereign Backup) and compact spot art on Sun-Gold action tiles (`My Shop · POS` market stall).
  - **Canonical Empty-State Mapping:**
    - *Notifications Empty* → `Gemini_Generated_Image11` (Phone + paper plane & envelopes)
    - *Direct Messages Empty* → `Gemini_Generated_Image4` (Mailbox, speech bubbles & chai cups)
    - *Nostr Relays / Offline Sync* → `Gemini_Generated_Image15` (Nostr ostrich + relay antenna + mesh & key)
    - *Wallet Empty / First Sats* → `Gemini_Generated_Image5` (Wallet + coins + piggy bank)
    - *Onboarding / Join Community* → `Gemini_Generated_Image` (Welcome village) & `Gemini_Generated_Image13` (Golden key opening door)
    - *Profile Setup* → `Gemini_Generated_Image14` (ID badge + pencil)
    - *Townsquare Empty* → `Gemini_Generated_Image1` (Townsquare gazebo + fountain)
    - *Events / Agenda Empty* → `Gemini_Generated_Image8` (Calendar + megaphone + guitar)
    - *Market Discounts Empty* → `Gemini_Generated_Image16` (`%` discount tag + scissors + basket)
    - *Classroom Empty* → `Gemini_Generated_Image3` (Chalkboard + lightbulb + desk)
    - *Workshop Empty* → `Gemini_Generated_Image2` (Woodworking workshop shed with saw)
    - *Contacts Directory Empty* → `Gemini_Generated_Image10` (Contacts clipboards + magnifying glass)
    - *Settings / Preferences* → `Gemini_Generated_Image12` (Gears + bell + toggles)
    - *Future Community Spaces* → `Image6` (Garden), `Image7` (Kitchen Café), `Image9` (Tool Library)
- **Editorial Thumbnails (Classroom Tracks & Long-Form Articles ONLY):**
  - Expressive dark-espresso ink over organic `#FCD24F` + `#F7931A` color splashes on `#FDFBF7` cream (e.g., mother-and-baby guide art). Never used for empty states.
- **Typography:** `Public Sans` with mandatory `tabular-nums` on all sats, KES, prices, and timestamps; all pill CTA labels strictly `whitespace-nowrap`.
