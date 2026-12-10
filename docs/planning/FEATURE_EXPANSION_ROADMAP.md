# Pre-Phase-3 Feature Expansion & Product Roadmap (`Project_Communty_App`)

- **Document Status:** `Locked Pre-Phase-3 Product Baseline (9-Branch /grill-me Sign-Off) — Ready for Parallel Multi-Role Framing Review & Phase 3 Stack Evaluation`
- **Owner Role:** `brainstorm` (Exclusive Write Path: `docs/planning/FEATURE_EXPANSION_ROADMAP.md`)
- **Human Operator Sign-Off Source:** 9-Branch `/grill-me` Alignment Session with **Ramon Korpel** (`2026-12-10`, fulfilling `P3-CARRY-04` in [`PHASE_2_GATE_CHECKLIST.md`](PHASE_2_GATE_CHECKLIST.md))
- **Last Updated:** `2026-12-10`
- **Policy Compliance:**
  - **Docs-Only (Phases 0–3):** Zero application source code, package manifests, build files, runnable scripts, or `.agents/hooks.json`.
  - **Tech-Stack-Open (Pre-Phase 3):** Zero programming languages, UI/mobile/desktop frameworks, databases, ORMs, cloud hosting vendors, wallet SDK vendors, or AI model vendors are selected or locked in. Distribution platforms (Android, iOS, Desktop, Web), OS security primitives (OS Hardware Keystore / Secure Enclave / native Desktop Keychain), open protocols (Nostr NIPs, Blossom BUDs, Bitcoin/Lightning/Spark-compatible L2 protocol capabilities), and vendor-neutral ports (`WalletPaymentPort`, `AiAssistantPort`, etc.) are specified structurally; all concrete technology and vendor selections remain **`Deferred` until Phase 3 ADRs** ([`PHASE_3_STACK_EVALUATION_MATRIX.md`](PHASE_3_STACK_EVALUATION_MATRIX.md)).
  - **Separation of Duties (`author != verifier`):** `brainstorm` authors this product roadmap and does **not** self-approve `architect`, `design`, `security-auditor`, `qa-strategist`, `deploy-ops`, or `code-reviewer` gates. Downstream framing review and Phase 1–2 companion spec syncs are explicitly queued in **§7**.
- **Upstream Signed-Off Baselines Preserved:**
  - [`docs/planning/PHASE_1_DISCOVERY.md`](PHASE_1_DISCOVERY.md) *(Decisions D1–D5, `FR-001`–`FR-010`, NFRs & R3.3/R3.4/R3.7)*
  - [`docs/planning/PHASE_2_GATE_CHECKLIST.md`](PHASE_2_GATE_CHECKLIST.md) *(Unanimous Phase 2 Sign-Off & `P3-CARRY-01`–`05`)*
  - [`docs/architecture/PHASE_2_INTEGRATION_CONTRACTS.md`](../architecture/PHASE_2_INTEGRATION_CONTRACTS.md) *(Policy Decisions A1–A5, `INT-01`–`INT-09`, 11 Domain Ports + 4 Cross-Cutting Determinism Ports)*
  - [`docs/design/PHASE_1_UX_AND_FLOWS.md`](../design/PHASE_1_UX_AND_FLOWS.md) *(WCAG 2.1 AA, Urdu RTL, 6-State + Connectivity Contracts, IA baseline updated by §2 below)*
  - [`docs/security/PHASE_1_THREAT_MODEL.md`](../security/PHASE_1_THREAT_MODEL.md) & [`docs/security/SECURITY_BASELINES.md`](../security/SECURITY_BASELINES.md)
  - [`docs/planning/PHASE_3_STACK_EVALUATION_MATRIX.md`](PHASE_3_STACK_EVALUATION_MATRIX.md) *(Direct downstream consumer of §4 and §6)*

---

## 1. Purpose & All 9 Locked `/grill-me` Decisions

Before locking any concrete technology stack in **Phase 3 ADRs**, the Human Operator (Ramon Korpel) completed a structured **9-branch `/grill-me` alignment session** (`P3-CARRY-04`) to lock the full MVP 1.0 product surface, reserve clean Release 1.1 / 1.2 extension seams, and define the target platform distribution posture so Phase 3 stack candidates are evaluated against the **true complete product** rather than a narrow MVP slice.

All signed-off Phase 1–2 invariants remain **strictly binding and non-negotiable**: Greenfield Rebuild (**D1**), Circular-Economy Relay Blueprint with Buzz's 6 patterns (**D2**), Zero-GPS hard invariant (**D4** / `SEC-P1-002`), Separated Key Custody (**D5** / `SEC-P1-001`), 3-Tier Delegated Shop Staff `merchant_owner` / `shop_manager` / `cashier_pos` (**A1**), Default-Offered Onboarding Backup + Hard Wallet-Activation Gate blocking Receive & Send (**A2**), Hybrid Blossom Class A / B-1 / B-2 & Classroom-only flattened static PDFs (**A3**), Federated Classroom `"Upstream lesson updated"` provenance (**A4**), Merchant anti-spam quotas (**A5**), and Strict Reporter-Blind Multi-Steward Fan-Out (**`OQ-007` / `SEC-P2-001` / `SEC-P2-002`**).

| Branch ID | `/grill-me` Decision Domain | Locked Product Direction | Alternatives Evaluated & Rejected | Target Release |
|---|---|---|---|---|
| **`EXP-01`** | **Navigation & Responsive Shell** | **6-Tab MVP 1.0 Shell + Reserved 7th `Workshop` Slot:** Mobile uses a Pubky-inspired clean **icon-only bottom dock** (`Home`, `Market`, `Classroom`, `Townsquare`, `Wallet`, `Settings`; `>= 44px` hit targets, safe-area inset aware) plus consistent floating `+` FAB on `Market` and `Townsquare`. Desktop uses a **full left sidebar** (6 MVP tabs + reserved Release 1.1 `Workshop` slot) paired with **multi-pane workspaces** for Educator Studio, Merchant Dashboard, and Steward Desk. | Keeping provisional 5-tab bar with Settings buried in avatar drawer and no unified `Home` dashboard; squeezing 7 icons onto mobile bottom dock in MVP; drag-and-drop customizable mobile navigation. | **MVP 1.0** (`Workshop` slot **R1.1**) |
| **`EXP-02`** | **`Home` Dashboard** | **100% Nostr-Native Role-Adaptive Card Home** (`NIP-52` Events & Agenda, `NIP-23` Community News) featuring 6 clean cards—**Wallet**, **Agenda**, **Events**, **Bitcoin Price**, **News**, and role-scoped **My Shop** (`merchant_owner`, `shop_manager`, `cashier_pos` only)—with **show/hide widget toggles in Settings** (zero drag-and-drop in MVP). | Proprietary centralized CMS/calendar backend; complex drag-and-drop grid layout builder in MVP; exposing merchant shop cards to non-merchant members. | **MVP 1.0** |
| **`EXP-03`** | **`Market` Experience** | **3 Sub-Tabs + 1 Unified Search Bar** (searching both products & merchants client-side): **(1) Deals/Discounts** (Verified Merchant `NIP-99` + `NIP-40` countdown), **(2) Products Grid** (P2P member listings + category filters + Available/Sold), **(3) Merchants** (verified merchant directory profiles + catalogs). Actions: `+` Add Product, 1-tap `NIP-17` DM to seller, direct anti-swap Pay button for Verified Merchants, Favorites (`NIP-51`). **Zero escrow, shipping, or cart in MVP.** | Separate fragmented search bars per tab; custodial escrow/dispute-holding wallets; complex shipping/cart checkout in MVP (lightweight local shop order/cart status deferred to R1.1/1.2). | **MVP 1.0** (Cart/Order status **R1.1/1.2**) |
| **`EXP-04`** | **`Classroom` Full LMS** | **Full Offline-First LMS in MVP 1.0:** Multiple Classroom cards (open community courses + role-gated cohorts like Bitcoin Babies), Federated `NIP-23`/`NIP-51` + `"Upstream lesson updated"` translation flow, compressed audio + flattened static PDFs (`<= 15 MB`) + offline download, encrypted progress bar (`NIP-78`/`NIP-44`), client-side **self-check multiple-choice quizzes**, per-Classroom **`NIP-29` Q&A channel**, **`NIP-58` completion certificate/badge**, **private Homework/Assignment submission** (text/photo/audio via `NIP-17`/`NIP-59` + Class B-2 Blossom) with **Educator Review Queue**, and **week-by-week drip-schedule lesson unlocking**. | Stripped-down read-only blog reader lacking homework/quizzes/drip-schedules; unencrypted plaintext homework uploads on shared community feeds; automated sat Learn-to-Earn quiz payouts (deferred post-MVP). | **MVP 1.0** |
| **`EXP-05`** | **`Townsquare` Discord/Buzz Channels** | **Community Side** uses Discord/Buzz-style **`NIP-29` channels** supporting open channels (`#general`, `#announcements`, `#discounts`) and **role-gated private channels** (`#program-mothers`, `#merchants`, `#board-private`) plus in-channel filter chips (*Discounts / Photos / Pinned*). **International Side** is a classic Nostr follow feed (`NIP-02`) across user-chosen public relays (`NIP-65`). Includes `NIP-17`/`NIP-59` E2EE DMs + unread badge, consistent `+` New Note, full Nostr interactions (threads, `NIP-25` reactions, 1-tap `NIP-57` Zaps, `NIP-51` bookmarks, mute/block/report), and strict **`NIP-70` anti-leak firewall**. | Flat single-stream community wall mixing cohorts, deals, and announcements; leaking local channels to public relays; supporting deprecated `NIP-04` DMs. | **MVP 1.0** |
| **`EXP-06`** | **`Wallet` Circular-Economy Suite** | **Full Circular-Economy Wallet in MVP 1.0:** Dual sats + local fiat balance with **1-tap Hide Balance**, Scan/Pay QR + Receive QR/Lightning Address (strictly behind **Decision A2 Hard Backup Gate**), **Contacts** (synced from community members, Verified Merchants & Nostr follows for 2-tap sending), **Transaction & Zap History** with 1-tap counter receipt & `Pending Verification`, built-in **Sats <-> Local Fiat Calculator**, direct **Merchant POS** button (owners & staff), and **Advanced On-chain L1 Deposit/Withdraw**. | Hiding on-chain L1 funding/exit completely from power users; omitting merchant/neighbor Contacts (forcing repeated invoice pasting); weakening Decision A2 backup gate for Receive. | **MVP 1.0** |
| **`EXP-07`** | **`Settings` & Curated WCAG AA Appearance** | Complete Settings tab: Profile, Wallet (Backup Kit, Spend PIN/Biometrics, Advanced L1, optional `NIP-47` NWC), Nostr (public relays, community switcher/join/create), role-scoped **Merchant Settings** (`merchant_owner` shop profile & `shop_manager`/`cashier_pos` staff management), Language (`en`/`fr`/`sw`/`ur` RTL) + Currency + Home-widget toggles, Blind Push Notifications & Privacy/Blocked list, and **Appearance**: Light/Dark/System + curated lightweight WCAG AA contrast-safe themes/backgrounds & community color accent. | Heavy arbitrary user-uploaded CSS/wallpapers breaking contrast and 3G performance; animated GPU backgrounds in MVP (deferred to opt-in R1.1 Living Backgrounds). | **MVP 1.0** (Living Backgrounds **R1.1**) |
| **`EXP-08`** | **`Workshop` Tab & Release 1.1 / 1.2 Roadmap** | **Deferred to Release 1.1 (Architecture-Ready Today):** (a) **Community Tools Hub** (Board-configured isolated cards for BTCmap centered on community with **zero user GPS**, Live Call / Google Meet / Jitsi links, utilities — strictly zero access to Nostr/Wallet keys); (b) **Privacy-First AI Community Assistant** behind **`AiAssistantPort`** (opt-in, reads ONLY sanitized community lessons/events/merchant directory + explicit user prompt; strictly ZERO access to wallet seeds, transactions, `nsec`, `NIP-17` DMs, or private homework). Also R1.1/1.2: optional animated "Living Backgrounds" (Reduced Motion / Low-Power auto-off), optional local shop order/cart status, optional live audio (reimagined Coffee Corner via `NIP-53`). | Shipping unisolated third-party widgets or unrestricted AI agents with wallet/DM access in MVP; building monolithic Workshop tools tightly coupled to Tier-1 key stores. | **Release 1.1 / 1.2** |
| **`EXP-09`** | **Platform & Distribution Posture** | **Installable Native Mobile App (Android APK / Play Store + iOS)** with real **OS Hardware Keystore / Secure Enclave** for separated Bitcoin & Nostr keys, **PLUS a Web/Desktop App from the same shared architecture**. Desktop/Web signs via **native Desktop keychain** OR **paired mobile companion signer** (`NIP-46`/`NIP-55`/`NIP-07`) — **never** unsafe browser `IndexedDB` seed storage. | Pure Web/PWA storing non-custodial Bitcoin seeds in browser `IndexedDB` (`BLOCKED` per `SEC-P1-001` / `OQ-008`); maintaining two unrelated codebases for Mobile vs. Desktop/Web. | **MVP 1.0** *(Phase 3 Stack Gate)* |

---

## 2. Navigation & Responsive Tab Architecture

This section updates the provisional 5-tab navigation shell from [`PHASE_1_UX_AND_FLOWS.md`](../design/PHASE_1_UX_AND_FLOWS.md) §1.1 into the finalized **6-Tab MVP 1.0 + Reserved 7th `Workshop` Slot** architecture locked in `EXP-01`.

```mermaid
flowchart TD
    TopAnchor["Persistent Community Context Anchor (Active Community, Local Currency, Relay Status, Blind Alerts)"]
    TopAnchor --> Mobile["Mobile Shell (Pubky-Inspired Icon-Only Bottom Dock)"]
    TopAnchor --> Desktop["Desktop / Web Shell (Full Left Sidebar + Multi-Pane Workspaces)"]

    subgraph MobileDock["Mobile Bottom Dock — 6 MVP Icons (>= 44px Hit Targets, Safe-Area Inset Aware)"]
        direction LR
        M1["1. Home"]
        M2["2. Market (+ FAB)"]
        M3["3. Classroom"]
        M4["4. Townsquare (+ FAB)"]
        M5["5. Wallet"]
        M6["6. Settings"]
    end

    subgraph DesktopRail["Desktop Left Sidebar — 6 MVP Tabs + Reserved R1.1 Slot"]
        direction TB
        D1["Community Switcher & Join/Create"]
        D2["1. Home | 2. Market | 3. Classroom | 4. Townsquare | 5. Wallet | 6. Settings"]
        D3["7. Workshop (Reserved Slot — Release 1.1: Tools Hub + Privacy-First AI)"]
        D4["Multi-Pane Role Workspaces: Educator Studio | Merchant Dashboard | Steward Desk"]
    end

    Mobile --> MobileDock
    Desktop --> DesktopRail
```

### 2.1 Mobile Shell Rules (Primary Everyday Field Surface)
- **Pubky-Inspired Clean Icon-Only Bottom Dock (6 MVP Tabs):**
  1. `Home` — Role-adaptive Nostr-native dashboard widgets (incl. Wallet quick-actions & My Shop for shop roles).
  2. `Market` — Deals/Discounts, Products Grid, Merchants directory + unified search bar + floating `+` FAB (Add Product / Discount).
  3. `Classroom` — Full offline-first LMS (open & cohort courses, audio/PDF, quizzes, Q&A, Homework, drip schedule).
  4. `Townsquare` — Discord/Buzz-style `NIP-29` channels (Community) + International follow feed + `NIP-17` E2EE DMs + floating `+` FAB (New Note).
  5. `Wallet` — Non-custodial balance (Hide Balance), Scan/Pay, Receive, Contacts, History + Counter Receipt, Calculator, Merchant POS, Advanced L1.
  6. `Settings` — Profile, Wallet, Nostr/Communities, role-scoped Merchant Settings, Language/RTL/Currency/Home-Widget Toggles, Blind Push, Privacy/Blocked, Appearance.
- **Ergonomics, Accessibility & Hardware Constraints:**
  - Every dock icon enforces **`>= 44px × 44px` minimum hit target** (targeting `>= 48px` vertical height), generous spacing across narrow `360px` Android screens, **safe-area inset awareness** (bottom gesture bar / notch), clear **non-color active-tab indicator** (filled icon + active pill/underline + `aria-current="page"` + accessible tooltip/label for screen readers), and automatic **RTL logical mirroring** when Urdu (`ur`) is active.
  - **Consistent Floating `+` FAB:** Appears strictly in consistent bottom-end thumb zone (mirrored to bottom-left in Urdu RTL, cleared above dock + safe-area) on **`Market`** (`Add Product` / `New Discount`) and **`Townsquare`** (`New Note`), always honoring current scope/role permissions.
  - **Persistent Top Utility Strip (Compact):** Community Switcher pill (active community + currency + relay connectivity indicator) and Notifications Bell (blind wakeup inbox) remain reachable in 1 tap without cluttering the 6-icon dock.

### 2.2 Desktop & Web Shell Rules (Authoring, Merchandising & Governance Surface)
- **Full Left Sidebar (Collapsible to Icon Rail on Narrow Viewports):**
  - Displays all **6 MVP tabs** (`Home`, `Market`, `Classroom`, `Townsquare`, `Wallet`, `Settings`) with clear icon + text labels, plus a **reserved Release 1.1 `Workshop` navigation slot** (hidden/feature-flagged in MVP 1.0, architecturally slotted without restructuring navigation in Release 1.1).
  - Houses persistent Community Switcher (joined communities, currency anchor, unread badges, `+ Join / Launch Community`), Role Workspace quick-launchers, and Wallet/Companion Signer connection status.
- **Multi-Pane Adaptive Workspaces:**
  - **Educator Studio** *(Classroom role workspace)*: Course Outline & Drip-Schedule sidebar (`inline-start`) + Block Lesson & Quiz Editor (`center`) + Translation Source / `"Upstream lesson updated"` Diff / **Educator Homework Review Queue** (`inline-end`).
  - **Merchant Dashboard** *(Merchant Owner & Shop Manager workspace)*: Active Deals/Products & Staff summary (`inline-start`) + Campaign/Product Composer or Shift Receive Ledger (`center`) + Live Counter POS / QR Preview (`inline-end`).
  - **Steward Desk** *(Moderator / Board Admin / Owner workspace)*: Reporter-Blind `NIP-56` Triage Queue (`inline-start`) + Event/Media Inspection & Action Controls (`center`) + Signed Hash-Chained Audit Log & Appeals History (`inline-end`).
  - **Everyday Multi-Pane Views:** Townsquare (`NIP-29` channel list + active message stream + thread/DM inspector) and Market (3-sub-tab catalog + listing/merchant detail inspector).

---

## 3. Complete Tab-by-Tab Feature Matrix (MVP 1.0 vs. Release 1.1 / 1.2)

### 3.0 Release Phasing Overview

| Tab / Surface | MVP 1.0 Scope (Locked) | Release 1.1 (Architecture-Ready) | Release 1.2 / 2.0 (Future Backlog) |
|---|---|---|---|
| **1. `Home`** | 100% Nostr-native (`NIP-52` Agenda/Events, `NIP-23` News); 6 role-adaptive widgets (Wallet, Agenda, Events, BTC Price, News, role-scoped My Shop); show/hide toggles in Settings; zero drag-and-drop. | Optional community pinned announcements banner refinements; Workshop tool quick-card opt-in. | Custom widget ordering (if user-tested valuable without hurting simplicity). |
| **2. `Market`** | 3 sub-tabs (Deals/Discounts with `NIP-40` countdown, Products Grid with category + Available/Sold, Merchants directory + catalogs) + 1 unified search bar (products + merchants); `+` Add Product, 1-tap `NIP-17` DM, Verified Merchant direct Pay (anti-swap), Favorites (`NIP-51`). Zero escrow/shipping/cart. | Optional lightweight **local shop order / pickup cart status** (non-custodial, zero escrow/global shipping). | Multi-branch merchant inventory analytics & advanced multi-employee RBAC beyond 3-tier A1 model. |
| **3. `Classroom`** | **Full LMS:** Open + cohort Classroom cards, Federated `NIP-23`/`NIP-51` + `"Upstream lesson updated"` translations, audio + flattened static PDFs (`<= 15 MB`) + offline download, encrypted `NIP-78`/`44` progress bar, offline client-side self-check multiple-choice quizzes, per-Classroom `NIP-29` Q&A channel, `NIP-58` completion certificate/badge, private Homework submission (text/photo/audio via `NIP-17`/`59` + Class B-2 Blossom) + Educator Review Queue, week-by-week drip-schedule lesson unlocking. | Cohort reminder nudges via blind wakeups; enhanced side-by-side Educator grading notes & audio rubric feedback. | Tamper-proof Learn-to-Earn automated sat payouts (if anti-gaming model validated); multi-educator co-authoring workflows. |
| **4. `Townsquare`** | Discord/Buzz-style `NIP-29` channels on Community Side (open `#general`, `#announcements`, `#discounts` + role-gated `#program-mothers`, `#merchants`, `#board-private`) + filter chips (*Discounts / Photos / Pinned*); International Nostr follow feed (`NIP-02`/`NIP-65`); `NIP-17`/`NIP-59` E2EE DMs + unread badge; `+` New Note; threads, `NIP-25` reactions, 1-tap `NIP-57` Zaps, `NIP-51` bookmarks, mute/block/report; strict `NIP-70` anti-leak firewall. | Optional **live community audio** (reimagined Coffee Corner via **`NIP-53`** Live Activities). | Advanced community-scoped polls & structured neighborhood governance proposals. |
| **5. `Wallet`** | Dual sats + local fiat balance + 1-tap Hide Balance; Scan/Pay QR + Receive QR/Lightning Address (gated behind Decision A2 Hard Backup Gate); **Contacts** (community members, Verified Merchants, Nostr follows for 2-tap sending); Transaction & Zap History with 1-tap counter receipt & `Pending Verification`; built-in **Sats <-> Local Fiat Calculator**; direct **Merchant POS** button (owners & staff); **Advanced On-chain L1 Deposit/Withdraw**. | Hardware/NFC tap-to-pay polish (where OS-supported); recurring voluntary community support reminders (non-custodial). | Threshold social wallet recovery (requires formal anti-collusion threat model). |
| **6. `Settings`** | Profile, Wallet (Backup Kit, Spend PIN/Biometrics, Advanced L1, optional `NIP-47` NWC), Nostr (public relays, community switcher/join/create), role-scoped **Merchant Settings** (`merchant_owner` shop profile & `shop_manager`/`cashier_pos` staff management), Language (`en`/`fr`/`sw`/`ur` RTL) + Currency + Home-widget toggles, Blind Push & Privacy/Blocked list, **Appearance** (Light/Dark/System + curated lightweight WCAG AA themes/backgrounds + community color accent). | Opt-in **animated "Living Backgrounds"** (automatic off under OS Reduced Motion / Low-Power / Data-Saver mode). | Granular per-channel notification digest schedules. |
| **7. `Workshop`** | *Not rendered in MVP 1.0 UI* — **Desktop left-sidebar slot, key-isolation boundaries, and `AiAssistantPort` contract reserved architecture-ready today.** | **(a) Community Tools Hub** (Board-configured isolated cards: BTCmap centered on community with **zero user GPS**, Live Call / Google Meet / Jitsi links, utilities — zero Nostr/Wallet key access); **(b) Privacy-First AI Community Assistant** behind `AiAssistantPort` (opt-in, sanitized lessons/events/merchant directory + user prompt ONLY; zero wallet/seed/tx/`nsec`/DM/homework access). | **Chama** community savings groups & **Sponsor Portal** (clean modular extensions under Community Board / Workshop). |

---

### 3.1 Tab 1: `Home` (MVP 1.0 — 100% Nostr-Native Role-Adaptive Dashboard)

- **Core Value:** Gives everyday members, mothers, and local merchants an immediate, calm 1-glance neighborhood overview—balancing daily Bitcoin utility, upcoming local gatherings, and trusted community news without scrolling through noisy social feeds.
- **100% Nostr-Native Data Backbone:**
  - **Events & Agenda:** Powered strictly by **`NIP-52`** (Calendar Events — date-based `kind:31922`, time-based `kind:31923`, calendars `kind:31924`, RSVPs `kind:31925`) hosted on the authenticated Community Relay with `NIP-70` `["-"]` local scope enforcement.
  - **Community News:** Powered strictly by **`NIP-23`** (`kind:30023`) signed by Board-authorized community news/educator publishers (preventing random unverified members from spoofing official Community News).
- **Six Role-Adaptive Widgets (Clean Mobile & Desktop Cards):**
  1. **Wallet Widget:** Dual sats + local fiat balance (obeying **1-tap Hide Balance** and Decision A2 `LOCKED_UNBACKED` backup prompt), plus quick shortcuts to `Scan/Pay` and `Receive`.
  2. **Agenda Widget:** Upcoming personal/community scheduled items (`NIP-52` RSVPs, cohort drip-unlock dates, local sessions) ordered deterministically via `ClockPort`.
  3. **Events Widget:** Upcoming local community meetups and workshops (`NIP-52` community calendar) with coarse text venue labels only (**zero GPS coordinates or user-distance sorting**).
  4. **Bitcoin Price Widget:** Current `BTC <-> Local Fiat` reference rate (`ExchangeRatePort`) with transparent rate-freshness badge (amber staleness warning `> 60 min`; fiat suppression `> 24h` per `INT-04`).
  5. **News Widget:** Latest signed `NIP-23` Community News / Steward bulletins with offline readability and unread cue.
  6. **My Shop Widget *(Strictly Role-Scoped)*:** Rendered **ONLY** for active `merchant_owner`, `shop_manager`, or `cashier_pos` roles in the currently selected community (hidden completely for non-merchant members and when switching to a community where the user holds no shop role):
     - `cashier_pos`: Quick launch **Receive-Only POS** + current shift incoming receive count (zero treasury balance/spend/listing controls).
     - `shop_manager`: Quick launch **Receive-Only POS** + active shop discounts/products count (zero spend/treasury/payout/staff controls).
     - `merchant_owner`: Quick launch **Merchant POS**, active campaigns summary, and staff status shortcut.
- **Customization Boundary (MVP 1.0):** Users toggle individual widgets **Show / Hide** inside `Settings` (stored locally in `LocalPersistencePort`). **No drag-and-drop reordering in MVP 1.0** to keep mobile touch interactions, keyboard navigation, and Urdu RTL layouts rock-solid and accessible.

---

### 3.2 Tab 2: `Market` (MVP 1.0 — Unified Circular-Economy Marketplace)

- **Core Value:** Connects neighbors to trusted local Bitcoin-accepting shops and peer listings in a single low-bandwidth marketplace while structurally eliminating merchant impersonation and invoice-swap fraud.
- **Unified Search Bar (1 Shared Input Across All 3 Sub-Tabs):**
  - Searches **both products/deals AND merchants** simultaneously with deterministic client-side indexing (`LocalPersistencePort`, `p95 <= 50 ms`, 100% offline capable) plus optional `NIP-42`-authenticated relay-local `NIP-50` historical query (`INT-09`).
  - Strictly scoped to the active Community Relay (zero cross-community leakage; zero GPS proximity sorting—coarse neighborhood text labels only).
- **Three Sub-Tabs:**
  1. **Deals / Discounts:** Verified Merchant time-bound discount campaigns (`NIP-99` `kind:30402`, `listing_type = verified_merchant_discount`) displaying system-pinned `Verified Merchant` badge, dual local fiat + sats price, and live **`NIP-40` expiration countdown** (auto-hiding expired/paused offers via `ClockPort`; Decision A5 quotas enforced: `<= 3` active campaigns/shop, `<= 1` Townsquare promo broadcast/24h, `<= 30d` max expiry).
  2. **Products Grid:** Visual low-bandwidth card grid of peer-to-peer **Member Listings** (`listing_type = member_p2p`) and verified shop products with **category filters** and clear **`Available` / `Sold`** status indicators (EXIF-stripped Class B-1 Community Blossom thumbnails; peer listings can never render the system-pinned Verified Merchant styling).
  3. **Merchants:** Local **Verified Merchant Directory** showing each shop's dedicated Business profile (`NIP-58` verified badge, coarse neighborhood text, business hours/category) expanding into that merchant's full active product & deal catalog.
- **Core Member & Merchant Actions:**
  - **Consistent Floating `+` Add Product Button:** Opens role-appropriate composer (P2P Member Listing for `neighbor`/`program_member`/`probation_member`; Shop Product or Verified Merchant Discount for `merchant_owner` and delegated `shop_manager`; strictly unavailable to `cashier_pos` and unjoined visitors).
  - **1-Tap `NIP-17` DM to Seller:** Launches private `NIP-17`/`NIP-59` E2EE conversation pre-linked to the listing reference (`NIP-04` strictly forbidden).
  - **Direct Pay Button for Verified Merchants (Anti-Swap Checkout):** Launches `WalletPaymentPort` pre-populated strictly with the shop's cryptographically verified Owner-pinned HTTPS payment target (cross-verified client-side per `SEC-P2-004`—never extracted from mutable comments/replies; blocked if user wallet is `LOCKED_UNBACKED` per Decision A2).
  - **Favorites (`NIP-51`):** Members bookmark preferred deals, products, or shops using community-scoped `NIP-51` lists tagged `NIP-70` `["-"]` so local shopping habits never leak to public International relays.
- **Explicit MVP 1.0 Exclusions:** **Zero escrow, zero shipping/logistics tracking, and zero shopping cart in MVP 1.0.** (Optional lightweight local shop pickup/order status is deferred cleanly to Release 1.1/1.2.)

---

### 3.3 Tab 3: `Classroom` (MVP 1.0 — Full Offline-First Federated LMS)

- **Core Value:** 100% replaces legacy Notion workflows with a sovereign, mobile-first, audio-first Learning Management System built for mothers, community cohorts, and independent grassroots educators across intermittent 2G/3G networks.
- **Course Discovery & Cohort Access:**
  - **Multiple Classroom Cards:** Cleanly separates **Open Community Courses** (accessible to all admitted members, with optional Class A public previews in the 7-field Directory Card) and **Role-Gated Program Cohorts** (e.g., *Bitcoin Babies Mothers Track* gated to `program_member` via `NIP-43` / private `NIP-29` room membership; cohort enrollment badges never leak to International profiles).
- **Federated Authoring & Translation Provenance (Decision A4):**
  - Canonical Educator `npub`s publish updatable `NIP-23` (`kind:30023`/`30024`) lessons and `NIP-51` (`kind:30004`) ordered curricula mirrored pull-only by Community Relays.
  - Local community `educator`s author local-only courses or localized translations (`en`/`fr`/`sw`/`ur` RTL) linked via `a`-tag + `upstream_event_id`, deterministically firing **`"Upstream lesson updated"`** (`CLASSROOM_UPSTREAM_UPDATED`) in Educator Studio when upstream content changes without disrupting offline learners.
- **Rich Offline Media & Progress:**
  - **Audio + Flattened Static PDFs (`<= 15 MB`) + EXIF-Stripped Images:** Compressed audio playback (`0.75x`/`1x`/`1.25x`, `-15s/+15s`, lock-screen controls); educator-only flattened static PDFs (`%PDF-` validated, active JS/form/launch objects rejected fail-closed, served strictly from isolated origin with `sandbox` + `attachment` headers); **offline download** (`Download Text + Audio` or `Download Text Only` with MB/KB estimate and mandatory `SHA-256` verification on both download and offline playback).
  - **Encrypted Progress Bar:** Self-encrypted `NIP-78` (`kind:30078`) + `NIP-44` learner progress tagged `NIP-70` `["-"]` (syncing cleanly on reconnect).
- **Interactive Learning, Q&A, Homework, Drip Schedule & Credentials (Full MVP 1.0 LMS):**
  1. **Client-Side Self-Check Multiple-Choice Quizzes:** Short structured quizzes embedded inside `NIP-23` lesson metadata, evaluated **100% client-side and offline** with immediate encouraging feedback and retry support (zero central grading server; no automated sat payouts in MVP).
  2. **Per-Classroom `NIP-29` Q&A Channel:** Each Classroom course binds a dedicated **`NIP-29` Q&A channel** inheriting the course's visibility boundary (open community channel for open courses; role-gated private `NIP-29` channel for program cohorts; strict `NIP-70` `["-"]` anti-leak).
  3. **Completion Certificate / Badge (`NIP-58`):** Authorized Educators award verifiable `NIP-58` (`kind:30009`/`kind:8`/`kind:30008`) completion certificates/badges verified against allowlisted Educator keys, carrying `NIP-70` `["-"]` community scope by default so private cohort graduations never expose vulnerable participants publicly.
  4. **Private Homework / Assignment Submission + Educator Review Queue:**
     - Learners submit private assignments containing **text, EXIF-stripped photos, and/or recorded audio** encrypted end-to-end via **`NIP-17`/`NIP-59` E2EE** directly to the course's authorized Educator pubkey(s), with media attachments stored strictly as **Class B-2 Blossom** (client-side `NIP-44`/AEAD encrypted *before* `SHA-256` hashing/upload, `uploader_pubkey: null`, auto-mirroring disabled).
     - Authorized Educators triage submissions inside the **Educator Review Queue** (multi-pane on Desktop, clean queue on Mobile), return private `NIP-17`/`NIP-59` E2EE feedback (text/audio), and mark assignments complete—never exposing learner homework to other learners or relay operators.
     - Offline learners compose/record homework locally (`LocalPersistencePort`) with explicit `"Pending upload when online"` draft state.
  5. **Week-by-Week Drip-Schedule Lesson Unlocking:**
     - Curricula (`NIP-51` `kind:30004`) support optional deterministic **week-by-week drip unlock metadata** (e.g., `unlock_week_offset: 0, 1, 2...` evaluated deterministically against `ClockPort` relative to cohort start date or learner enrollment date).
     - Locked future weeks render clear non-color unlock countdown badges (e.g., `"Unlocks Week 3 — in 4 days"`) without breaking offline curriculum browsing; Educators can preview all weeks in Educator Studio.

---

### 3.4 Tab 4: `Townsquare` (MVP 1.0 — Discord/Buzz-Style Channels + International + E2EE DMs)

- **Core Value:** Combines the intuitive structure of neighborhood channels (preventing chaotic feed clutter and protecting vulnerable cohort spaces) with open sovereign Nostr reach and ironclad anti-leak protection.
- **Community Side (Discord/Buzz-Style `NIP-29` Channels):**
  - **Open Community Channels:** Structured local rooms including `#general`, `#announcements` (read-only for non-stewards, `join_role=guest`), and `#discounts` (auto-bounded by Decision A5 merchant broadcast quotas).
  - **Role-Gated Private Channels:** Strictly `NIP-29` private/closed channels requiring active `NIP-42` auth + `NIP-43` role membership—including **`#program-mothers`** (`program_member` + authorized Educators/Stewards), **`#merchants`** (`verified_merchant` / `merchant_owner` + `shop_manager` + Stewards), and **`#board-private`** (`owner` / `board_admin` / `moderator`). Unauthorized members see zero channel snippets or message counts.
  - **In-Channel Filter Chips:** Fast, client-side filter chips (*`All` | `Discounts` | `Photos` | `Pinned`*) inside channels so members quickly locate deals, photo updates, or Steward-pinned guidance without leaving the channel.
- **International Side (Classic Sovereign Nostr Feed):**
  - Standard Nostr follow feed (`NIP-02`) sourced across user-chosen public relays (`NIP-65`, capped at `3–5` active public outbox relays for battery/3G hygiene).
  - Visually and textually distinct scope chrome + mandatory public-exposure confirmation before posting or attaching Class A public media.
- **Direct Messages (`NIP-17`/`NIP-59` E2EE):**
  - Accessible directly within `Townsquare` header/sub-view with non-color unread counter badge; **100% `NIP-17`/`NIP-59` Gift-Wrapped `NIP-44` AEAD** (Class B-2 E2EE media; legacy `NIP-04` unconditionally rejected); persistent anti-impersonation first-contact warning on unverified/International DMs.
- **Full Nostr Interactions & Anti-Leak Firewall:**
  - Consistent floating **`+` New Note** FAB opening a destination-echoing composer (`"Post to #general ([Community])"` vs. `"Post Publicly (International)"`).
  - Full interactions: threaded replies (`NIP-10`/`NIP-22`), **`NIP-25` reactions**, **1-tap `NIP-57` Zaps** (obeying Decision A2 backup gate & Spend PIN cap), **`NIP-51` bookmarks** (strictly scope-isolated so local bookmarks carry `NIP-70` `["-"]`), mute/block, and 2-tap strictly reporter-blind `NIP-56` confidential reporting.
  - **Fail-Closed `NIP-70` Anti-Leak Firewall (`SEC-P1-003`):** Every local channel note, reply, reaction, and bookmark carries `NIP-70` `["-"]` + `NIP-29` `h`-tag; transport layer refuses serialization to `PublicRelayPool`; zero 1-click private-to-public cross-posting or quote-reposting; scope-separated `kind:0`/`kind:3`/`kind:10002`.

---

### 3.5 Tab 5: `Wallet` (MVP 1.0 — Full Circular-Economy Non-Custodial Wallet)

- **Core Value:** Makes daily neighborhood Bitcoin spending, receiving, zapping, and merchant checkout effortless for everyday members while maintaining uncompromising non-custodial key sovereignty and shared-phone protection.
- **Core Capabilities (All Behind Vendor-Neutral `WalletPaymentPort`):**
  1. **Balance Header & Privacy:** Displays total balance in **both sats and Local Fiat** (`KSH`, `BIF`, `PKR`, `USD`, `EUR`, `ZAR`, extensible) with rate-freshness badge and **1-tap `Hide Balance`** masking all amounts across `Home` and `Wallet` for shared family phones.
  2. **Scan / Pay QR & Receive QR / Lightning Address *(Decision A2 Hard Backup Gate)*:**
     - Supports `BOLT11`, HTTPS-only `LNURL-pay` (`http://` rejected fail-closed), `BIP-21` / Unified QR, `lud16`, and Spark-compatible L2 addresses.
     - **Hard Non-Skippable Activation Gate (Decision A2):** While `WALLET_STATE = LOCKED_UNBACKED`, **BOTH Receive** (Receive QR, `BOLT11`, `LNURL-pay` activation, incoming Zaps, POS) **AND Send** (outgoing payments, Zaps, L1 withdraw) fail closed with `WALLET_BACKUP_REQUIRED` and route directly to the 12-word BIP-39 display + interactive 3-word confirmation quiz.
     - Sunlight-readable high-contrast Receive QR (forced light background + dark modules + quiet zone regardless of Dark Mode or theme).
  3. **Contacts (2-Tap Sending):**
     - Unified **Contacts** directory synced cleanly from three clearly labeled sources: **(a) Active Community Members**, **(b) Verified Local Merchants** (displaying system-pinned `Verified Merchant` badge bound to Owner-pinned payout target), and **(c) International Nostr Follows** (`NIP-02`, visibly distinguished as unverified/external).
     - Enables **2-tap sending** (`Contact -> Amount -> Confirm`) while enforcing full anti-swap target verification, duplicate-payment `120s` guard, and Spend PIN/Biometric re-auth above quick-zap cap. Community contacts stay strictly local and are never republished to public `kind:3` lists.
  4. **Transaction & Zap History with 1-Tap Counter Receipt & `Pending Verification`:**
     - Chronological ledger of POS purchases, P2P sends/receives, `NIP-57` Zaps, and L1 deposit/withdrawals showing dual sats + historical/current fiat context.
     - **1-Tap Counter Receipt:** Opens a crisp, high-contrast full-screen receipt (`"Paid"`, fiat + sats, verified shop name, timestamp, short verification code) to show busy shopkeepers at the counter.
     - **`Pending Verification` Resilience:** Any mid-flight network drop transitions strictly to persistent `"Do NOT pay again — reconciling"` state surviving app kill/restart until settled or confirmed failed.
  5. **Built-In Sats <-> Local Fiat Calculator:**
     - Fast interactive converter usable directly inside `Wallet` (and offline via cached `ExchangeRatePort` snapshot with explicit amber warning if `> 60 min` stale and sats-only safety fallback if `> 24h` stale).
  6. **Direct Merchant POS Button *(Role-Scoped)*:**
     - Prominent direct launch into **Merchant POS** for `merchant_owner`, `shop_manager`, and `cashier_pos` (strictly hidden for non-merchant accounts; `cashier_pos` & `shop_manager` remain 100% zero-spend Receive-Only per Decision A1).
  7. **Advanced On-Chain L1 Deposit / Withdraw:**
     - Tucked cleanly under an **`Advanced (On-Chain Bitcoin L1)`** entry to keep everyday UX uncluttered while giving sovereign members and merchants full L1 liquidity:
       - **L1 Deposit:** Generates verified on-chain deposit address (bech32/BIP-21 QR, LTR-isolated, behind Decision A2 Hard Backup Gate) with clear confirmation-time & minimum-deposit guidance.
       - **L1 Withdraw:** Validates on-chain destination address, displays transparent miner/exit fee estimate + net received sats & local fiat, enforces **Spend PIN / OS Biometric re-auth** + high-friction confirmation, and surfaces mandatory **Spark L1 Dust-Exit Warning** whenever estimated exit fees exceed `20%` of balance (`WALLET_DUST_EXIT_WARNING`, `SEC-P1-007`).

---

### 3.6 Tab 6: `Settings` (MVP 1.0 — Sovereign Account, Shop, Privacy & Appearance Hub)

- **Profile Settings:** Manage decoupled **Personal** vs. **Business/Merchant** Nostr identities (`FR-001` AC 6), display names, avatars (EXIF-stripped), and strictly scope-separated local vs. public `kind:0` profile fields.
- **Wallet Settings:**
  - **Two-Part Sovereign Backup Kit** health & guided completion/verification (Part 1: 12-word BIP-39 wallet seed with `FLAG_SECURE`, clipboard disabled, localized audio/visual guidance; Part 2: `NIP-49` passphrase-encrypted `ncryptsec` card).
  - **Spend PIN / OS Biometrics** configuration & inactivity auto-lock timer.
  - **Advanced L1** settings, Spark encrypted recovery-bundle sync status, and optional **`NIP-47` NWC** external wallet pairing (`NIP-44` encryption mandatory; `NIP-04` hard-rejected).
- **Nostr & Community Settings:**
  - Manage user-chosen **public International relays** (`NIP-65`, capped pool).
  - **Community Switcher / Join / Create:** Switch active community, scan QR Invite Code, view Neighbor WoT Vouch status, connect BYOR `wss://`, or launch Managed Relay-in-a-Box (`FR-009`), plus Community Owner **1-Click Sovereign Exit Export** (`INT-08`).
  - External signer / companion pairing (`NIP-46` / `NIP-55` / `NIP-07`).
- **Role-Scoped Merchant Settings *(`merchant_owner` ONLY)*:**
  - Edit Verified Business shop profile, category, coarse neighborhood text, and **Owner-pinned payout target** (Spend PIN / Biometric gated + `72h` target-change anti-swap alert).
  - **Staff Management (Decision A1):** Pair and **1-tap revoke** **`shop_manager`** and **`cashier_pos`** devices (with optional 1-tap auto-pause of staff-published offers and **zero Shop Treasury seed rotation**). Hidden completely from `shop_manager`, `cashier_pos`, and non-merchant members.
- **Language, Currency & Home-Widget Preferences:**
  - **Language Picker:** `en` (English), `fr` (French), `sw` (Swahili), `ur` (Urdu with full logical **RTL mirroring** & LTR isolation islands).
  - **Display Fiat Currency:** Defaults to active community currency (`KSH`, `BIF`, `PKR`, `USD`, `EUR`, `ZAR`, extensible) with personal override.
  - **Home-Widget Show/Hide Toggles:** Clean on/off switches for Wallet, Agenda, Events, Bitcoin Price, News, and (if eligible) My Shop.
  - **Low-Bandwidth / Data-Saver Toggle:** Defers non-essential images behind size-labeled placeholders and optimizes audio downloads for 2G/3G networks.
- **Blind Push Notifications & Privacy / Blocked List:**
  - Global push opt-in/opt-out (100% core functionality preserved when off), per-community & per-category mute toggles, explicit Zero-Content Blind Wakeup disclosure (`SEC-P1-006`).
  - **Privacy & Safety:** Manage Muted/Blocked pubkeys, view confidential report status/appeals, export personal data, or request community-relay erasure (`NIP-09` + honest International relay advisory).
- **Appearance (MVP 1.0):**
  - **Theme Mode:** `Light` / `Dark` / `System`.
  - **Curated Lightweight Themes / Backgrounds:** Small set of pre-vetted, zero-bloat static theme/background presets strictly verified to pass **WCAG 2.1 AA contrast (`>= 4.5:1` body text, `>= 3.0:1` UI controls)** on low-end screens and bright sunlight.
  - **Community Color Accent:** Adapts accent highlights to the active community's palette while strictly maintaining contrast gates and **never using color alone** to communicate status, scope, or verification (QR codes always remain light-background / dark-module).

---

### 3.7 Tab 7: `Workshop` (Deferred to Release 1.1 — Architecture-Ready) & Release 1.1 / 1.2 Backlog

`Workshop` is **deferred from MVP 1.0** to keep MVP delivery focused and secure, **but its architectural boundaries, Desktop left-sidebar slot, and security isolation seams are defined today** so Phase 3 stack choices accommodate Release 1.1 with **zero re-architecture**:

1. **Community Tools Hub (Release 1.1):**
   - Renders Community Board–configured **isolated tool cards** curated per community:
     - **BTCmap Card:** Opens/displays a map centered strictly on the community's Board-configured **coarse city/region viewport** with **ZERO user GPS sensor permissions, ZERO user device coordinates, and ZERO `< 10 km` fine geohashes** (preserving `SEC-P1-002` unconditionally).
     - **Live Call Links (e.g., Google Meet / Jitsi):** Direct Board-curated community call cards launching with explicit external-link confirmation / isolated container boundaries.
     - **Community Utilities:** Extensible Board-configured cards (e.g., local calculator tools, community guidelines, cooperative resources).
   - **Hard Isolation Invariant (Tier-1 Security Boundary):** Every Workshop tool card executes inside a **zero-privilege isolated boundary** with **strictly ZERO programmatic access to Nostr keys (`nsec`), Bitcoin/Spark wallet seeds, OS hardware keystore, `NIP-17` DMs, or private local persistence**.
2. **Privacy-First AI Community Assistant (Release 1.1 — Behind `AiAssistantPort`):**
   - Strictly **opt-in** per user (and toggleable per community); disabled by default.
   - Abstracted strictly behind a vendor-neutral **`AiAssistantPort`** (concrete inference transport—local on-device, community-hosted, or privacy-preserving external adapter—remains completely open and deferred).
   - **Strict Read-Only Context Allowlist:** May read **ONLY**:
     1. Sanitized community Classroom lessons (`NIP-23` open/allowlisted curriculum text),
     2. Sanitized community `NIP-52` Events & `NIP-23` Community News,
     3. Verified Merchant Directory profiles & active public community deals, and
     4. The user's explicit current prompt (passed through the **Pillar R3.3 16-class PII/Secret Redaction Gate** before leaving the client boundary).
   - **Hard Red-Line Prohibitions (Compile-Time & Architectural Isolation):** `AiAssistantPort` MUST have **strictly ZERO read/write access** to:
     - Bitcoin/Spark wallet seeds, key shares, recovery bundles, balances, or transaction/Zap history,
     - Nostr `nsec` / `ncryptsec` signing keys or `NIP-42` auth tokens,
     - `NIP-17`/`NIP-59` E2EE Direct Messages or confidential `NIP-56` reports,
     - Private Classroom Homework submissions (text, photos, audio) or `NIP-78` private progress,
     - Member PII or unredacted private cohort feeds.
3. **Additional Release 1.1 / 1.2 Deferred Features:**
   - **Animated "Living Backgrounds" (Release 1.1):** Optional subtle ambient themes in `Settings -> Appearance` that **automatically disable** under OS `prefers-reduced-motion`, Low-Power / Battery-Saver, or Data-Saver mode and maintain mandatory WCAG AA contrast scrims.
   - **Lightweight Local Shop Order / Cart Status (Release 1.1/1.2):** Optional non-custodial neighborhood pickup/reservation status between customer and Verified Merchant (`Market`)—still zero centralized escrow or shipping logistics.
   - **Live Community Audio — Reimagined Coffee Corner (Release 1.1/1.2):** Lightweight audio rooms built natively on **`NIP-53`** (Live Activities) scoped cleanly to the Community Relay (replacing legacy Coffee Corner without proprietary media lock-in).
   - **Release 2.0 Reserved Modules:** **Chama** community savings groups, **Sponsor Portal**, advanced multi-branch merchant accounting/RBAC, atomic single-use coupon counters, and threshold social wallet recovery.

---

## 4. Platform & Distribution Posture (Direct Input for Phase 3 Stack Evaluation Matrix)

Decision **`EXP-09`** directly resolves the product direction behind `OQ-008` / `P3-CARRY-01` and establishes the binding client distribution posture for [`PHASE_3_STACK_EVALUATION_MATRIX.md`](PHASE_3_STACK_EVALUATION_MATRIX.md):

1. **Installable Native Mobile App (Primary Field Distribution):**
   - **Android (Direct APK Distribution + Play Store)** — essential for emerging-market circular economies (Kenya, Burundi, Pakistan, and beyond), including de-Googled or sideloaded low-to-mid-tier Android phones.
   - **iOS (App Store)** — parity for iOS community members, educators, merchants, and diaspora stewards.
   - **Key Custody:** Mandatory real **OS Hardware Keystore / StrongBox (Android)** and **Secure Enclave / Keychain (iOS)** for separated Bitcoin wallet root seed and Nostr `nsec` custody, hardware-gated biometric/PIN protection, and `FLAG_SECURE`-equivalent screenshot blocking on seed/PIN screens.
2. **Web / Desktop App from the Same Shared Architecture (Power Authoring, Merchandising & Governance):**
   - Serves Educators (Educator Studio), Merchants (Merchant Dashboard), Stewards (Steward Desk), and everyday desktop members from **one unified shared architecture** (sharing the zero-I/O `CoreProtocolEngine`, domain use-cases, and UI design system as cleanly as Phase 3 stack options allow—never maintaining two disconnected rewrites).
3. **Strict Non-Negotiable Key-Custody Matrix by Surface (`SEC-P1-001` / `OQ-008`):**

| Client Surface | Primary User Jobs | Permitted Key Custody / Signing Mechanism | Explicitly Forbidden Storage (`BLOCKED`) |
|---|---|---|---|
| **Android (APK / Play Store)** | Everyday member, mother, cashier POS, shop owner, mobile steward | **OS Hardware Keystore / StrongBox** (Separated Bitcoin Seed + Nostr `nsec`), optional `NIP-55` external signer | Plaintext files, unwrapped OS app-preferences storage, cloud backup of raw keys |
| **iOS (App Store)** | Everyday member, merchant, educator, steward | **iOS Secure Enclave / Keychain** (device-only hardware-backed access while unlocked, never cloud-synced plaintext) | Unencrypted OS preference stores, cloud-synced plaintext seeds |
| **Native Desktop App** | Educator Studio, Merchant Dashboard, Steward Desk, power users | **Native OS Desktop Keychain** (OS-backed credential store) **OR Paired Mobile Companion Signer** (`NIP-46` / QR session pairing) | Plaintext local config files, unencrypted disk dumps |
| **Web Browser App** | Zero-install desktop access to Educator Studio, Merchant Dashboard, Steward Desk, Community browsing | **Paired Mobile Companion Signer (`NIP-46`) OR Trusted OS/Browser Extension Signer (`NIP-07`)** (and optional `NIP-47` NWC for wallet actions) | **STRICTLY FORBIDDEN:** Storing Bitcoin wallet seeds, Spark key shares, or Nostr `nsec` inside browser `IndexedDB`, `localStorage`, or `sessionStorage` (`SEC-P1-001` hard block) |

---

## 5. Trust, Safety, Abuse Vectors & Blast-Radius Impact of Expanded Features

Per `.agents/skills/brainstorm-session/SKILL.md` and [`SECURITY_BASELINES.md`](../security/SECURITY_BASELINES.md), every newly expanded capability introduces explicit abuse surfaces that must be structurally bounded prior to Phase 3:

| Expanded Feature | Abuse / Failure Scenario | Structural Mitigation Locked in Product Spec | Blast-Radius Tier (`R3.4` / `R3.7`) |
|---|---|---|---|
| **`Home` `NIP-52` Events & `NIP-23` News** | Spoofed/phishing "Official Community Event" or fake aid-grant news posted by unverified member; fine GPS venue coordinates leaking maternal meetup location. | Relay + client allowlist restricts official Community News (`NIP-23`) and community-wide Events (`NIP-52`) to authorized `owner`/`board_admin`/`educator` keys; `NIP-70` `["-"]` scope enforced; coarse text venue labels only (**Zero-GPS invariant**). | **Tier 1** (Publisher allowlist & Zero-GPS guard) / **Tier 2** (Feed rendering) |
| **`Market` Unified Search & `NIP-51` Favorites** | Cross-community search leakage; public leak of private local purchase favorites; malicious seller DM phishing. | Deterministic local `LocalPersistencePort` index strictly partitioned by active Community Relay; `NIP-51` Favorites carry `NIP-70` `["-"]`; 1-tap `NIP-17` DMs enforce E2EE + first-contact anti-impersonation warning; direct Pay enforces client+relay Owner-pinned target cross-check (`SEC-P2-004`). | **Tier 1** (Scope firewall & anti-swap pay) / **Tier 2** (Local index) |
| **`Classroom` Private Homework (`NIP-17`/`59` + Class B-2) & Drip Schedule** | Sensitive maternal/family homework photos or voice notes exposed to relay operators, other learners, or public mirrors; EXIF GPS leak in homework photos; learner clock spoofing or non-deterministic drip unlocks breaking QA tests. | Homework text/photo/audio MUST strip EXIF client-side, encrypt as **Class B-2 Blossom** (`NIP-44`/AEAD before `SHA-256` hash, `uploader_pubkey: null`, auto-mirror disabled), and travel strictly inside **`NIP-17`/`NIP-59` E2EE** to allowlisted course Educator pubkeys only. Drip-schedule unlock evaluates strictly via injected **`ClockPort`** (deterministic offline testability; drip unlock is an educational pacing guide, never a cryptographic access boundary for unencrypted secrets). | **Tier 1** (Class B-2 E2EE, EXIF strip, `NIP-59` envelope) / **Tier 2** (Review Queue & drip pacing) |
| **`Townsquare` Role-Gated `NIP-29` Channels (`#program-mothers`, `#merchants`)** | Unauthorized neighbor reading private cohort discussions; accidental quote/cross-post of `#program-mothers` to International feed; filter chips leaking private items. | Mandatory `NIP-42` `REQ`+`EVENT` + `NIP-43` role membership verified per `NIP-29` channel on relay; zero snippet/count exposure to non-members; fail-closed `NIP-70` `["-"]` firewall forbids cross-posting/quoting to International; Class B-1 auth-gated Blossom (`auto-mirror disabled`). | **Tier 1** (`NIP-42`/`29` AuthZ & `NIP-70` firewall) / **Tier 2** (Channel UI & filter chips) |
| **`Wallet` Contacts & Advanced L1 On-Chain Deposit/Withdraw** | Impersonating a Verified Merchant in Contacts via lookalike name; address-poisoning or clipboard-hijack on L1 withdraw; users draining micro-balances into unrecoverable L1 miner fees; leaking local community contacts into public `NIP-02` `kind:3`. | Verified Merchants carry system-pinned badge & Owner-pinned target separate from editable display names; local community contacts never serialize to public `kind:3`; L1 Deposit/Withdraw strictly gated behind **Decision A2 Hard Backup Gate**, **Spend PIN / Biometric re-auth**, strict `BIP-21`/bech32 validation, explicit fee preview, and **Spark L1 Dust-Exit Warning (`fee/balance > 20%`)**. | **Tier 1 (Immutable — `HITL_REQUIRED`)** |
| **`Settings` Curated Themes & Community Accent** | Low-contrast text or illegible QR codes under dark/accent themes on sunlit low-end screens; heavy background assets causing OOM crashes on 2 GB Android devices. | Only pre-audited **WCAG 2.1 AA** (`>= 4.5:1` / `>= 3.0:1`) lightweight static presets in MVP; zero color-only indicators; Receive/POS QRs enforce forced light background + dark modules + quiet zone; Release 1.1 Living Backgrounds auto-disable under Reduced Motion / Low-Power / Data-Saver. | **Tier 3** (Theme tokens & UI views) |
| **`Workshop` Tools Hub & `AiAssistantPort` *(Release 1.1)*** | Malicious/compromised external tool or prompt-injected AI assistant attempting to exfiltrate Bitcoin seeds, `nsec`, `NIP-17` DMs, private homework, or user GPS location. | Acyclic architectural isolation: `Workshop` and `AiAssistantPort` sit outside Tier-1 key/wallet/DM modules and receive **zero** access to seeds, `nsec`, transactions, DMs, reports, or homework; BTCmap strictly uses Board-configured coarse city viewport (**zero user GPS**); AI prompts pass **Pillar R3.3 16-class PII/Secret Redaction Gate** prior to inference; strictly opt-in. | **Tier 1** (Sandbox & R3.3 redaction boundary) / **Tier 2** (`AiAssistantPort` adapter) |
| **Desktop / Web Companion Signing (`EXP-09`)** | XSS or browser profile theft stealing non-custodial seeds stored in browser `IndexedDB`; malicious `NIP-46` remote sign request tricking user into signing payment/payout change. | Browser `IndexedDB`/`localStorage` seed storage **strictly prohibited (`BLOCKED`)**; Web signs solely via paired Mobile Companion (`NIP-46`) or trusted OS/extension signer (`NIP-07`) displaying human-readable action confirmation + Spend PIN on the mobile hardware-backed device. | **Tier 1 (Immutable — `HITL_REQUIRED`)** |

---

## 6. Phase 3 Tech-Stack Impact Checklist (Mandatory Scoring Criteria)

Without selecting or locking any language, framework, database, or vendor here, **every candidate architecture evaluated in Phase 3 ([`PHASE_3_STACK_EVALUATION_MATRIX.md`](PHASE_3_STACK_EVALUATION_MATRIX.md) & Phase 3 ADRs) MUST be explicitly scored against all 9 criteria below**:

| Check # | Architectural Capability Requirement | Concrete Scoring Verification in Phase 3 Matrix | Linked Decision / Baseline |
|---|---|---|---|
| **P3-REQ-01** | **Cross-Platform Mobile (Android APK/Play + iOS) + Desktop/Web Code Sharing** | Demonstrates clean code sharing across Android (direct APK sideloading + Play Store), iOS, and Desktop/Web from a **single shared architecture** (especially zero-I/O `CoreProtocolEngine` and UI/domain logic), while staying lean on low-end `2–3 GB` RAM Android devices and 2G/3G install sizes. | `EXP-01`, `EXP-09` |
| **P3-REQ-02** | **OS Hardware Keystore / Secure Enclave & Companion Signer Parity** | Provides first-class audited access to Android Hardware Keystore/StrongBox, iOS Secure Enclave/Keychain, Native Desktop Keychain, biometric/PIN auth gating, `FLAG_SECURE` screenshot blocking, AND clean **`NIP-46` / `NIP-55` / `NIP-07`** companion signing so **Browser Web clients hold 0 bytes of Bitcoin seed or Nostr `nsec` in `IndexedDB`**. | `EXP-09`, `D5`, `SEC-P1-001`, `OQ-008`, `P3-CARRY-01` |
| **P3-REQ-03** | **Spark-Compatible Non-Custodial L2 SDK Bindings & Advanced L1 On-Chain Support** | Cleanly binds Spark-compatible non-custodial L2 protocol SDK(s) behind `WalletPaymentPort` across target platforms (without brittle FFI crashes or single-platform lock-in), supporting `BOLT11`, HTTPS `LNURL-pay`, `BIP-21`/Unified QR, `lud16`, `NIP-57` Zaps, `NIP-44`-only `NIP-47` NWC, encrypted recovery-bundle persistence, L1 dust-exit fee estimation, and **Advanced On-chain L1 Deposit/Withdraw**. | `EXP-06`, `D5`, `SEC-P1-007`, `OQ-009`, `P3-CARRY-02` |
| **P3-REQ-04** | **Complete Expanded Nostr NIP & Blossom BUD Protocol Fit** | Provides mature, auditable cryptographic primitives (`secp256k1` Schnorr, `NIP-44` AEAD, `NIP-59` double-ephemeral Gift-Wrap) and lightweight circular-economy relay compatibility (BYOR `$5–$10/mo` VPS + Managed Relay-in-a-Box parity) across the **full expanded NIP set**: `NIP-01, 02, 09, 10/22, 11, 17, 23, 25, 29` *(open + role-gated channels & Classroom Q&A)*, `40, 42, 43, 44, 46, 47, 49, 50, 51` *(curricula, bookmarks, Market favorites)*, **`52`** *(Events & Agenda — NEW)*, `53` *(R1.1 reserved)*, `55, 56, 57, 58` *(merchant + Classroom certificates)*, `59` *(DMs, reports, private Homework)*, `65, 70` *(anti-leak firewall)*, `78` *(encrypted progress)*, `86, 92, 98, 99` + Blossom `BUD-01/02/03/04/09/11` (Class A, B-1, B-2). | `EXP-02`–`EXP-05`, `D2`, `A3`, `A4`, `P3-CARRY-03` |
| **P3-REQ-05** | **Offline-First Audio, Static PDF (`<= 15 MB`), Homework & Fast Local Search Persistence** | Supports deterministic `LocalPersistencePort` capable of: (a) offline compressed audio playback (`0.75x`/`1x`/`1.25x`, `-15s/+15s`, lock-screen audio), (b) isolated offline flattened static PDF viewing (`<= 15 MB`), (c) offline self-check quizzes, drip-schedule clock checks, and encrypted Class B-2 Homework drafts/uploads, and (d) deterministic unified client-side Market search across products + merchants (`p95 <= 50 ms`, `<= 5,000` cached events). | `EXP-03`, `EXP-04`, `INT-03`, `INT-09` |
| **P3-REQ-06** | **Low-End Media Capture, Voice Recording, QR Scanning & EXIF/E2EE Pipeline** | Provides reliable offline-ready camera QR scanning (sunlight/low-end Android autofocus), native voice recording (Educator lessons + Learner Homework audio), client-side **EXIF/IPTC/XMP stripping** (JPEG/PNG/WebP/HEIC), and client-side **`NIP-44`/AEAD Class B-2 encryption + `SHA-256` hashing** without OOM crashes on budget devices. | `EXP-04`, `EXP-06`, `A3`, `SEC-P1-005` |
| **P3-REQ-07** | **Full Localization (`en`/`fr`/`sw`/`ur` Urdu RTL) & Curated WCAG 2.1 AA Theming** | Native logical-direction layout mirroring (`inline-start`/`inline-end`) for **Urdu RTL** with dependable **LTR isolation islands** (sats/fiat numerals, `lnbc...`, `npub...`, BIP-39 words, on-chain addresses, audio scrubbers), WCAG 2.1 AA semantic landmarks/screen-reader parity across Mobile & Desktop, lightweight curated static themes + community accent tokens, and OS `prefers-reduced-motion` / Low-Power detection (ready for R1.1 Living Backgrounds). | `EXP-01`, `EXP-07`, [`DESIGN_AND_SAFETY_PRINCIPLES.md`](../design/DESIGN_AND_SAFETY_PRINCIPLES.md) |
| **P3-REQ-08** | **Android-First Zero-Content Blind Push & Privacy-Preserving Background Wakeup** | Scores cleanly across emerging-market Android (including low-RAM & de-Googled APK installs via UnifiedPush or equivalent vendor-neutral wake transport) and iOS APNs while enforcing `100%` zero-content blind wakeup payloads (`SEC-P1-006`) and `100%` app functionality with push disabled. | `EXP-07`, `EXP-09`, `INT-02`, `OQ-005`, `P3-CARRY-03` |
| **P3-REQ-09** | **R3 Automated Bug-Fixing Determinism & Release 1.1 Boundary Isolation** | Enforces strict static typing, compile-time/lint **acyclic bounded-context boundaries** (structurally preventing Release 1.1 `Workshop` tools and `AiAssistantPort` from importing Tier-1 wallet/key/DM modules), sub-second zero-network offline tests driven by `ClockPort` / `EntropyPort` / `LocalPersistencePort` / `TelemetryAndRedactionPort`, deterministic builds, and reversible migrations. | `EXP-08`, [`AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md) (R3.1–R3.7) |

### 6.1 Extended Mandatory Phase 3 Disqualifiers (Automatic `BLOCKED`)
In addition to [`PHASE_3_STACK_EVALUATION_MATRIX.md`](PHASE_3_STACK_EVALUATION_MATRIX.md) §4 (R3.2, R3.3, R3.5, R3.6 disqualifiers), Phase 3 reviewers MUST automatically **`BLOCK`** any candidate client stack that:
1. Cannot access native **OS Hardware Keystore / Secure Enclave** on Android & iOS (or requires storing non-custodial Bitcoin wallet seeds inside browser `IndexedDB` on Web without paired companion signing).
2. Cannot bind Spark-compatible L2 + Lightning + on-chain L1 wallet capabilities behind a mockable `WalletPaymentPort` without breaking zero-network offline deterministic tests.
3. Cannot enforce native **Urdu RTL** layout mirroring alongside strict LTR numeric/crypto isolation islands.
4. Cannot structurally isolate Release 1.1 `Workshop` / `AiAssistantPort` modules from Tier-1 key, wallet, DM, and private homework boundaries.

---

## 7. Downstream Multi-Role Framing Review, Spec Sync Deltas & Open Questions

Because this roadmap expands MVP 1.0 scope (`Home` `NIP-52`/`NIP-23`, 6-icon dock, Classroom full LMS with Homework & drip-schedules, Townsquare Discord/Buzz `NIP-29` channels, Wallet Contacts & Advanced L1, Settings curated themes) and locks the Release 1.1 `Workshop` / `AiAssistantPort` and Mobile+Desktop/Web posture **prior to Phase 3 ADRs**, the following targeted framing reviews and alignment deltas route via `coordinator`:

### 7.1 Required Pre-Phase-3 / Phase 3 Cross-Role Alignment Deltas

| Target Role | Downstream Spec / Gate Impact | Specific Items to Frame / Sync | Target Timing |
|---|---|---|---|
| **`architect`** | [`PHASE_2_INTEGRATION_CONTRACTS.md`](../architecture/PHASE_2_INTEGRATION_CONTRACTS.md) addendum / Phase 3 ADRs | 1. Add **`NIP-52`** (`kind:31922/31923/31924/31925`) to mandatory `NIP-11` `supported_nips` & `CoreProtocolEngine`.<br>2. Define canonical `NIP-29` channel taxonomy (`#general`, `#announcements`, `#discounts`, role-gated `#program-mothers`, `#merchants`, `#board-private`, per-Classroom Q&A) & publisher allowlist for `Home` News/Events.<br>3. Specify Classroom Homework wire contract (`NIP-17`/`59` + Class B-2 Blossom + Educator Review Queue), `NIP-23` self-check quiz schema, and deterministic drip-schedule metadata (`ClockPort`).<br>4. Add `WalletPaymentPort` Advanced L1 deposit/withdraw methods & local-scoped Contacts sync seam.<br>5. Define Release 1.1 **`AiAssistantPort`** & `Workshop` zero-privilege boundary contracts.<br>6. Incorporate **§4 & §6 (`P3-REQ-01`–`09`)** into `PHASE_3_STACK_EVALUATION_MATRIX.md`. | Pre-Phase-3 Framing Review -> Phase 3 |
| **`design`** | [`PHASE_1_UX_AND_FLOWS.md`](../design/PHASE_1_UX_AND_FLOWS.md) IA & Flow Sync | 1. Update Mobile bottom nav from provisional 5-tab bar to **Pubky-inspired 6-icon bottom dock** (`Home`, `Market`, `Classroom`, `Townsquare`, `Wallet`, `Settings`; `>= 44px`, safe-area aware, `+` FAB on `Market` & `Townsquare`) and Desktop left sidebar (6 MVP tabs + reserved R1.1 `Workshop` slot + multi-pane Educator Studio / Merchant Dashboard / Steward Desk).<br>2. Define 6-state + offline UX specs for `Home` widgets + Settings show/hide toggles, `Market` 3-sub-tab + unified search, `Classroom` quizzes/Homework/Review Queue/drip lock badges, `Townsquare` `NIP-29` channels + filter chips, `Wallet` Contacts/Calculator/Advanced L1, and `Settings` curated WCAG AA themes & accents. | Pre-Phase-3 Framing Review -> Phase 3 |
| **`security-auditor`** | Threat Model Addendum / Phase 3 Gate | 1. Threat-model Classroom private Homework (`NIP-17`/`59` + Class B-2 audio/photo EXIF & maternal PII).<br>2. Threat-model Wallet Contacts anti-impersonation & Advanced L1 Deposit/Withdraw (address poisoning, Spend PIN, dust-exit).<br>3. Threat-model `Home` `NIP-52`/`23` publisher spoofing & `NIP-29` role-gated channel leakage.<br>4. Threat-model Desktop/Web `NIP-46` companion signing & verify zero browser `IndexedDB` seed storage (`OQ-008`).<br>5. Pre-audit Release 1.1 `Workshop` key-isolation & `AiAssistantPort` zero-Tier-1 / R3.3 redaction boundary. | Pre-Phase-3 Framing Review -> Phase 3 |
| **`qa-strategist`** | Test Strategy & Negative Suite Extension | 1. Extend offline deterministic test matrix (`ClockPort` / `VirtualClock`) for Classroom drip-schedule unlocking, offline self-check quizzes, private Homework Class B-2 round-trip + Educator Review Queue, `NIP-52` Agenda/Events sorting, unified Market search (`p95 <= 50 ms`), Wallet Contacts scope isolation & L1 validation, and Home widget toggle persistence.<br>2. Add negative security tests for Homework EXIF/Class B-2 `uploader_pubkey: null`, unauthorized `NIP-29` `#program-mothers` read, browser `IndexedDB` seed-write ban, and WCAG AA contrast checks across all curated themes + Urdu RTL. | Pre-Phase-3 Framing Review -> Phase 3 |
| **`deploy-ops`** | Ops & Release Readiness Framing | 1. Score Android direct APK reproducible signing/distribution alongside Play Store, iOS, and Desktop/Web release channels in Phase 3 Ops ADR.<br>2. Validate Community Relay storage/bandwidth envelope (`1–2 vCPU / 1–2 GB RAM` BYOR) with Classroom Homework Class B-2 audio/photo quotas & `NIP-52` events. | Phase 3 Stack & Ops ADRs |

### 7.2 Active Expansion Open Questions (Non-Blocking for Phase 3 Entry)

| Question ID | Open Product / Architectural Question | Assigned Owner | Target Resolution Gate |
|---|---|---|---|
| **`OQ-EXP-01`** | **Classroom Homework Audio/Photo Retention & Quota Bounds:** Define default per-learner Classroom Homework Class B-2 attachment size/duration limits (e.g., voice note max duration/MB, photo cap) and retention/cleanup policy after Educator review so volunteer BYOR nodes stay within low-cost storage budgets. | `architect` + `deploy-ops` + `design` | Phase 3 Contracts / Ops ADR |
| **`OQ-EXP-02`** | **Release 1.1 Mobile Navigation Entry for `Workshop`:** While Desktop has a clean reserved 7th left-sidebar slot for `Workshop`, confirm the cleanest mobile UX pattern for Release 1.1 (e.g., top-bar `Workshop` pill, `Home` entry card, or adaptive dock review) without shrinking mobile dock hit targets below `44px`. | `design` + **Human Operator** | Release 1.1 Design Gate *(non-blocking for MVP / Phase 3)* |
| **`OQ-EXP-03`** | **Course Educator Key Rotation & Homework Multi-Educator Fan-Out:** Confirm whether private Classroom Homework (`NIP-17`/`NIP-59`) fans out to all allowlisted Educators assigned to that course (mirroring the `SEC-P2-001` zero-shared-key fan-out pattern) so a substitute Educator can review assignments if the primary Educator is offline. | `architect` + `security-auditor` | Phase 3 Protocol Addendum |
| **`OQ-EXP-04`** | **Desktop/Web Initial Onboarding UX Without Local Seed:** Define the exact guided UX flow when a brand-new user lands on the Web browser app first (e.g., QR prompt to install Android/iOS app and pair via `NIP-46` companion signer vs. connecting an existing `NIP-07` signer—zero `IndexedDB` wallet creation). | `design` + `security-auditor` | Phase 3 Client Architecture ADR |

---

### 7.3 Multi-Role Framing Sign-Off (`author != verifier`)

- **`brainstorm` Author Handoff:** **`PASS`** — All 9 `/grill-me` alignment decisions (`EXP-01`–`EXP-09`) documented cleanly across Navigation, 6 MVP Tabs + Reserved Release 1.1 `Workshop`, Mobile + Desktop/Web Platform Posture, Abuse/Trust Defenses, and the 9-Point Phase 3 Tech-Stack Impact Checklist (`P3-REQ-01`–`09`), preserving 100% docs-only and tech-stack-open invariants.
- **`architect` Framing Review (`/architecture-adr`):** `PENDING`
- **`design` Framing Review (`/design-critique`):** `PENDING`
- **`security-auditor` Threat Framing Review (`/security-review`):** `PENDING`
- **`qa-strategist` Testability Framing Review (`/qa-verify`):** `PENDING`
- **`deploy-ops` Distribution & BYOR Capacity Framing (`/deploy-readiness`):** `PENDING`
- **`code-reviewer` Docs-Only & Open-Stack Audit (`/code-review-gate`):** `PENDING`
