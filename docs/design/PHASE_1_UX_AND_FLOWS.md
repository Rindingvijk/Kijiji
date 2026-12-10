# Phase 1 UX Architecture, Core User Flows & Community Safety Spec

- **Status:** `Updated — Phase 2 Policy Decisions Locked (A1–A5), OQ-UX-05 & QA-P1-03 Closed, Pre-Phase-3 6-Tab Shell & Feature Expansion (§6) Locked`
- **Owner:** `design` (Exclusive Write Path: `docs/design/**`)
- **Reviewers Required:** `architect` (feasibility & API/relay state needs), `security-auditor` (re-verification of `SEC-P1-001` through `SEC-P1-008` & Phase 2 policy UX controls), `qa-strategist` (closure verification of `QA-P1-03` & observable orthogonal state acceptance criteria), **Human Operator** (confirmed Phase 1 & Phase 2 policy decisions locked below)
- **Policy Compliance:** Strictly **tech-stack-open** (zero UI frameworks, CSS libraries, component kits, or vendor SDKs locked prior to Phase 3 ADRs). Aligns with [`PHASE_1_DISCOVERY.md`](../planning/PHASE_1_DISCOVERY.md), [`DESIGN_AND_SAFETY_PRINCIPLES.md`](DESIGN_AND_SAFETY_PRINCIPLES.md), [`SECURITY_BASELINES.md`](../security/SECURITY_BASELINES.md), [`PHASE_1_THREAT_MODEL.md`](../security/PHASE_1_THREAT_MODEL.md), and insights from [`LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md`](../planning/LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md).

---

## 0. Scope Alignment & Experience Principles

### MVP Modules Covered in This Spec
1. **1-Step Onboarding, Separated Key Custody, Default-Offered Backup Kit & Zero-GPS Community Join:** Instant local creation of **strictly separated key material** (distinct non-custodial Bitcoin/Lightning wallet seed isolated from a distinct Nostr identity keypair—e.g., Spark-compatible non-custodial layer, final SDK locked in Phase 3 ADR) -> **Separate Wallet Spend PIN / Biometric Lock** & **1-Tap Hide Balance** privacy mode -> **Default-Offered Two-Part Sovereign Backup Kit** right during initial account creation (Part 1: 12-word Wallet Backup + 3-word verification check; Part 2: `NIP-49` password-encrypted `ncryptsec` QR/printable card; or `"No pen & paper right now — explore community first"` unlocking browsing immediately while keeping the wallet in **`Locked (Backup Required)`** state behind a **Hard Non-Skippable Wallet-Activation Gate** blocking **both Receive and Send**) -> **Zero-GPS Community Join** (In-Person Steward/Merchant QR Invite Scan, Neighbor Vouching, or Manual Community Directory -> **7-Field Public Directory Card** & Strictly Closed Pre-Join Lobby).
2. **Townsquare (Nostr Client) & Private E2EE Messaging:** Clear switcher between **Community Relay** (local circular-economy feed) and **International** (followed accounts on public relays), with fail-closed dual-scope publishing guardrails (zero 1-click private-to-public cross-posting/quote-reposting, mandatory confirmation before first-time public posts and public media, client-side EXIF stripping notice) and **NIP-17 / NIP-59 E2EE DMs**.
3. **Non-Custodial Wallet, Merchant POS & Scoped Merchant Staff Roles (`cashier_pos` + `shop_manager`):** Instant in-app Zaps, physical in-store merchant QR scan/pay (`BOLT11` / HTTPS `LNURL` / Spark address) with anti-swap payment-target verification, dual local-fiat + sats clarity, 1-Tap Hide Balance, built-in **Merchant POS** (unlocked for `Verified Merchant` role once wallet backup gate passes), and two scoped MVP shop staff roles: **Receive-Only Cashier POS (`cashier_pos`)** and **Shop Manager (`shop_manager`)**.
4. **Marketplace & Independent Merchant Discounts:** Peer-to-peer listings plus a dedicated **Merchant Mode** (operating under a decoupled Business Nostr Identity) uniting **Merchant POS**, **Manage Shop Staff** (`cashier_pos` & `shop_manager` pairing + 1-tap Owner revocation), and direct discount campaign & shop listing publishing (by Owner or delegated `shop_manager`, under Board-configurable anti-spam quotas) without a central approval bottleneck.
5. **Federated Classroom (Replacing Legacy External Workspace Dependency):** Mobile-first offline- and audio-friendly courses (supporting verified compressed audio, EXIF-stripped raster images, and flattened/sanitized static non-scripted PDFs) displaying **Verified Publisher Attribution** (Canonical Curriculum Publisher vs. Local Community Educator) with cryptographic educator signatures and **SHA-256** media integrity checks + a Notion-grade, structured block-based **Educator Studio** supporting local course authoring, curriculum translation without Notion, and automatic **`"Upstream lesson updated"`** sync/compare alerts.
6. **Community Board & Role System:** Multi-community switching, **7-Field Public Directory Cards** (Name, Welcome Summary, Approx. Member Count, Verified Merchant Count, Supported Languages, Local Currency, optional Public Classroom Preview) & Strictly Closed Pre-Join Lobby, role-adaptive surfaces (including `cashier_pos` and `shop_manager`), and transparent confidential moderation/appeal workflows over **NIP-17 / NIP-59 E2EE**.

### Explicitly Out of MVP (Reserved for Future Extension)
- **Chama** (community savings groups)
- **Sponsor Portal**
- **Coffee Corner** (live audio rooms)

*IA Extension Rule:* Primary navigation and role surfaces MUST remain uncluttered for the 6 MVP modules while reserving a clean "Community Extras" slot inside the Community Board / More drawer for post-MVP modules.

### Guiding Field Principles (Circular Economy Reality)
- **Thumb-First Mobile, Power-First Desktop:** Everyday community members and shopkeepers operate one-handed on mid/low-tier smartphones over unstable mobile data and bright outdoor light; educators and community stewards benefit from expansive desktop authoring and moderation workspaces.
- **Plain-Language Bitcoin & Nostr:** Surface human terms first (*"Money Recovery Words"*, *"Community ID Card"*, *"Community Space"*, *"Bitcoin Tip"*) with protocol details (`npub`, `ncryptsec`, `BOLT11`, `NIP-17`, `NIP-49`, `NIP-57`, relay URLs) tucked into expandable technical details.
- **Sovereignty & Shared-Phone Privacy Are Honest by Design:** Clearly separate local Bitcoin custody from Nostr social identity, protect mothers and merchants on shared family phones (Separate Wallet Spend PIN, 1-Tap Hide Balance, blind lock-screen notifications), never collect GPS location, and make explicit what stays on the local Community Relay versus what becomes permanently public on International Nostr relays.

---

## 1. Mobile-First & Desktop Information Architecture (IA)

### 1.1 Responsive Navigation Blueprint

> **Pre-Phase-3 Superseding Navigation Baseline:** The earlier 5-slot mobile thumb bar (`Townsquare | Market | Pay/Scan | Classroom | Wallet`) documented below is **superseded** by the locked **6-Tab Pubky-Style Mobile Icon-Only Dock + Desktop Sidebar** (`Home | Market | Classroom | Townsquare | Wallet | Settings`, plus reserved 7th slot `Workshop` for Release 1.1) specified in **[§6 Updated 6-Tab Shell & Feature Expansion UX Spec (Pre-Phase-3 Baseline)](#6-updated-6-tab-shell--feature-expansion-ux-spec-pre-phase-3-baseline)**. All security, role-isolation (`A1`–`A5`), privacy, and accessibility contracts established in §§1–5 carry forward unchanged into §6.

```mermaid
flowchart TD
    TopCtx["Persistent Community Context Anchor (Active Community + Currency + Relay Status)"]
    TopCtx --> MobileShell["Mobile Shell (Thumb-Zone Bottom Navigation)"]
    TopCtx --> DesktopShell["Desktop Shell (Persistent Left Rail + Contextual Detail Pane)"]

    MobileShell --> M1["Tab 1: Townsquare (Community / International + NIP-17 DMs)"]
    MobileShell --> M2["Tab 2: Marketplace (Listings + Merchant Deals)"]
    MobileShell --> M3["Center Action: Quick Pay / Scan QR (1-Tap In-Store POS)"]
    MobileShell --> M4["Tab 4: Classroom (Federated Courses + Offline Audio)"]
    MobileShell --> M5["Tab 5: Wallet (Hide-Balance Toggle + Receive + History + Backup Kit)"]
    MobileShell --> MTop["Top Utility Bar: Community Switcher + Notifications + Profile/Mode Drawer"]

    DesktopShell --> D1["Left Rail Top: Community Switcher & Join/Create Community"]
    DesktopShell --> D2["Primary Nav: Townsquare | Marketplace | Classroom | Wallet | Community Board"]
    DesktopShell --> D3["Role Workspace Switcher: Member | Merchant Mode | Shop Staff (Cashier POS / Shop Manager) | Educator Studio | Steward Desk"]
    DesktopShell --> D4["Utility Footer: Sync/Relay Health + Two-Part Backup Health + Language/Settings"]
```

#### Mobile Navigation Contract (Primary Everyday Surface)
- **Bottom Bar (5 Fixed Slots, Ergonomic Thumb Zone):**
  1. `Townsquare` — Community & International social feed + `NIP-17` E2EE Direct Messages entry.
  2. `Market` — Local peer listings & Verified Merchant Deals.
  3. **`Pay / Scan` (Elevated Center Quick Action)** — Single-tap launch directly into QR camera scanner (with immediate tabs for *Scan*, *Receive QR*, and *Paste Invoice*; if wallet is `Locked (Backup Required)`, routes directly into the Hard Non-Skippable Wallet-Activation Gate). Eliminates 2–3 taps at busy physical shop counters.
  4. `Classroom` — Federated & local courses, audio lessons, offline downloads.
  5. `Wallet` — Balance (local fiat + sats with **1-Tap Hide Balance** toggle, or `Locked (Backup Required)` activation banner until Part 1 completes), transaction history, receive/send, and **Two-Part Sovereign Backup Kit** health indicator.
- **Top Compact Header:**
  - `Inline-Start`: **Community Switcher Pill** (Active community avatar + name + chevron; opens Community Switcher & Community Board sheet).
  - `Inline-End`: **Notifications Bell** (unread count badge + non-color dot; OS lock-screen push alerts strictly obey **Zero-Content / Blind Wakeup** privacy per `SEC-P1-006`—showing generic `"New notification"` with zero satoshi amounts, sender names, or message snippets) and **Account / Role Avatar** (opens drawer containing Profile, **Switch to Merchant Mode**, **Cashier POS (`cashier_pos`)** or **Shop Manager (`shop_manager`)** [when paired], **Educator Studio**, **Steward Desk**, **Two-Part Backup Kit**, Offline Downloads, Language, and Settings).
- **Sticky Contextual Banner Slot (Below Header, Max 1 Visible at a Time):** Priority-ordered banner slot so mobile screens never stack multiple noisy alerts:
  1. Critical wallet/network alert (e.g., pending in-flight payment check).
  2. Offline / Community Relay disconnected notice.
  3. **Two-Part Sovereign Backup Kit** status nudge (surfaces `"Wallet Locked (Backup Required) — Finish 60s 12-word check to unlock Receive & Send"` if onboarding backup was skipped; reminds gently for Part 2 Nostr `NIP-49` ID Card backup).

#### Desktop Navigation Contract (Authoring, Merchandising & Governance Surface)
- **Persistent Left Sidebar (Collapsible to Icon Rail on Narrow Viewports):**
  - **Community Switcher** at top (shows joined communities, unread counts, local currency tag, and `+ Join / Launch Community`).
  - **Primary Modules:** `Townsquare`, `Marketplace & Deals`, `Classroom`, `Wallet`, `Community Board`.
  - **Role Workspace Section** (rendered only for granted roles):
    - `Merchant Mode (Owner)` (Built-in **Merchant POS**, **Manage Shop Staff** [`cashier_pos` & `shop_manager` pairing + 1-tap revocation], Discount Campaigns, Shop Listings, Business Profile & Payout Target)
    - `Cashier POS (cashier_pos — Receive-Only)` (Standalone minimal receive-only register view when device is paired as counter cashier; hides all spend, listing, discount, and admin surfaces)
    - `Shop Manager (shop_manager — POS + Listings & Deals)` (Receive-Only POS plus Shop Listings & Merchant Discount Campaign publishing/pausing on behalf of the verified shop; strictly hides spend keys, withdrawals, treasury totals, payout-address edits, and staff management)
    - `Educator Studio` (Course Builder, Adopt/Translate Canonical Curriculum, `"Upstream lesson updated"` Compare & Sync, Block Lesson Editor, Audio & Translation Manager)
    - `Steward Desk` (Reporter-Blind Moderation Queue, Merchant Verification Queue, QR Invite Generator & Revocation, Roles & Vouch Review, Community Rules & Relay Settings, Signed Audit Log)
  - **Footer Strip:** Relay/Connectivity status pill, Quick Pay / Receive button, Two-Part Backup Health indicator, Profile & Preferences.
- **Multi-Pane Adaptive Layout:**
  - *Townsquare / Market / Steward Desk:* Feed or queue list on inline-start pane + thread/detail/inspection inspector on inline-end pane.
  - *Educator Studio:* Collapsible Course Outline sidebar (`inline-start`) + distraction-free Block Canvas (`center`) + Lesson Settings / Translation Source or Mobile Low-Bandwidth Preview pane (`inline-end`).
- **Keyboard Shortcuts (Desktop Discoverable via `?`):** `G` then `T/M/C/W/B` for navigation, `/` to focus search or block command menu in Educator Studio, `N` for new post/lesson (context-aware), `Esc` to close dialogs and restore focus.

---

### 1.2 Multi-Community Switcher & Context Anchoring

To replace the legacy hardcoded 3-country architecture with self-service multi-community circular economies:
- **Community Context Anchor:** Every community switch updates four explicit contextual bindings visible to the member:
  1. **Active Community Relay** (scopes Townsquare Community tab, Classroom cohorts, and local Marketplace).
  2. **Default Display Fiat Currency** (e.g., `KSH`, `BIF`, `PKR`, `USD`, `EUR`, `ZAR`—member may override per personal preference).
  3. **Local Verified Merchant Directory & Deals Feed**.
  4. **Member's Active Role(s) in That Community** (a user can be a *Verified Merchant* in Community A and a *Resident/Neighbor* in Community B without privilege bleed!).
- **Strictly Closed Unjoined Preview Rule (`OQ-UX-03` / `SEC-P1-002`):** Selecting an unjoined community from the Community Directory **never** opens a read-only Townsquare feed or member roster. It opens only the canonical **7-Field Public Directory Card** (`Community Name`, `Welcome Summary`, `Approx. Member Count`, `Verified Merchant Count`, `Supported Languages`, `Local Currency`, and optional `Public Classroom Preview`) and **Strictly Closed Pre-Join Lobby** (Flow A, steps `A3`–`A5`).
- **Switching Feedback:** Switching joined communities triggers a polite screen-reader announcement (`"Switched to [Community Name]. Currency set to [KSH]."`), preserves wallet balance (since the non-custodial wallet is global to the user's separated wallet custody), preserves Hide Balance state, and resets any unsent community-scoped composer drafts with an explicit confirmation prompt if a draft is non-empty.
- **Self-Service Community Creation Entry (Community Board):** Eligible users can initiate *"Launch a New Community"* from the switcher drawer (guided wizard: Community Name, Welcome Summary, Primary Language(s), Local Currency, Join Policy `[Steward/Merchant QR Invite + Neighbor Vouching | Invite-Only (Steward Approval)]`—zero GPS options, Community Rules template, optional Public Classroom Preview selection, and Relay endpoint configuration).

---

### 1.3 Role-Adaptive Surfaces & Identity Decoupling

Carrying forward the validated circular-economy domain model (`LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:81`), `SEC-P1-001`, `SEC-P1-004`, and Phase 2 Decision **A1**, a member's **Personal Nostr Identity**, **Non-Custodial Wallet Seed**, **Business / Merchant Identity**, and **Scoped Merchant Staff Pairings (`cashier_pos` & `shop_manager`)** are strictly decoupled.

| Role (Per-Community Scoped) | Default Surface Access | Additional Role-Adaptive Surfaces | Visible Trust Indicator | Key UX Boundary / Guardrail |
|---|---|---|---|---|
| **Unjoined Visitor** | Onboarding flow, **7-Field Public Directory Card** (Name, Welcome Summary, Approx. Member Count, Verified Merchant Count, Supported Languages, Local Currency, optional Public Classroom Preview), **Strictly Closed Pre-Join Lobby**, Public Help | None | None | **Strictly closed pre-join:** Cannot view read-only feed, member roster, Marketplace listings, merchant details, or DMs. Sees ONLY `Community Name`, `Welcome Summary`, `Approx. Member Count`, `Verified Merchant Count`, `Supported Languages`, `Local Currency`, and optional `Public Classroom Preview`. |
| **New Member (Probation)** | Townsquare (Read + rate-limited post), Wallet *(active once Part 1 12-word backup check completes; otherwise `Locked (Backup Required)`)*, Marketplace (Browse + Buy), Open Classroom | None | `"New Member"` subtle tag (internal to stewards; non-stigmatizing) | Subject to progressive posting/listing rate limits (`rate-limited` state explains cooldown gently); cannot vouch for newcomers until probation clears; zero sats receivable/sendable until Wallet-Activation Gate passes (`A2`). |
| **Resident / Neighbor** | Full Townsquare (Community + International), `NIP-17` DMs, Wallet *(unlocked after Part 1 backup)*, Marketplace (Buy + P2P Sell), Open Classroom | Neighbor Vouching (rate-limited QR vouch for local newcomers) | Optional community membership badge | Peer listings labeled `"Member Listing"` (never styled like a Verified Merchant); vouching subject to monthly quota and accountability linkage. |
| **Program Participant** *(e.g., Bitcoin Babies)* | All Resident surfaces + Program Announcements | Cohort-gated Classroom tracks, Cohort discussion threads | Cohort badge (visible only inside Community Relay, **never** leaked to International profile or public `kind: 0`/`3`) | Privacy default prevents exposing program/beneficiary status or individual aid/grant disbursements on global public relays or public feeds. |
| **Verified Merchant (Owner)** | All Resident surfaces + **Merchant Mode Switcher** (separate Business Nostr Identity) | **Merchant Mode (Owner):** Built-in **Merchant POS**, **Manage Shop Staff** (`cashier_pos` & `shop_manager` pairing + 1-tap revocation), Discount Campaign Publisher, Shop Listings, Business Profile & Payout Target | System-controlled Steward-signed **Verified Merchant Badge** (business name + verification status) | Operates under distinct Business Identity decoupled from Personal Identity; badge rendered outside editable display name; payment target cryptographically bound (`SEC-P1-004`); wallet must pass Hard Wallet-Activation Gate before enabling POS payouts (`A2`). |
| **Cashier / Shop Staff (`cashier_pos` — MVP)** | Dedicated minimal **Receive-Only Cashier POS** surface paired to the verified Business Identity | Live sale keypad (local fiat/sats), verified store checkout QR/invoice generator, live `"Payment Received!"` confirmation & current-shift incoming receipt view | Persistent **`Receive-Only POS`** header badge + Verified Shop Name | **Strict receive-only isolation (`A1` / `OQ-UX-07`):** Zero access to store spend keys/wallet seed, withdrawals/sends, treasury totals, Business root `nsec`, payout-address edits, Marketplace listing/discount CRUD, or shop admin/staff controls. Instantly revocable in 1 tap by Merchant Owner without touching store treasury. |
| **Shop Manager (`shop_manager` — MVP)** | Dedicated **Shop Manager** workspace paired to the verified Business Identity | Full **Receive-Only POS** (checkout QR/invoice generation & live confirmations) **PLUS** create/edit/pause/reuse shop **Marketplace Listings** & **Merchant Discount Campaigns** on behalf of the verified shop | Persistent **`Shop Manager · No Spend Access`** header badge + Verified Shop Name | **Strict zero-spend & non-admin isolation (`A1` / `OQ-UX-07-FOLLOWUP`):** Strictly **zero** access to store spend keys/wallet seed, withdrawals/sends, treasury totals, Business root `nsec`, **payout-address edits** (auto-attaches Owner's locked verified target), or **staff management / revocation**. Instantly revocable in 1 tap by Merchant Owner without touching store treasury. |
| **Educator *(Canonical Publisher or Local Educator)*** | All Resident surfaces + **Educator Studio** | Course/Module/Lesson block editor, **Adopt & Translate Canonical Curriculum**, automatic **`"Upstream lesson updated"`** 1-tap side-by-side compare & republish, Audio recorder/uploader, Flattened Static PDF handout attachment, Multi-language & RTL translation manager, Draft/Publish controls | Protected **Canonical Curriculum Publisher** OR **Verified Local Educator** attribution badge | Cryptographically signed lesson snapshots + SHA-256 media integrity (`SEC-P1-005`); draft lessons isolated from learners until explicit `Publish`; local adaptations preserve upstream attribution cleanly and never overwrite drafts silently on upstream updates (`A4`). |
| **Community Steward / Moderator** | All Resident surfaces + **Steward Desk** | Reporter-Blind Moderation Queue (`NIP-17` / `BUD-09`), Merchant Verification Queue, **QR Invite Generator & Revocation**, Vouch/Role Manager, Community Rules, Merchant Quota Settings & Relay Settings, Signed Immutable Audit Log | **Community Steward Badge** (Community-scoped only, verified against pinned community authority key) | High-impact actions require confirmation dialog + reason code; **strictly reporter-blind in ALL cases** (zero single-steward de-anonymization per `OQ-007`); **cannot access, recover, or freeze any member's non-custodial wallet**. |

---

### 1.4 Stack-Agnostic Semantic Design Token Contract

All visual decisions are expressed as semantic contracts (not CSS/toolkit names) to enforce accessibility, scope clarity, shared-device privacy, and RTL readiness across Phase 3+ implementations:

| Token Category | Semantic Token Name | Purpose & Observable Behavioral Rule |
|---|---|---|
| **Scope Identity** | `scope.community.accent` + `scope.community.icon` | Anchors **Community Relay** surfaces (warm community hue + local/house/group icon + explicit text label `"Community"`). Never relies on color alone. |
| **Scope Identity** | `scope.international.accent` + `scope.international.icon` | Anchors **International** public relay surfaces (distinct high-contrast cool hue + globe icon + explicit text label `"International · Public Worldwide"`). |
| **Trust & Verification** | `trust.verifiedMerchant` | Dedicated system badge styling + checkmark-storefront icon; prohibited inside free-text user display names. |
| **Trust & Verification** | `trust.publisherCanonical`, `trust.publisherLocalEducator`, `status.upstreamUpdated` | Protected Classroom attribution badges distinguishing **Canonical Curriculum Publishers** (e.g., *Bitcoin Babies* shield-book icon) from **Verified Local Educators** (educator icon + community tag), plus non-color sync-arrow badge + text (`"Upstream lesson updated"`) in Educator Studio (`A4`). |
| **Trust & Verification** | `trust.unverifiedWarning` | High-visibility caution badge + alert icon for unverified external payment targets, payment-target changes, unverified International DMs, or unverified P2P sellers. |
| **Role & Privacy** | `role.cashierReceiveOnly`, `role.shopManager`, `privacy.balanceHidden`, `wallet.lockedBackupRequired` | `role.cashierReceiveOnly` anchors a persistent `"Receive-Only POS"` lock pill; `role.shopManager` anchors a persistent `"Shop Manager · No Spend Access"` badge; `privacy.balanceHidden` renders masked balance (`••••`) + eye-off icon + accessible toggle label (`"Balance hidden — activate to show"`); `wallet.lockedBackupRequired` renders a non-color lock icon + `"Wallet Locked (Backup Required)"` banner until Part 1 12-word + 3-word check passes (`A2`). |
| **Monetary & Action** | `action.payPrimary`, `status.settled`, `status.pending`, `status.failed` | High-contrast payment confirmation, pending lock (prevents double-tap), settled receipt, and safe failure states—each paired with distinct icon + text. |
| **Moderation & Safety** | `safety.contentWarning`, `safety.destructive`, `safety.stewardNotice`, `safety.exifStripped` | Clear distinction between reversible caution states, high-impact destructive confirmations, and calm inline EXIF-removal trust cues on media uploads. |
| **Contrast & Legibility** | `contrast.textNormal (>= 4.5:1)`, `contrast.uiAndLarge (>= 3.0:1)`, `surface.qrQuietZone` | High-contrast QR surface strictly forces light background + dark modules with mandatory quiet zone regardless of dark-mode preference (outdoor scanner & printable `NIP-49` backup card reliability). |
| **Touch & Spatial** | `touch.targetMin (>= 44px / 48px mobile POS)`, `layout.direction (logical inline-start/end)` | Prevents mis-taps on low-end screens; enforces native mirroring for RTL locales (`ur`). |
| **Motion** | `motion.standard`, `motion.reduced (instant/crossfade 0ms)` | Honors OS reduced-motion preference across all sheets, tabs, live feed inserts, and Zap feedback. |

---

## 2. Core End-to-End User Flows

### 2.1 Flow A: 1-Step Onboarding, Default-Offered Two-Part Sovereign Backup Kit, Hard Wallet-Activation Gate & Zero-GPS Join

```mermaid
flowchart TD
    A0["Entry: Language Selector (en / fr / sw / ur) + Start Fresh vs Restore"]
    A0 -->|Start Fresh| A1["1-Step Local Creation: Separated Bitcoin Wallet Seed + Separated Nostr Identity Keypair"]
    A0 -->|Restore| A1R["Independent Restore: Wallet 12 Words AND/OR NIP-49 ncryptsec QR Card or External Signer"]
    A1 --> A2["Set Separate Wallet Spend PIN / Biometric Lock + Hide-Balance Option + Optional Display Name"]
    A1R --> A2R["Set Local Wallet Spend PIN / Biometric Lock + Hide-Balance Option"]
    A2R --> A3
    A2 --> A2B["Default-Offered Onboarding Two-Part Sovereign Backup Kit (~60s Default Path)"]
    A2B -->|"Primary (Pen & Paper Ready)"| A2W["Part 1: 12-Word Wallet Backup + 3-Word Verification Check -> Wallet 100% Live"]
    A2W --> A2N["Part 2 (Offered Immediately): NIP-49 Password-Encrypted ncryptsec QR Card (Zero Wallet Access)"]
    A2N --> A3
    A2B -->|"Secondary: No pen & paper right now — explore community first"| A2L["Wallet Stays Locked (Backup Required) — Nostr / Townsquare / Classroom / Directory Unlocked"]
    A2L --> A3
    A3["Zero-GPS Community Join Gate: Choose Admission Method"]
    A3 -->|Primary: In-Person QR| A4Q["Scan Steward / Verified Merchant Short-TTL Invite QR (or Enter Code)"]
    A3 -->|Primary: Neighbor Vouch| A4V["Show Personal Digital ID QR for Established Neighbor WoT Vouch"]
    A3 -->|Fallback: Directory| A4D["Manual Community Directory -> 7-Field Public Directory Card -> Strictly Closed Lobby"]
    A4Q --> A5["Community Rules Summary & Explicit Agree + Join"]
    A4V --> A5
    A4D -->|Scan QR / Vouch / Request Admission| A5
    A5 --> A6["Land in Townsquare (Community Relay) — 100% Live If Backed Up, OR Wallet Locked Banner"]
    A6 -->|"Any Receive / Send / Zap / Funding / POS While Locked"| A7G["Hard Non-Skippable Wallet-Activation Gate (12-Word + 3-Word Check -> Unlocks Wallet)"]
```

#### Step-by-Step UX & State Transitions
1. **Language & Path Selection (`A0`):**
   - Language selector appears *before* any onboarding copy (auto-suggests OS locale with 1-tap switching for `en`, `fr`, `sw`, `ur`; switching to `ur` immediately flips layout to RTL).
   - Two clear actions: Primary `"Get Started (1-Step Account)"` and Secondary `"Restore Existing Wallet or Community ID"`.
   - **Independent Restore Path (`A1R`):** Because wallet and identity keys are separated (`OQ-UX-01`), Restore clearly supports recovering **(a) Bitcoin Wallet (12 Recovery Words)**, **(b) Community / Nostr ID (scan `NIP-49` `ncryptsec` QR card + enter passphrase, or connect external OS/hardware signer)**, or both in a guided 2-step checklist—ensuring zero accidental loss of either Bitcoin funds or Merchant/Classroom reputation when switching phones.
2. **Instant Separated Key Provisioning & Shared-Phone Privacy Setup (`A1` -> `A2` — Resolves `OQ-UX-01` & `SEC-P1-001`):**
   - Tapping `"Get Started"` provisions **two strictly separated local secrets** inside the device's hardware-backed OS keystore/enclave baseline (`loading` state: `"Creating your private Bitcoin Wallet and Community ID on this device..."`):
     1. **Bitcoin Wallet Root Seed (12 words):** Isolated strictly inside the non-custodial wallet vault; **never** exposed to Nostr signing, social feeds, or external Nostr clients.
     2. **Nostr Identity Keypair (`npub` / `nsec`):** Isolated strictly for Townsquare, Community Relay auth, Marketplace, and Classroom; compromising or exporting a Nostr key **cannot** access or spend Bitcoin funds.
   - **Storage Hygiene Invariant (`SEC-P1-001`):** Never requests email/password, never stores keys in browser `localStorage`/`sessionStorage`, and never encrypts keys in cloud databases with UID-derived keys.
   - **Separate Wallet Spend PIN / Biometric Lock:** Immediately configures a **Wallet Spend PIN** (6-digit PIN + optional OS biometric unlock, strictly independent of the phone's screen unlock, with short inactivity auto-lock). Plain-language copy: *"Protects your Bitcoin on shared family phones. Required before sending money or viewing Recovery Words. Nobody can reset this PIN for you."*
   - **1-Tap Hide Balance & Optional Profile Setup:** Offers a clean toggle (`"Hide my Bitcoin balance by default on home screens"` — recommended for shared family phones) alongside an optional Display Name and optional profile photo (displaying `"Location & camera details automatically removed before upload"` via client-side EXIF stripping; if no profile photo is set, falls back cleanly to a deterministic non-identifying avatar).
3. **Default-Offered Two-Part Sovereign Backup Kit & Hard Non-Skippable Wallet-Activation Gate (`A2B` -> `A2W`/`A2N`/`A2L`/`A7G` — Policy A2, Resolves `OQ-UX-01` & `OQ-UX-02`):**
   - **Offered Directly During Initial Account Creation (`~60s` Default Path):** Immediately after `A2`, onboarding presents the unified **Two-Part Sovereign Backup Kit** checklist (`"0 of 2 Saved"` -> `"2 of 2 Protected"`) with simple visual cards and **localized audio guidance (`en`, `fr`, `sw`, `ur`)** explaining why the two keys are separate (*"1. Your Money Words protect your Bitcoin. 2. Your Community ID Card protects your profile, shop badge, and courses."*).
     - **Default Primary Action (`"Back Up Now (~60 seconds)"`):** Users who have pen and paper ready complete **Part 1 (12-Word Wallet Backup + 3-word check)** and are immediately offered **Part 2 (`NIP-49` password-encrypted Nostr ID card)**, finishing onboarding with **100% live wallet & community functionality immediately**.
     - **Explicit Secondary Action (`"No pen & paper right now — explore community first"`):** Lets newcomers who do not have pen & paper on hand skip directly into Zero-GPS Community Join, Townsquare, Classroom, Marketplace browsing, and Community Directory exploration immediately, while placing the wallet strictly into **`Locked (Backup Required)`** state (`wallet.lockedBackupRequired`).
   - **Hard Non-Skippable Wallet-Activation Gate (Supersedes Old `$5–$20` Tier-2 Balance Threshold — Zero Sats Receivable Unbacked-Up):**
     - While the wallet is in **`Locked (Backup Required)`** state, the client **hard-blocks BOTH Receive AND Send**—including generating Receive QRs/invoices, receiving LNURL/Spark wallet funding, sending/receiving in-app Zaps, paying Merchant QRs, and activating Built-In Merchant POS. **Zero sats can ever be received or held unbacked-up.**
     - Attempting any blocked Receive/Send/Zap/funding/POS trigger (or tapping the persistent `"Wallet Locked (Backup Required)"` banner in Wallet or the sticky contextual banner slot) launches the **Hard Non-Skippable Wallet-Activation Gate** (`A7G`), which requires completing the Part 1 12-word backup + interactive 3-word verification check (**never** bypassable via a simple checkbox alone) before transitioning the wallet to `Active (Protected ✓)`.
   - **Part 1 — Wallet Recovery Phrase (12 Words — Protects Your Bitcoin):**
     - **Wallet Backup Ceremony UX:**
       - Requires **Wallet Spend PIN / Biometric re-auth** before revealing words on any subsequent access outside the just-authenticated initial PIN setup session.
       - Enables **OS screenshot & screen-recording block** (screenshot-deterrent surface protection) and **disables clipboard copy** of recovery words to prevent clipboard snooping by other installed apps.
       - Displays 12 numbered BIP-39 words in 2 clean columns with **strict LTR isolation** (even in Urdu RTL mode), paired with visual + local-language audio warning: *"Write these 12 words on paper and keep them hidden. Never take a photo, never save to cloud, and NEVER share with anyone—even Community Stewards or Support."*
       - Interactive **3-Word Verification Check** confirms accurate transcription before unlocking the wallet and marking Part 1 `Protected ✓`.
       - *Honest Recovery-Bundle Status (`SEC-P1-007`):* Displays a quiet `"Wallet state backup: Encrypted & Synced"` status indicator (plus honest plain-language guidance on Spark unilateral-exit fees/small balances) without exposing cryptographic jargon or locking Phase 3 storage vendors.
   - **Part 2 — Nostr Identity Backup (`NIP-49` Password-Encrypted `ncryptsec` QR / Printable Card — Protects Social, Merchant & Classroom Identity):**
     - Offered directly after Part 1 during initial onboarding (with a gentle `"Save ID Card Later"` option if the user cannot print/save the card immediately; always accessible from the Backup Kit checklist and strongly nudged after joining a community, earning a Verified Merchant / Shop Manager / Educator role, or completing Classroom lessons).
     - **Hard Separation Invariant:** Part 2 **never** reads, displays, or exports Bitcoin Wallet seed material.
     - **Guided 3-Step Flow:**
       1. *Create Backup Passphrase:* User sets a memorable passphrase (with localized audio tip: *"Choose 3–4 easy-to-remember words, different from your Wallet PIN. Keep them safe—this locks your Community ID Card"*).
       2. *Generate `NIP-49` Encrypted Card:* Client generates a password-encrypted **`ncryptsec` QR & Printable Sovereign ID Card** displaying: Community Member Display Name, public `npub` preview, high-contrast dark-on-light QR with mandatory quiet zone (`surface.qrQuietZone`), LTR-isolated `ncryptsec1...` string, and an unmistakable label: **`"Community ID Backup (Encrypted) · Contains NO Bitcoin"`**.
       3. *Save & Verify:* User saves/prints the card offline (or stores the card on a secondary safe medium) and confirms their passphrase once to mark Part 2 `Protected ✓`.
4. **Zero-GPS Community Join & Strictly Closed Pre-Join Lobby (`A3` -> `A5` — Resolves `OQ-UX-03` & `SEC-P1-002`):**
   - **Hard Privacy Invariant:** **GPS / device geolocation is completely removed** from onboarding, discovery, and access control. The app never requests OS location permissions for community admission and never collects, logs, stores, or publishes GPS coordinates or fine geohashes.
   - **Path 1 (Primary): In-Person Steward / Merchant QR Invite Scan (`A4Q`):**
     - Member scans a time-limited, single-use or bounded cryptographic invite QR (`NIP-43` claim) displayed in person by a Community Steward or Verified Merchant at clinics, meetups, or physical shops (with manual invite-code typing fallback for damaged cameras).
     - Shows explicit `loading` validation state (`"Verifying invite with [Community Name]..."`) followed by an instant validation card: `"Valid invite for [Community Name] · Role: [Resident / Program Participant]"`.
   - **Path 2 (Primary): Neighbor Vouching (`A4V`):**
     - Newcomer taps `"Get Vouched by a Neighbor"` to display their personal **Digital ID QR (`npub` only — zero wallet info)**.
     - An established, non-probationary neighbor scans the QR and submits a signed, rate-limited Web-of-Trust vouch (`"Vouching for [Display Name] to join [Community Name]"`).
     - Live `loading` / progress status updates clearly (`"Waiting for neighbor vouch..."` -> `"Vouch received from [Neighbor] — Welcome!"` or `"1 of 2 neighbor vouches received"` if the community policy requires 2-of-N).
   - **Path 3 (Fallback): Manual Community Directory -> Strictly Closed Pre-Join Lobby (`A4D`):**
     - Newcomer manually searches or selects their town/community from the public directory (zero GPS sorting/collection).
     - **Canonical 7-Field Public Directory Card (Matching `PHASE_2_INTEGRATION_CONTRACTS.md` §0.2.1):** Every unjoined community card displays **ONLY** these 7 safe public fields:
       1. **`Community Name`**
       2. **`Welcome Summary`**
       3. **`Approx. Member Count`** *(aggregate integer/bucket only—zero member list)*
       4. **`Verified Merchant Count`** *(aggregate integer only—zero merchant personal info)*
       5. **`Supported Languages`** *(e.g., `EN`, `SW`, `FR`, `UR`)*
       6. **`Local Currency`** *(e.g., `KSH`, `BIF`, `PKR`, `USD`)*
       7. **`Public Classroom Preview`** *(optional — only explicitly public Class A sample lessons, if enabled by the community)*
     - **Strictly Closed Pre-Join Lobby:** Tapping a directory card enters a **Strictly Closed Pre-Join Lobby** (`permission-denied` isolation from private spaces: **no read-only Townsquare feed, no member roster, no private posts, no Marketplace listings, no DMs**). Displays the **7-Field Public Directory Card** summary, Community Rules preview, and clear admission CTAs: `"Scan Steward / Merchant QR"`, `"Show My ID QR for Neighbor Vouch"`, or `"Request Steward Admission"` (rate-limited).
   - **Community Consent (`A5`):** Displays Community Name, local fiat currency, supported languages, Steward verification notice, and 3–5 bullet **Community Rules Summary** with an explicit `"Agree & Join Community"` CTA.

---

### 2.2 Flow B: Townsquare "Community vs. International" Switching, Safe Dual-Scope Publishing & Private E2EE Messaging

```mermaid
flowchart TD
    B1["Townsquare Header: Segmented Scope Switcher + NIP-17 DMs Entry"]
    B1 --> B2["Scope 1: Community Relay (Active Community Name + Local Icon)"]
    B1 --> B3["Scope 2: International (Public Worldwide + Globe Icon)"]

    B2 --> B4["Tap Compose (+) — Always Defaults to Local Community"]
    B3 --> B4

    B4 --> B5["Composer Opens with Persistent Scope Banner + Scoped Submit Label"]
    B5 --> B6{"Target Scope?"}
    B6 -->|Community Relay| B7C["Attach Optional Media (Client-Side EXIF Stripped Notice + Class B-1 Auth-Gated Media)"]
    B7C --> B8C["Submit: Post to Community Name (NIP-70 Protected + NIP-29 h Tag — Fail-Closed Firewall)"]

    B6 -->|International Public| B7W["Persistent High-Contrast Public Worldwide Warning Banner"]
    B7W --> B7M{"First-Time Public Post OR Media Attached?"}
    B7M -->|Yes| B7G["Mandatory Public-Exposure Confirmation Gate (Explicit Confirm Required)"]
    B7M -->|No| B8I["Submit: Post Publicly (International)"]
    B7G --> B8I
    B8I --> B9I["Client-Side EXIF Stripped -> Broadcast to Public Relays -> Auto-Reset Composer Default to Local"]
```

#### Anti-Leak Guardrails, Media Hygiene & Private Messaging Rules (`SEC-P1-003`, `SEC-P1-005`, `SEC-P1-008`)
1. **Unambiguous Feed Context & Safe Default Reset:**
   - Top segmented control displays exact active community name (e.g., `[House Icon] Kibera Community`) vs. `[Globe Icon] International · Public`.
   - Distinct semantic header tint + icon + label (`scope.community.*` vs. `scope.international.*`) persists while scrolling so users can never confuse a local neighborhood thread with global Nostr.
   - Composer **always defaults to Local Community** and automatically resets back to Local Community whenever navigating away from International or after submitting a post—preventing slip-of-the-thumb exposure.
   - Each scope maintains independent scroll position, filter chips (in Community: `All`, `Announcements`, `Merchant Deals`, `Questions`; in International: `Following`, `Other Communities`), and unread indicators.
2. **Scope-Locked Composer & Zero 1-Click Private-to-Public Cross-Posting (`SEC-P1-003`):**
   - The submit CTA **never** says generic `"Post"`. It always echoes the exact destination:
     - `"Post to [Kibera Community]"`
     - `"Post Publicly (International)"`
   - **Hard Ban on Private-to-Public Cross-Posting & Quote-Reposting:** Every post or reply on a **Community Relay** or **Cohort** strictly omits any `"Cross-Post to International"`, `"Share to Public"`, or `"Quote on International"` action. Replying to or quoting a local post is permanently locked to the originating Community Relay / Cohort (backed by the fail-closed client relay-routing firewall enforcing `NIP-70` `["-"]` + `NIP-29` `h` tags so local events can never serialize to public relays).
   - Composer opened from inside a local Cohort, Classroom Q&A, or Merchant Discount flow locks scope to Community Relay (or Cohort) with a read-only lock icon explaining why it cannot be sent to International relays.
3. **Mandatory Confirmation Gate for First-Time Public Posts & Public Media (`SEC-P1-003`):**
   - Entering or switching a composer to **International · Public** immediately displays a persistent high-contrast warning banner:
     > *"Public Worldwide: Anyone on the internet can read this permanently. Never post home addresses, phone numbers, clinic schedules, or photos of children."*
   - **Mandatory Confirmation Sheet:** A blocking confirmation dialog triggers automatically before:
     1. A user's **first-time International public post**, AND
     2. **Every International post that includes attached media** (explicitly confirming public Blossom hosting and permanent worldwide visibility).
4. **Client-Side EXIF Stripping Notice & Strict Media Classes (`SEC-P1-005`):**
   - Every media attachment composer (Townsquare, Marketplace, Merchant Deals, Profile, Classroom) strips EXIF/IPTC/XMP metadata (GPS coordinates, camera serial, timestamps) **client-side prior to hashing/encryption** and renders a calm inline trust notice (`safety.exifStripped`):
     > *"Location & camera details automatically stripped before upload."*
   - Enforces `INT-03` safe MIME allowlists (safe raster images & approved audio in Townsquare/Marketplace, plus flattened/sanitized static non-scripted PDFs in Classroom Flow E only; SVG, HTML, JS, active/scripted PDFs, video, and executables are strictly rejected in MVP with an accessible field error).
   - **Hybrid Blossom Private Media (`A3`):** Visibly distinguishes private media handling across **Class B-1 (Auth-Gated Community Blossom, no-mirror)** for local Townsquare, Marketplace, and Merchant photos (`NIP-42`/`BUD-11` auth required on `GET` & `PUT`, auto-mirroring strictly disabled, enabling local Steward moderation & `INT-06` scanning) versus **Class B-2 (Client-Side E2EE Media, no-mirror)** for 1:1 `NIP-17`/`NIP-59` DMs and confidential `NIP-56` reports (client-side `NIP-44`/AEAD encrypted after EXIF strip and prior to upload, auto-mirroring strictly disabled), whereas Class A International media triggers the public-media confirmation gate above.
5. **Scope-Separated Profiles & Social Graph Clarity (`SEC-P1-003`):**
   - Profile settings clearly separate **Local Community Profile** (local nickname, cohort/program badge, neighbor contacts—strictly confined to the authenticated Community Relay) from optional minimal **Public International Profile** (`kind: 0` / `kind: 3` / `kind: 10002` never sync local member rosters or private community relay URLs to public relays).
   - Honest protocol cues clarify: Community Relay posts are *"Moderated by local Community Stewards (avoid sharing sensitive medical/ID records in group feeds)"*, while International posts are *"Permanent on public Nostr relays; local Stewards cannot delete them."*
6. **Private Direct Messages Strictly Over `NIP-17` / `NIP-59` E2EE (`SEC-P1-003`, `SEC-P1-008`, `SEC-P1-010`):**
   - All 1:1 DMs (neighbor-to-neighbor, customer-to-merchant, steward-to-member) strictly use **NIP-17 / NIP-59 Gift-Wrapped End-to-End Encryption** (hiding content AND sender/recipient metadata from relay operators; legacy `NIP-04` is strictly prohibited).
   - Every DM thread header displays a calm non-color lock indicator (`"Encrypted private chat (NIP-17)"`).
   - **First-Contact Impersonation Shield:** When an unverified International pubkey sends a DM, the thread opens behind an explicit caution header (`trust.unverifiedWarning`): *"Outside your community · Unverified account. Never share Recovery Words or send unverified payments."* paired with immediate `Block` and `Report` actions.

---

### 2.3 Flow C: In-Store Merchant QR Payment, Built-In Merchant POS, MVP Merchant Staff Roles (`cashier_pos` + `shop_manager`) & In-App Zaps

```mermaid
flowchart TD
    C0["Trigger: Bottom Bar Quick Pay / Scan QR (Balance Masked if Hide-Balance Active)"]
    C0 --> C0B{"Wallet Locked (Backup Required)?"}
    C0B -->|Yes| C0G["Hard Non-Skippable Wallet-Activation Gate (12-Word + 3-Word Check Required Before Any Receive or Send)"]
    C0G --> C1
    C0B -->|No| C1["QR Scanner (Camera + Torch + Paste Invoice + Switch to Receive)"]
    C1 --> C2["Decode BOLT11 / HTTPS LNURL / Spark Address"]
    C2 -->|Invalid, Expired, or Plaintext HTTP LNURL| C2E["Recoverable Error Card: Unsafe or Expired QR — Ask Merchant for Fresh QR"]
    C2 -->|Valid| C3["Anti-Swap Payment Review Sheet: Verified Merchant Badge + Local Fiat + Sats + Fee Cap + Rate Age"]
    C3 -->|Offer Amount Mismatch OR Target Changed| C3W["High-Visibility Anti-Swap Warning: Verify Shopkeeper & Exact Amount"]
    C3 -->|Zero-Amount Invoice| C3A["Fiat/Sats Keypad Entry (1-Tap Unit Flip)"]
    C3A --> C3
    C3W --> C4
    C3 --> C4{"High-Value, Unverified External, Comment/DM Invoice, or Duplicate Within 2m?"}
    C4 -->|Yes| C4F["Extra Friction: Explicit Warning + Separate Wallet Spend PIN / Biometric Re-Auth"]
    C4 -->|No| C5["Deliberate Confirm Action: Pay X sats (Local Fiat)"]
    C4F --> C5
    C5 --> C6["In-Flight Lock State (Buttons Disabled — Anti-Double-Spend)"]
    C6 -->|Confirmed Settled| C7S["Sunlight-Readable Merchant-Verifiable Receipt + Audio Chime"]
    C6 -->|Definite Route/Balance Failure| C7F["Safe Failure Card (Balance Unchanged) -> Retry or Adjust"]
    C6 -->|Network Dropped Mid-Flight| C7P["Pending Verification State: Do NOT Pay Again — Auto-Reconciles on Reconnect"]
```

#### Sub-Flow C1: In-Store Merchant QR Scan & Pay (Anti-Swap & Shared-Phone Safe)
- **Hard Wallet-Activation Gate & Shared-Phone Privacy (`A2`, `SEC-P1-001`):**
  - If the member deferred onboarding backup (`"No pen & paper right now — explore community first"`), tapping `Pay / Scan`, `Receive`, `Zap`, or wallet funding enters the **Hard Non-Skippable Wallet-Activation Gate** (`C0G`) blocking both Receive and Send until the 12-word + 3-word verification check completes.
  - On Wallet and Quick-Pay surfaces, tapping the eye-toggle instantly masks total wallet balance (`••••`) to protect mothers and shopkeepers from shoulder-surfing on shared phones. (The Payment Review Sheet always displays the exact outgoing payment amount clearly so users never sign blind.)
  - Spending above the user's micro-limit, paying an unverified/changed target, or unlocking after short inactivity requires the **Separate Wallet Spend PIN / Biometric Lock**.
- **Fiat + Sats Clarity Contract:**
  - Every monetary screen displays **both** Local Fiat (primary large numeral, e.g., `KSH 450`) and exact Sats (`3,210 sats` secondary numeral, or user-swappable primary unit).
  - Always displays **Exchange Rate Freshness** (e.g., *"Rate synced 3m ago"*). If cached rate is older than 60 minutes (flaky network), shows a clear amber badge + icon: *"Offline rate (2h old) — confirm exact sats with merchant."*
- **Cryptographic Anti-Swap & Merchant Verification (`SEC-P1-004`):**
  - **Verified Merchant Binding:** If the scanned QR / HTTPS LNURL / Spark address matches a Steward-signed **Verified Merchant** payment target in the active community, the review sheet displays the protected **Verified Merchant Badge**, Registered Shop Name (derived from the cryptographic Merchant Role/Badge—never mutable reply text), and Community tag.
  - **Strict TLS / Plaintext Rejection:** Plaintext `http://` LNURL endpoints are automatically rejected (`C2E`) with a plain-language safety notice.
  - **Payment-Target Change Alert:** If a verified merchant's registered payout target (`lud16` / Spark address) recently changed, surfaces an explicit warning (`C3W`): *"This shop's payment address recently changed — confirm directly with the shopkeeper before paying."*
  - **Offer Amount-Mismatch Guard:** When launched from a Merchant Discount card, automatically compares the decoded invoice amount against the advertised deal price and flags any mismatch loudly before payment can proceed.
  - **Unverified / Out-of-Band Payment Warning:** External recipients or invoices pasted from untrusted comments/DMs display `trust.unverifiedWarning`: *"Unverified recipient — never pay invoices posted in replies or DMs without checking in person."*
- **Anti-Scam & Double-Pay Friction (Non-Negotiable):**
  - **Duplicate Invoice Guard:** Same invoice/amount to same recipient within 120 seconds triggers explicit double-payment confirmation.
  - **Flaky-Network Ambiguity Protection (`C7P`):** If network drops right after broadcast, transitions to persistent **`Pending Verification`**—NEVER a generic `"Failed, try again"` button that causes double-spends! Displays: *"Checking if payment went through. Do not pay again until status updates."* with manual `"Re-check Status"` and automatic reconnect reconciliation.
- **Sunlight-Readable Merchant Receipt (`C7S`):**
  - Displays oversized status checkmark + text `"Paid"`, Local Fiat + Sats paid, Business Name, timestamp, and short verification code readable at arm's length outdoors.

#### Sub-Flow C2: In-App Zaps (Townsquare / Classroom / Marketplace)
- If the wallet is still `Locked (Backup Required)`, tapping Zap routes directly into the **Hard Non-Skippable Wallet-Activation Gate** (`A2`) before any Zap can be sent or received.
- Once unlocked, tapping the Zap button on a post/lesson opens a compact bottom sheet (mobile) or popover (desktop) with 3–4 customizable presets showing **both sats and local fiat equivalent** (e.g., `21 sats (~KSH 3)`, `100 sats (~KSH 14)`, `500 sats (~KSH 70)`, `Custom`) + optional short appreciation note.
- Presets below user's Quick-Zap limit confirm in 1 deliberate tap (`"Send 100 sats Zap"`); amounts above threshold route through full confirmation + Separate Wallet Spend PIN / Biometric Lock.
- Displays pending -> settled indicator on the post; if network drops mid-flight, transitions to persistent **`pending-verification`** (do NOT re-zap) and auto-reconciles on reconnect; definite Zap failures never auto-retry silently without user visibility.

#### Sub-Flow C3: Member Receive, Built-In Merchant POS & Two MVP Merchant Staff Roles (`cashier_pos` + `shop_manager` — Policy A1, Resolves `OQ-UX-07-FOLLOWUP`, `SEC-P1-004`)
- **Member Receive:** 1-tap from Wallet or Quick-Pay tab (**gated by the Hard Non-Skippable Wallet-Activation Gate if wallet is still `Locked (Backup Required)`—zero sats receivable before 12-word + 3-word verification completes**); once unlocked, displays high-contrast QR (strictly forced dark-on-light quiet zone `surface.qrQuietZone`), Lightning/Spark receive copy button, and optional `"Set Amount"` toggle (Fiat or Sats), while honoring 1-Tap Hide Balance on the header.
- **Built-In Merchant POS (Merchant Owner Mode — Unlocked by `Verified Merchant` Role):**
  - Automatically unlocked inside **Merchant Mode** (separate Business Nostr Identity) once a Community Steward issues the shop's cryptographic `Verified Merchant` role AND the owner's wallet has passed the **Hard Non-Skippable Wallet-Activation Gate** (`A2`).
  - Features an oversized outdoor-readable keypad (`>= 48px` targets) defaulting to local fiat currency -> generates an instant customer-facing checkout QR/invoice cryptographically bound to the verified shop -> triggers a clear audio chime + high-contrast `"Payment Received!"` banner and logs to the merchant's daily local shift ledger (exportable summary, zero custodial lock-in).
- **Owner Staff Management (`Merchant Mode -> Manage Shop Staff` — Owner Only):**
  - Merchant Owner taps `"+ Link Shop Staff Device"` (requires Separate Wallet Spend PIN / Biometric re-auth), selects one of the **two MVP staff roles**—**`cashier_pos` (Receive-Only Cashier POS)** OR **`shop_manager` (Shop Manager: POS + Listings & Discounts)**—enters a human label (e.g., *"Counter Tablet"* or *"Sarah — Store Manager"*), and generates a short-TTL pairing QR/code scoped strictly to that role for the verified Business Identity.
  - Displays all active linked staff devices (protected role pill, staff label, paired date, last activity) with a **1-Tap `"Revoke Access"`** button (with confirmation dialog) for **both** `cashier_pos` and `shop_manager` roles so lost devices or departed employees are cut off immediately **without touching or rotating the store's treasury seed**.
- **MVP Staff Role 1 — `cashier_pos` (Receive-Only Cashier POS):**
  - Launches straight into a focused register view anchored by a persistent non-color **`Receive-Only POS · [Verified Shop Name]`** badge (`role.cashierReceiveOnly`).
  - **Permitted Actions:** Enter customer total (fiat/sats), generate verified store checkout QRs/invoices bound to the shop's payout target, view live `"Payment Received!"` confirmations (entering persistent **`pending-verification`** if connectivity drops during an active checkout check so settlement reconciles automatically on reconnect without prompting duplicate customer payment), and check current-shift incoming payment receipts.
  - **Strictly Blocked Actions (Zero Privilege Surface):** Zero store treasury balance visibility, zero Send/Withdraw/Zap actions, zero wallet recovery phrase or spend keys on device, zero Business root `nsec`, zero Marketplace listing or Merchant Discount CRUD, zero payout-address editing, and zero shop profile or staff management settings.
- **MVP Staff Role 2 — `shop_manager` (Shop Manager — IN MVP):**
  - Opens a focused Shop Manager workspace anchored by a persistent non-color **`Shop Manager · [Verified Shop Name] · No Spend Access`** badge (`role.shopManager`).
  - **Permitted Actions:** Full **Receive-Only POS** capability (generate verified store checkout QRs/invoices, view live `"Payment Received!"` confirmations with `pending-verification` reconnect recovery, and view current-shift incoming receipts) **PLUS** create, edit, 1-tap `Pause / Sold Out`, and reuse shop **Marketplace Listings** and **Merchant Discount Campaigns** on behalf of the verified shop (auto-attaching the Owner's locked, cryptographically verified payout target).
  - **Strictly Blocked Actions (Zero Spend & Zero Admin Surface):** Strictly **zero** store spend keys or wallet recovery phrase on device, zero Send/Withdraw/Zap capability, zero store treasury balance access, zero Business root `nsec`, **zero payout-address edits** (cannot alter or redirect shop payout targets), and **zero staff management / pairing / revocation or business-verification controls**.

---

### 2.4 Flow D: Independent Merchant Discount Campaign Creation & Discovery

#### Design Goal: Autonomy Without Fraud or Chaos (`SEC-P1-004`, Policy A1 & A5)
- **No Central Approval Bottleneck:** Once a local Community Steward physically verifies a shop once—issuing a revocable cryptographic `Verified Merchant` role/badge bound to the shop's separate **Business Nostr Identity**—the Merchant Owner (or a delegated **`shop_manager`**) independently creates, edits, pauses, and publishes shop Marketplace listings and discount campaigns directly to the Community Relay and Marketplace Deals tab.
- **Relay-Enforced Role Gating & Board-Configurable Anti-Spam Quotas (`A5`, Resolves `OQ-UX-04`):** Community relays accept official `Merchant Discount` event kinds only when signed by an active `Verified Merchant` Owner or an Owner-delegated `shop_manager` credential bound to that verified shop, and enforce Board-configurable per-shop quotas with sensible out-of-the-box defaults:
  - **Max `3` active campaigns / shop**
  - **Max `1` Townsquare promo broadcast / 24h**
  - **Max `30` days `NIP-40` expiry**
  Unverified residents can still post peer-to-peer items in Marketplace (`"Member Listing"`) under probation/rate limits, but cannot publish official Discount Campaigns or display a Verified Merchant Badge. *(Receive-Only **`cashier_pos`** staff cannot create, edit, or pause listings or campaigns.)*

#### Merchant Creation Flow (Mobile & Desktop — Merchant Owner & Delegated `shop_manager`)
1. **Enter Merchant Mode / Shop Manager Workspace:**
   - **Merchant Owner:** Tap role switcher -> `Merchant Mode` (uniting **Merchant POS**, **Manage Shop Staff** [`cashier_pos` & `shop_manager`], **Discount Campaigns & Shop Listings**, and **Business Profile & Payout Target**; persistent banner confirms: *"Operating as: Mama Amina Fresh Produce · Verified Merchant Owner"*).
   - **Shop Manager (`shop_manager`):** Tap role switcher -> `Shop Manager` (uniting **Receive-Only POS** and **Discount Campaigns & Shop Listings**; persistent banner confirms: *"Operating as: Mama Amina Fresh Produce · Shop Manager (No Spend / Payout Edit Access)"*; payout settings and staff management controls are hidden and blocked).
2. **Guided Campaign Composer (1-Page Split Preview on Desktop; 2 Compact Steps on Mobile):**
   - **Offer Details:** Headline (e.g., *"10% off fresh vegetables when paying with Bitcoin"*), Discount Value (% off, fixed fiat/sats off, or bundle), Category tag, optional **Neighborhood / Area Tag** *(manual shop label only—zero GPS)*, optional photo (auto-compressed + client-side EXIF stripped with inline `"Location & camera details removed"` notice; zero SVG/HTML).
   - **Link & UGC Safety (`SEC-P1-004`):** Arbitrary clickable external URLs are disabled inside discount cards by default (preventing phishing redirects); zero raw HTML or inline scripts.
   - **Validity & Availability (`NIP-40`):** Start/End date-time (default ceiling **max 30 days**, Board-configurable; presets: *Today Only*, *This Weekend*, *7 Days*, *Up to 30 Days / Custom*), optional quantity-cap text (e.g., *"First 20 customers"* — **informational display text only**, never an atomic server-side coupon counter; Owner or `shop_manager` manually closes availability early via 1-tap `Pause / Sold Out`, matching the MVP exclusion of atomic server-side coupon counters), Shop Hours & Landmarks (auto-filled from Business Profile).
   - **Cryptographic Payment Link (Locked to Owner Target):** Auto-attaches the shop's Owner-configured, signature-bound HTTPS LNURL / Spark payment target (strictly read-only for `shop_manager`) so customers tapping `"Pay Merchant"` get automatic anti-swap and price-mismatch verification in Flow C.
   - **Publish Scope & Quota Transparency (Explicitly Anchored):** Locked to active **Community Relay** (`"Publish to [Kibera Community] Deals & Townsquare"`), displaying live remaining Board-configured quota (e.g., `"2 of 3 active campaigns used · 1 Townsquare broadcast available today · Max 30d expiry"`).
3. **Live Preview & Publish:** Displays exact card preview with protected **Verified Merchant Badge**, expiry countdown, and `"Publish Offer"` confirmation.
4. **Live Campaign Lifecycle Controls (Owner & Delegated `shop_manager`):**
   - Dashboard tabs: `Active`, `Scheduled`, `Paused / Sold Out`, `Expired`.
   - **1-Tap `"Pause / Sold Out"` Button:** Lets a busy shopkeeper or Shop Manager immediately stop an offer mid-day when stock runs out; updates discovery cards to `"Offer Ended"` cleanly.
   - **1-Tap `"Reuse Offer"`:** Duplicates a past campaign with fresh dates (within the 30-day default `NIP-40` cap) for effortless recurring market-day specials.

#### Community Discovery & Redemption Flow
- **Dual Discovery Surfaces:**
  1. **Marketplace -> `Local Deals` Tab:** Filterable by category, **neighborhood/area tag** (voluntary text tag—zero GPS distance), and ending soon; Verified Merchant Deals highlighted at top with distinct `trust.verifiedMerchant` badge.
  2. **Townsquare (`Community Relay`):** Renders as a distinct, scannable **Merchant Offer Card** (labeled `"Merchant Deal"` + Verified Merchant Badge + Expiry Timer) separated cleanly from peer/safety threads so promotional bursts cannot drown out community announcements.
- **Offer Detail & Redemption Sheet:**
  - Shows full offer terms, Steward verification attribution (*"Verified by [Community Name] Stewards"*), shop hours/area landmarks, `"Pay Merchant Now"` CTA (launches Flow C pre-populated with merchant's cryptographically bound payment target + price-mismatch check), `"Message Shop"` (launches **NIP-17 E2EE DM**), and `"Report Misleading Offer"` confidential safety link.

---

### 2.5 Flow E: Federated Classroom Learner Experience & Educator CMS Authoring Flow

#### Sub-Flow E1: Learner Experience (Offline-First, Audio-First, Verified Publisher Attribution — Resolves `OQ-UX-06` & `SEC-P1-005`)
1. **Course Discovery & Federated Attribution Clarity:**
   - Clean sections: `My Active Courses`, `Program Track` (visible to `Program Participant` role), and `Open Community Courses`.
   - **Protected Verified Publisher Attribution Slot (`OQ-UX-06`):** Every Course Card and Lesson Header displays a tamper-evident attribution badge rendered outside user-editable titles:
     - **Canonical Curriculum Publisher:** e.g., `[Shield-Book Icon] Verified Canonical Curriculum · Bitcoin Babies`
     - **Local Community Educator:** e.g., `[Educator Icon] Verified Local Educator · [Educator Name], [Community Name]`
     - **Federated Adaptation / Translation:** e.g., `[Educator Icon] Translated by [Local Educator] · Based on Verified Canonical Curriculum: Bitcoin Babies`
   - Each course card shows Title, Publisher Attribution badge, Language badges (`EN`, `SW`, `FR`, `UR`), total lesson count, **estimated download size** (e.g., `Audio + Text: 6.4 MB` vs. `Text Only: 320 KB`), and progress bar + text percentage (`"3 of 8 lessons completed"`).
   - **1-Tap `"Save Course for Offline"`** with explicit bandwidth choice: `"Download Text + Audio (6.4 MB)"` or `"Download Text Only (320 KB)"`.
2. **Cryptographic Integrity & Anti-Poisoning Verification (`SEC-P1-005`, `P1-COND-02f`):**
   - **Verified Educator Signature Gate:** Before rendering any lesson, the client verifies that the lesson index/snapshot is cryptographically signed by an authorized `Canonical Curriculum Publisher` or community-verified `Educator` pubkey against the pinned trust root. Spoofed or unverified lesson events are **blocked fail-closed** (protecting mothers from fake medical advice or seed-phishing lessons).
   - **Immutable SHA-256 Media & Static PDF Verification:** Every audio track, lesson image, and **flattened/sanitized static non-scripted PDF handout** fetched from Blossom is checked against the signed lesson's immutable **SHA-256 content hash**. SVG, HTML, JS, active/scripted PDFs, and executables remain strictly blocked. If any blob fails hash or safety verification, playback/rendering is blocked with an accessible recoverable warning (`"Lesson media failed safety verification — blocked for your safety"` + `"Retry Download"` / `"Report Issue"`).
3. **Accessible Lesson Consumption View:**
   - **Sticky Audio Lesson Bar (Top or Bottom Dock):**
     - Play/Pause, `-15s / +15s` rewind/forward, playback speed (`0.75x`, `1x`, `1.25x`), accessible scrub slider, and offline-cached indicator (`Ready Offline · Verified`).
     - Supports listening with screen locked / while scrolling text transcript, essential for low-literacy learners and busy parents.
   - **Readable Structured Content:**
     - Headings, concise paragraphs, highlighted **Key Takeaway** callouts, bullet checklists, compressed EXIF-stripped images (with mandatory alt text + `"Tap to load image"` option when Low-Bandwidth Mode is active), and optional **Flattened Static PDF Handouts** (sanitized non-scripted printable/offline reference sheets displaying explicit file size and verified `SHA-256` offline status).
     - Optional quick self-check quiz (instant non-punitive feedback with audio/plain-language explanations).
   - **Completion & Community Reinforcement:**
     - Clear `"Mark Lesson Complete"` button (updates progress locally immediately; queues sync when offline with subtle badge `"Saved locally · syncs when online"`).
     - Contextual `"Ask a Question in Classroom Thread"` button launches a scoped composer locked to the Community/Cohort Relay.
     - Optional `"Zap Educator"` gratitude button (routes to Flow C2 if educator enabled tips).

#### Sub-Flow E2: Educator CMS Authoring, Federated Translation & Upstream Sync Flow (Notion-Free Studio — Policy A4 & `P1-COND-02f`, Resolves `OQ-UX-06` & `SEC-P1-005`)

```mermaid
flowchart LR
    E1["Educator Studio: Start New Local Course OR Adopt Canonical Curriculum"]
    E1 --> E2["Course Workspace: Module & Lesson Outline (Drag or Keyboard Reorder)"]
    E2 --> E3["Structured Block Editor (Heading, Text, List, Callout, Image, Audio, Flattened Static PDF, Quiz)"]
    E3 --> E4["Media & Handouts: Client EXIF Strip + Safe MIME/Static-PDF Check + Auto SHA-256 + Voice Recorder"]
    E3 --> E5["Federated Translation & RTL Switcher (Source Canonical / Target EN, FR, SW, UR Split View)"]
    E5 --> E5U["Upstream NIP-23 Canonical Update Detected -> Automatic Upstream lesson updated Banner -> 1-Tap Compare & Sync"]
    E5U --> E6["Preview Modes: Mobile Learner | Low-Bandwidth | Verified Attribution & Offline Check"]
    E5 --> E6
    E6 --> E7["Explicit Signed Publish (Verified Educator Key + Immutable Provenance & SHA-256 Manifest)"]
```

- **Why Local Educators Will Never Need Notion:**
  1. **Federated Curriculum Adoption, Local Authoring & Automatic `"Upstream lesson updated"` Sync (`OQ-UX-06`, Policy A4):**
     - Local verified Educators can either **create original local courses** OR browse **Verified Canonical / Shareable Curricula** (e.g., *Bitcoin Babies* foundational maternal & Bitcoin literacy modules) and tap **`"Adopt & Translate for [Community Name]"`**.
     - Adopting imports every structured block directly into Educator Studio while recording immutable upstream canonical `NIP-23` provenance (`Based on Verified Canonical Curriculum: [Publisher] · canonical a-tag + synced version/hash`).
     - **Automatic `"Upstream lesson updated"` Badge & Banner (`A4`):** Whenever the allowlisted Canonical Publisher publishes a newer version of a canonical `NIP-23` lesson referenced by a local translation or local variant, **Educator Studio** automatically surfaces:
       1. A persistent non-color **`"Upstream lesson updated"`** badge (`status.upstreamUpdated`) next to the affected course and lesson in the outline, AND
       2. A prominent top banner inside the lesson editor (`"Upstream lesson updated by [Canonical Publisher] · Review changes to sync your local translation"`) with a 1-tap **`"Compare & Sync"`** CTA—without ever silently overwriting local educator drafts or disrupting learners' active offline downloads.
     - **1-Tap Side-by-Side Compare & Republish Flow:**
       - Tapping **`"Compare & Sync"`** opens a block-aligned side-by-side workspace:
         - `inline-start` pane displays the **Updated Canonical `NIP-23` Source** with non-color `[Added]`, `[Changed]`, and `[Removed]` block badges (preserving LTR for English source).
         - `inline-end` pane opens the **Local Translation / Variant** (automatically RTL when editing Urdu `ur`) aligned block-by-block so the Educator updates only affected text, quizzes, or voice-over audio blocks.
       - Clicking **`"Mark Synced & Republish"`** signs and publishes the updated local `NIP-23` lesson pinned to the newer canonical reference, clears the `"Upstream lesson updated"` badge (with polite screen-reader confirmation), and upgrades offline learners smoothly on their next sync.
  2. **Zero-Friction Outline Management:** Add modules and lessons inline from the left sidebar (desktop) or collapsible outline drawer (mobile); reorder via drag-and-drop AND accessible `"Move Up / Move Down"` buttons.
  3. **Clean Structured Block Editor (`SEC-P1-005`, `P1-COND-02f`):** Pressing `/` on desktop or tapping `+ Add Block` on mobile opens a compact block picker:
     - `Heading (H2/H3)`, `Text Paragraph`, `Bullet / Numbered List`, `Checklist`, `Key Takeaway Callout`, `Image` (prompts for required **Alt Text**, strips EXIF client-side, rejects SVG/HTML, computes immutable **SHA-256 hash**), `Audio Lesson Block` (record local-language voice-over directly via mic with pause/retake OR upload verified audio file + SHA-256 hash, paired with optional written transcript), **`Flattened Static PDF Handout`** (accepts only flattened/sanitized static non-scripted PDFs stripped of JavaScript, forms, embedded actions, and active objects + verified via MIME/magic-byte check and immutable **SHA-256 hash**), `Quick Check Question`.
     - **Security & Portability Guarantee:** Strict structured block schema—**SVG, HTML, JavaScript, active/scripted PDFs, and executables are strictly blocked** with an accessible error message (`SECURITY_BASELINES.md` UGC invariant).
  4. **Effortless Multi-Language & RTL Translation:**
     - Lesson header displays language completeness pills (`EN ✓`, `SW Draft`, `FR Empty`, `UR Empty`).
     - Desktop supports **Split-Screen Translation View** (Canonical/Source language on `inline-start`, Local Target translation on `inline-end`). Selecting Urdu (`UR`) automatically sets the target canvas to **RTL** while keeping source English **LTR**.
  5. **Continuous Resilient Autosave + Explicit Signed Publishing:**
     - Drafts autosave continuously locally and sync when online (`"Draft saved · Offline safe"`), preventing lost work on spotty connections.
     - Learners only see explicitly published, cryptographically signed snapshots; Educators click `"Preview as Mobile Learner"` (inspecting Publisher Attribution badge + `"Simulate Low-Bandwidth"` toggle) before clicking `"Sign & Publish Lesson"` (with version rollback option).
  6. **Audience & Federated Sharing Controls:**
     - Explicit course visibility selector: `Draft (Educators Only)`, `Program Cohort Only`, `Community Members Only`, `Public Classroom Preview (Directory Sample)`, or `Shareable Federated Curriculum` (allows other circular-economy communities to adopt/translate cleanly with preserved publisher attribution).

---

## 3. 6-State & Offline-First UX Matrix

### 3.1 Connectivity & Relay Health State Machine

Because circular-economy communities operate on intermittent mobile data and multi-relay Nostr networks, connectivity is modeled as a **3-tier observable state** rather than binary online/offline:

| Connectivity Tier | Persistent Indicator Behavior | Capabilities That CONTINUE Working | Capabilities Gated With Clear Guidance |
|---|---|---|---|
| **Online (All Relays Healthy)** | Hidden (available on tap inside Community Switcher / Settings -> `"Network & Relays"`). | All features active; background sync & live fiat rates updated. | None. |
| **Partial / Degraded** *(e.g., Community Relay connected, International relays unreachable—or exchange-rate feed stale)* | Subtle scoped banner on affected tab only (`"International relays reconnecting — Local Community feed active"` or `"Cached fiat rate (90m old)"`). | Unaffected feeds, cached content, wallet operations if wallet node reachable (with rate-age warning). | Degraded scope shows manual `"Retry Connection"` without blocking healthy modules. |
| **Fully Offline** | Single slim, non-blocking top status pill (`"Offline Mode · Showing saved content"`). | Read cached Townsquare & Marketplace posts (with local-clock `NIP-40` expiry applied), listen/read downloaded SHA-256-verified Classroom lessons & flattened static PDFs, record offline lesson completion, draft Educator lessons/translations locally, view last-synced wallet balance (respecting Hide Balance) & static Receive QR (if wallet unlocked). | Publishing posts/offers (offers `"Save to Outbox Draft"`—never silently drops user text!), sending Lightning payments (disabled with `"Connect to internet to pay"`), live QR/vouch redemption, Steward/Appeal mutations, & Cashier/Shop Manager POS live settlement confirmation. |

### 3.2 Module-by-Module 6-State + Offline Matrix (QA Acceptance Baseline — `QA-P1-03` Closed)

Every screen in `Project_Communty_App` MUST implement all 6 core states from `DESIGN_AND_SAFETY_PRINCIPLES.md` plus `offline/degraded` (and `pending-verification` where applicable):

| Module / Surface | `default` | `loading` | `empty` | `error` | `permission-denied` | `rate-limited` | `offline / degraded` |
|---|---|---|---|---|---|---|---|
| **1. Onboarding, Separated Keys, Zero-GPS Join & Two-Part Backup (`FR-001`, `FR-002`)** | Language picker, 1-step separated keygen, Spend PIN + Hide Balance, **Default-Offered Two-Part Sovereign Backup Kit (~60s default path)** OR secondary **`"No pen & paper right now — explore community first"`** (wallet `Locked (Backup Required)`), QR/Vouch/Directory join (`7-Field Public Directory Card`). | Local keygen step (`"Creating private Bitcoin Wallet & Community ID on this device..."`, submit locked); **`FR-002` invite/vouch loading** (`"Verifying invite via NIP-42/NIP-43..."` and live WoT vouch wait `"Waiting for neighbor vouch (1 of K)..."`). | **`FR-001` empty avatar fallback** (no optional profile photo set -> deterministic non-identifying initials/geometric avatar); Directory search finds no matching community -> immediate CTAs for `"Scan Steward/Merchant QR"`, `"Show My ID QR for Neighbor Vouch"`, or `"Launch a Community"`. | Invalid/expired/revoked invite QR (uniform unauthenticated error preventing code enumeration), corrupted 12-word phrase, or wrong `NIP-49` `ncryptsec` passphrase -> accessible field error + retry (zero raw crypto traces). | Unjoined visitor inside **Strictly Closed Pre-Join Lobby** sees ONLY the **7-Field Public Directory Card** + rules (never feed or roster); **Hard Non-Skippable Wallet-Activation Gate (`A2`)** blocks **both Receive and Send** while wallet is `Locked (Backup Required)` until the 12-word + 3-word verification check completes (zero sats receivable unbacked-up). | Too many failed Spend PIN, invite-code, or admission attempts -> clear cooldown timer (`"Try again in 45s"`) without hinting whether an invite exists. | Separated local keygen, Spend PIN setup, and Two-Part Backup Kit work offline; Community Join defers cleanly (`"Connect to redeem invite or vouch"`). |
| **2. Townsquare (Community & International) & `NIP-17` DMs (`FR-003`, `FR-008` DMs)** | Populated feed cards with clear Scope header, verified local vs. international cues, Merchant Deal cards, Zap & Reply counts; `NIP-17` E2EE DM inbox. | Dimension-matched skeleton cards (static in reduced motion) preventing layout shift; inline spinner for pagination. | *Community:* `"Welcome! Start the first neighborhood conversation."` + Compose CTA.<br>*International:* `"Follow accounts or communities to see global posts."`<br>*DMs:* `"Your encrypted chats appear here."` | Relay timeout/parse error or rejected disallowed file type (e.g., SVG/HTML/JS/active PDF/video) -> inline recoverable error + `"Retry"` + opaque `trace_id` (EXIF stripping runs pre-upload). | Opening a cohort-locked thread, removed post, or attempting private-to-public cross-post -> `"Limited to [Cohort/Community] members — cannot share to International"` (zero leaked snippet); **`FR-003` read-only `#announcements` write denial** (`"Only Community Stewards can post in #announcements"`). | Probation/spam posting or DM burst limit reached -> inline banner `"Posting limit reached. Try again in X minutes."` (draft preserved!). | Displays cached posts & cached decrypted DMs with `"Last updated Xm ago"` chip; partial-scope `degraded` banner isolates affected scope only (`Community online / International offline`); composer saves to Outbox Draft cleanly. |
| **3. Non-Custodial Wallet, Built-In Merchant POS & MVP Staff POS (`FR-004`, `FR-005` POS)** | Dual Fiat + Sats balance (with 1-Tap Hide Balance toggle), Backup Kit pill (or persistent `"Wallet Locked (Backup Required)"` banner until unlocked), quick Pay/Receive, Merchant POS keypad, minimal `Receive-Only POS` (`cashier_pos`), or `Shop Manager` POS view (`shop_manager`). | Skeleton balance + `"Syncing wallet..."`; during payment broadcast, locked `"Sending payment..."` state preventing double-tap. | Unlocked new wallet (`0 sats / KSH 0`) -> encouraging zero-state + `"Show Receive QR"`; unbacked-up locked wallet -> `"Wallet Locked (Backup Required) — Finish 12-word check (~60s) to Receive or Send"`; Cashier / Shop Manager shift start -> `"Ready for first customer payment."` | Definite payment failure, expired invoice, plaintext `http://` LNURL rejected, or offer price mismatch -> clear cause, `"Balance unchanged"`, safe `"Scan New QR"` / `"Retry"`. | **Locked unbacked-up wallet (`A2`)** attempting ANY Receive, Send, Zap, funding, or Merchant POS -> **Hard Non-Skippable Wallet-Activation Gate**; high-value spend or Recovery Phrase view without Separate Spend PIN/Biometric -> re-auth prompt; revoked `cashier_pos` or `shop_manager` device OR either staff role attempting spend/withdraw/payout-target edit/staff admin -> `"Receive-Only POS — Ask shop owner"` / `"Shop Manager cannot access funds or payout settings"` / `"Staff access revoked"`. | Rapid failed payment/Zap or failed Spend PIN bursts -> cooldown lock protecting against accidental loops or brute-force attempts on shared phones. | Shows last known balance (`"Offline snapshot"`, respecting Hide Balance) & static Receive QR (if unlocked); `degraded` amber warning if cached fiat rate is `> 60 min` old (`"Cached fiat rate (>60m old) — confirm exact sats"`); disables new Send/Zap offline; **in-flight drops across standard sends, `NIP-57` Zaps, and active Cashier/Shop Manager POS settlement checks enter `pending-verification` (anti-double-pay) and reconcile automatically on reconnect**; POS notes `"Connect for live payment confirmation"`. |
| **4. Marketplace & Independent Merchant Discounts (`FR-005` Campaigns, `FR-006`)** | Tabbed `Local Deals` & `Listings` (filterable by category/area tag—zero GPS), Verified Merchant badges, `NIP-40` expiry timers (default max 30d), Fiat + Sats; Merchant Mode unites POS, Manage Shop Staff (`cashier_pos` & `shop_manager`), & Campaigns/Listings (`shop_manager` accesses POS + Campaigns/Listings with payout target read-only). | Card grid skeletons + stable media aspect boxes (zero jump). | *Deals:* `"No active merchant discounts today — check back soon."`<br>*Merchant / Shop Manager:* `"Create your first Bitcoin discount offer"` CTA.<br>*Manage Shop Staff (Owner):* `"No Cashier POS or Shop Manager devices linked yet."` | Upload/publish failure or disallowed media MIME -> retains all form inputs & draft media + `"Retry Publish"` button (EXIF always stripped client-side). | Non-merchant accessing Merchant Mode -> `"Merchant Owner verification required"` + `"How to get verified by your Community Steward"`; **`cashier_pos`** accessing Listings/Campaign Publisher -> `"Receive-Only POS cannot create or edit listings or deals"`; **`shop_manager`** accessing Payout Target edit or Manage Shop Staff -> `"Merchant Owner required — Shop Manager cannot edit payout targets or manage staff"`. | Merchant exceeds relay-enforced Board-configurable anti-spam quota (defaults: **3 active campaigns/shop, 1 Townsquare broadcast / 24h, max 30 days `NIP-40` expiry**) or P2P listing limit -> `"Active offer or daily broadcast limit reached (e.g., 3/3 active or 1/24h). Pause an existing offer or wait until tomorrow."` | Cached deals & listings remain browsable with `"May be outdated offline"` notice; **`FR-006` offline `NIP-40` local-clock expiry** automatically transitions expired offers to `"Offer Ended"` offline; `degraded` state flags stale fiat rates (`> 60 min`) and renders text cards cleanly while remote Blossom thumbnails fail/defer; Merchant & `shop_manager` campaign drafts save locally until online. |
| **5. Federated Classroom — Learner & Educator Studio (`FR-007`)** | *Learner:* Protected Publisher Attribution (Canonical vs. Local Educator), progress, sticky audio player, readable blocks & verified flattened static PDF handouts.<br>*Educator:* Outline, Adopt/Translate Canonical Curriculum, automatic **`"Upstream lesson updated"`** badge/banner + 1-tap side-by-side compare & republish (`A4`), block canvas (incl. flattened static PDF), language pills. | Skeleton outline/lesson + explicit media/audio/PDF buffering & SHA-256 verification bar (`"Verifying & loading media 42%"`). | *Learner:* `"No courses joined yet"` + Browse Catalog.<br>*Educator:* `"Start a local course or adopt a Canonical Curriculum"` CTAs. | Audio/PDF stream or download fail, disallowed file blocked (SVG/HTML/JS/active PDFs), OR **SHA-256 media integrity mismatch** -> `"Lesson media failed safety verification and was blocked — read text below or Retry"`; Educator publish error preserves local autosave. | Non-cohort member opening Cohort Course -> `"Available to [Program] participants"`; unsigned/spoofed lesson event -> blocked fail-closed (`"Unverified lesson blocked"`); non-educator blocked from Educator Studio. | Rapid course/media upload bursts -> `"Upload limit reached temporarily — your draft is safely saved locally."` | **Downloaded SHA-256-verified courses (text, audio, images, flattened static PDFs) work 100% offline**; `degraded` mode renders structured text cleanly while remote Blossom media is unreachable or deferred in Low-Bandwidth Mode (`"Tap to load media"` / `"Read text below"`); progress & Educator block/translation edits save locally with `"Sync pending"` badge. |
| **6. Community Board, Roles, Moderation, Appeals & Multi-Community (`FR-008`, `FR-009`)** | Community Switcher, Community Rules, active Stewards, privacy-scoped Board info, **`FR-008` Member Appeal status tracker** (`Appeal Submitted` -> `Under Review` -> `Upheld` / `Reversed` + non-custodial wallet reassurance); Steward Desk shows strictly reporter-blind `NIP-17`/`BUD-09` queue, QR Invite manager, Vouch review, Board quota settings, and signed audit log. | List skeletons + disabled action buttons while signed Steward mutation, **`FR-008` Member Appeal submission**, or `FR-009` custom relay/provisioning handshake confirms. | *Steward Queue:* `"All caught up — no pending reports or merchant applications."`<br>*`FR-008` Member Appeals:* `"No active moderation notices or appeals."`<br>*`FR-009` Switcher:* Single joined community -> `"+ Join or Launch a New Community"` CTA. | Moderation, QR revocation, role update, or Appeal submit fails -> explicit `"Action NOT applied — Retry"` (never pretends success); **`FR-009` unreachable custom `wss://` or non-compliant `NIP-11` capability profile** -> `"Relay does not match Circular-Economy NIP-11 profile"` + `"Check URL"` + opaque `trace_id`. | Non-steward accessing Steward Desk URL/action -> neutral `"Permission required: Community Stewards only"` (leaks zero queue counts or ticket IDs); **`FR-009` cross-relay admin denial** (Relay A Steward/Owner attempting admin op on Relay B -> denied with zero privilege bleed) + **last-owner self-removal guard** (`"Cannot remove last Community Owner — appoint another Owner first"`). | Rapid bulk moderation, appeal spam, or QR invite generation bursts -> rate-limit pause + audit log flag protecting against abuse or compromised steward account. | Community Rules, cached Board info, and cached Member Appeal status readable offline; multi-community `degraded` state isolates an offline Community B relay without blocking online Community A; all Steward mutations, role grants, QR redemptions, governance changes, and new Appeal submissions strictly disabled offline (`"Connection required"`). |
| **7. Notifications & Blind Push (`FR-010`)** | Notifications bell with non-color unread badge, categorized in-app inbox, per-community/category mute toggles, global push opt-in/opt-out, and strictly zero-content blind lock-screen wakeups (`"New notification"` — zero amounts, names, community titles, or snippets). | Dimension-matched inbox skeletons (static in reduced motion) while fetching missed events after a blind wakeup. | `"No notifications yet"` zero-state with direct link to notification & mute preferences. | Push registration or wakeup-sync failure -> non-blocking inline/settings notice (`"Push alerts unavailable — in-app updates remain active"`) + `"Retry"` + opaque `trace_id`, keeping 100% foreground relay parity. | OS notification permission denied or user opted out of push -> silent in-app badge mode preserving 100% core functionality, paired with a clear non-blocking settings link to re-enable alerts. | Mention, reaction, or micro-zap spam bursts coalesced into a single throttled blind wakeup (`"Multiple new alerts"`) preventing harassment floods without dropping unread inbox items. | Cached unread notifications remain readable offline; missed events and deferred wakeups gracefully sync locally on reconnect with zero missed critical events (payment receipts, `NIP-17` DMs, Steward notices). |

### 3.3 Observable Testability & R3 Error-Reporting Hooks

To ensure `qa-strategist` can write deterministic acceptance tests and future R3 bug triage receives clean diagnostics without PII (`SEC-P1-009`):
- **Deterministic Orthogonal UI State Contracts:** Every major module container exposes **two orthogonal observable state attributes** (conceptually stack-agnostic equivalents) plus human-readable status announcements for assistive tech and automated E2E assertions:
  1. **`view-state`:** `default | loading | empty | error | permission-denied | rate-limited | pending-verification`
  2. **`connectivity-state`:** `online | degraded | offline`
  - *Simultaneous Assertion Guarantee:* Splitting `view-state` and `connectivity-state` allows tests to assert compound offline-first states simultaneously without conflict—e.g., cached content (`view-state="default"` + `connectivity-state="offline"`), stale fiat rates (`view-state="default"` + `connectivity-state="degraded"`), or mid-flight reconciliation across standard sends, `NIP-57` Zaps, and Cashier / Shop Manager POS reconnect checks (`view-state="pending-verification"` + `connectivity-state="offline"`).
- **Sanitized Error Taxonomy & `trace_id` Disclosure:** Every recoverable `error` view displays:
  1. Plain-language explanation (localized, zero stack traces, zero raw relay JSON).
  2. Clear recovery action (`Retry`, `Save Draft`, `Check Status`, `Back`).
  3. Expandable `"Technical Reference"` showing only an opaque `trace_id` + typed error code (e.g., `ERR-WALLET-TIMEOUT · Ref: <TRACE_ID>`) with a `"Copy Reference"` button—strictly omitting `nsec`, `ncryptsec`, BIP-39 seeds, Spark bundles, invoices/preimages, invite tokens, IP addresses, DMs, or reporter IDs (`R3.3` PII boundary).

---

## 4. Accessibility (WCAG 2.1 AA), Localization & Community Safety UX

### 4.1 WCAG 2.1 AA Baseline & Interaction Contracts

| WCAG Domain | Mandatory UX Specification | QA Verification Assertion |
|---|---|---|
| **Keyboard Parity** | 100% of core journeys (Onboarding, Two-Part Backup Kit & 3-word quiz, Townsquare switching & posting, `NIP-17` DMs, Wallet Receive/Send/Hide Balance, Merchant POS, `cashier_pos` & `shop_manager` workspaces, Merchant Campaign/Listing CRUD, Classroom audio player, Educator block/translation editor & side-by-side upstream compare, Steward Queue & Member Appeals) completable via keyboard alone. Logical focus order follows visual reading order (automatically mirrored in RTL). | Tab/Shift+Tab reaches every interactive control with visible focus indicator (`>= 3:1` contrast); zero keyboard traps; block reordering, upstream diff navigation, POS keypad, and audio scrubbing work via arrow/enter keys. |
| **Focus Management** | Opening any modal, bottom sheet, Payment Review Sheet, Public-Exposure Confirmation Gate, **Hard Non-Skippable Wallet-Activation Gate**, Upstream Compare Modal, or Moderation Confirmation Dialog moves focus cleanly to the dialog title/first interactive control, traps focus inside while open, and **restores focus to the exact triggering control** on close or cancel. | Automated + manual focus-trap test passes on Payment Confirm, Public Post Gate, Report Sheet, Scope Switcher, Backup Ceremony / Wallet-Activation Gate, Upstream Compare, and Educator Block Picker. |
| **Semantic Landmarks & Live Regions** | Clear single `H1` per view, hierarchical headings (`H2`/`H3`), semantic regions (`banner`, `navigation`, `main`, `complementary`), explicit `<label>` bindings for all inputs, `aria-pressed` on 1-Tap Hide Balance toggle, and `aria-describedby` equivalents for validation/helper text. Status regions use `polite` announcements (autosave, upstream translation republished, balance hidden/shown, community switch, offline sync) and `assertive` announcements (payment failure, anti-swap warning, SHA-256 media/active-PDF block, rate-limit, security warnings). | Screen-reader pass verifies all controls announce role, label, and state; form and safety errors announce immediately. |
| **Contrast & Non-Color Signaling** | Minimum `4.5:1` contrast for normal text, `3:1` for large text and UI boundaries. **Zero color-only state indicators:** Scope (`Community` vs. `International`), Payment status (`Pending` / `Paid` / `Failed`), Wallet Lock status (`Wallet Locked (Backup Required)`), Protected badges (`Verified Merchant`, `Canonical Curriculum Publisher`, `Verified Local Educator`, `Receive-Only POS`, `Shop Manager · No Spend Access`), Educator Studio `"Upstream lesson updated"` badge & `[Added]`/`[Changed]`/`[Removed]` diff markers, Backup completion (`0/2`, `1/2`, `2/2`), Hide Balance state, Unread counts, and Moderation/Appeal statuses MUST pair color with distinct icon + visible/accessible text. | Grayscale/color-blind audit confirms every state remains 100% distinguishable without color. |
| **Reduced Motion** | Honors OS reduced-motion setting: disables animated skeletons (uses static subtle placeholders), disables slide/bounce transitions, disables celebratory Zap/POS animations, and pauses auto-advancing carousels. | With reduced motion enabled, zero continuous or non-essential motion occurs across all 5 core flows. |
| **Touch & Outdoor Ergonomics** | Interactive targets `>= 44x44` logical px (`>= 48x48` on Mobile Bottom Bar, Merchant/Cashier POS Keypad, Payment Keypad, and Audio Player controls) with adequate spacing to prevent mis-taps; all payment, invite, and `NIP-49` `ncryptsec` QR codes strictly rendered in high-contrast dark-on-light with mandatory quiet zone (`surface.qrQuietZone`). | Touch-target audit passes across narrow mobile viewports (`320px–390px` width); QR quiet-zone verified in both light and dark modes. |

---

### 4.2 Localization, RTL (Urdu) & Low-Literacy Inclusivity

1. **Multi-Language Baseline:** Initial locales `en` (English), `fr` (French), `sw` (Swahili), `ur` (Urdu — RTL), extensible via community-contributed locale bundles. Never hardcode English strings or concatenate partial sentences in UI templates.
2. **Full Bidirectional (RTL) Specification:**
   - All spacing, alignment, drawers, back-navigation arrows, sidebars, and swipe gestures use **logical directions** (`inline-start` / `inline-end`) so Urdu renders naturally right-to-left.
   - **Strict LTR Isolation Islands:** Even in RTL mode, the following tokens MUST remain strictly left-to-right to avoid garbled reading or payment/backup errors:
     - Numeric currency amounts (`KSH 450`, `3,210 sats`)
     - Lightning invoices (`lnbc...`), Lightning Addresses, Spark addresses, Nostr identifiers (`npub...`), encrypted backup strings (`ncryptsec1...`), SHA-256/reference IDs, and URLs
     - BIP-39 English Wallet Recovery Words & word index numbers (`1.`–`12.`)
     - Audio/media playback timeline scrubber (universal LTR progression convention)
3. **Low-Literacy & Low-Bandwidth Design Patterns:**
   - **Audio-First Learning & Sovereign Backup Guidance:** Classroom lessons treat audio as a primary peer of text (never hidden behind small links); the **Two-Part Sovereign Backup Kit** (explaining Wallet 12 Words vs. `NIP-49` Community ID Card), Separate Spend PIN setup, and anti-scam alerts all provide short **localized audio explanations (`en`, `fr`, `sw`, `ur`)** paired with simple visual icons.
   - **Icon + Plain Microcopy Pairing:** Primary actions pair concrete everyday icons with 1–3 word labels (`Scan to Pay`, `Show QR`, `Hide Balance`, `Save Offline`, `Report`).
   - **Low-Bandwidth / Data-Saver Mode:** Single toggle in Settings (auto-suggested on slow connections) defers feed/classroom image downloads behind compact placeholders (`"Tap to load photo · 85 KB"`), defers automatic media/audio pre-fetching, and prioritizes text + compressed audio.

---

### 4.3 Community Trust, Safety, Moderation & Anti-Scam UX

#### 1. Low-Friction Confidential Reporting (`NIP-17` / `BUD-09`) & Reporter Confidentiality
- **Entry Point:** 2 taps from any UGC item (`...` menu -> `Report`) across Townsquare posts/replies, `NIP-17` DMs, Marketplace listings, Merchant Discounts, User Profiles, Blossom media (`BUD-09` blob report), and Classroom items.
- **Structured Categories (1:1 Aligned to the 8 Canonical `INT-06` `NIP-56` Wire Categories):**
  1. `Scam / Fake Payment Request` (`scam_payment` — auto-prioritized `P0_URGENT` in Steward Queue!)
  2. `Physical Safety Threat` (`physical_safety` — auto-prioritized `P0_URGENT` in Steward Queue!)
  3. `Impersonation / Fake Merchant` (`impersonation`)
  4. `Harassment` (`harassment`)
  5. `Spam / Flood` (`spam`)
  6. `Private Info / Doxxing Leak` (`doxxing_pii`)
  7. `Misleading Merchant Offer` (`misleading_offer`)
  8. `Unsafe or Illegal Content / CSAM / Media` (`illegal_csam` — auto-prioritized `P0_URGENT`; triggers emergency hide + `BUD-09` / `INT-06` takedown workflow)
- **Transport Privacy (`SEC-P1-008`):** Member moderation reports travel over **NIP-17 / NIP-59 Gift-Wrapped E2EE** (with optional Class B-2 client-side E2EE evidence attachments per `A3`) so neither the reported account nor a passive relay operator learns who submitted the report.
- **Immediate Self-Protection:** Submission screen offers immediate checkboxes: `[x] Mute this person so I don't see them` or `[ ] Block this person`.
- **Reporter Confidentiality Invariant (Blocking Gate Rule — `OQ-UX-05` / `OQ-007` Resolved):**
  - Confirmation copy explicitly states: *"Your report is encrypted and confidential. [Account Name] will never be told who reported them."*
  - Steward Queue renders tickets **strictly reporter-blind in ALL cases** (zero single-steward de-anonymization; displays an unlinkable ephemeral per-report alias, anonymized report count/category, and content snapshot; coordinated false-report abuse is throttled solely via a volatile blind per-reporter HMAC rate bucket with `<= 24h` rolling TTL; never exposes reporter handle to Stewards or the reported user, and separates Steward accountability logs from member-facing notifications).

#### 2. Blocking vs. Muting (Honest Protocol Boundaries)
- **Mute:** Plain explanation: *"Hides posts and notifications from this account on your device. They won't know."* Reversible anytime in Settings -> Muted & Blocked.
- **Block:** Plain explanation: *"Hides all posts, blocks private `NIP-17` messages, and warns you before paying or viewing their listings."*
- **Nostr Transparency Note:** Clearly explains that blocking hides content in the app and on cooperating Community Relays, while public International posts remain visible to third-party Nostr clients.

#### 3. Content Warnings (CW) & Progressive Disclosure
- Authors can attach a short CW label (e.g., *"Sensitive topic"*, *"Medical discussion"*) that collapses post text and blurs media behind an accessible `"Show Content"` toggle (`aria-expanded`).
- Steward-flagged soft hides replace content in-feed with a neutral collapsed placeholder (`"Hidden by Community Steward · [Category]"`), preventing traumatic exposure while maintaining transparency.

#### 4. Steward Review Queue, Action Guardrails & Appeals
- **Reversible vs. Destructive Separation:**
  - **Reversible Actions** (*Hide from Community Relay*, *Apply Content Warning*, *Pause Merchant Campaign*, *Place on Posting Probation*, *Revoke Leaked QR Invite*): Single-step confirmation + mandatory structured **Reason Code** + optional plain-language note to member.
  - **High-Impact / Destructive Actions** (*Revoke Verified Merchant Badge*, *Purge Illegal Media / SHA-256 Deny-List*, *Remove from Community*, *Ban from Community Relay*): Mandatory **High-Friction Confirmation Modal** displaying exact impact, mandatory Reason Code, explicit confirmation checkbox/phrase, and notice that the action is permanently recorded in the **Signed Steward Audit Log**.
- **Sanctioned Member Transparency & Non-Custodial Reassurance:**
  - If a member's post is hidden or membership is suspended, they receive a calm, non-retaliatory `NIP-17` notice containing:
    1. Exact community rule cited and action taken (never exposing reporter details).
    2. **Non-Custodial Sovereignty Guarantee:** *"Important: Your Bitcoin wallet and funds are unaffected and remain 100% under your control."* (Eliminates panic and prevents community distrust of the wallet!)
    3. **Appeal Path:** Direct `"Submit Appeal"` button allowing a concise written explanation routed to secondary Steward / Community Board review, with clear status tracking (`Appeal Submitted` -> `Under Review` -> `Upheld / Reversed`).

#### 5. Shared-Phone Privacy & Blind Push Notifications (`SEC-P1-001`, `SEC-P1-006`)
- **1-Tap Hide Balance:** Always accessible on Wallet & quick-status views (with optional default-hidden preference), hiding satoshi and local-fiat balances from passersby or relatives sharing the phone.
- **Separate Wallet Spend PIN / Biometric Lock:** Independent of device screen lock with short inactivity auto-lock gating payments above micro-limits, backup reveals, and payout-target edits.
- **Zero Public Aid/Balance Broadcasts:** Individual program grants, disbursements, and wallet balances are **never** published to Townsquare or member profiles.
- **Zero-Content / Blind Lock-Screen Push Notifications:** External push notifications strictly display generic non-identifying lock-screen copy (e.g., `"New notification"`—never satoshi amounts, merchant names, community names, or DM snippets), with a 1-tap Settings toggle to run fully without push notifications.

#### 6. Anti-Scam Payment, Scope & Key-Custody UX Friction (Protected Against Removal)
Per `.agents/rules/30-design-and-ux.md`, the following friction checkpoints MUST NOT be weakened or removed without explicit `security-auditor` sign-off:
1. **Separated Custody & Hard Wallet-Activation Backup Shield (`A2`):** Viewing the 12-word Wallet Recovery Phrase requires Spend PIN / Biometric re-auth (outside initial onboarding PIN setup), enforces screenshot-blocking, disables clipboard copy, enforces the **Hard Non-Skippable Wallet-Activation Gate** (interactive 3-word verification blocking **both Receive and Send** until completed—zero sats receivable unbacked-up), and displays plain-language + audio anti-phishing warnings. The `NIP-49` `ncryptsec` Community ID backup strictly never touches wallet seed material.
2. **Protected System Attribution & Role Badge Slots (`A1`):** `Verified Merchant`, `Canonical Curriculum Publisher`, `Verified Local Educator`, `Community Steward`, `Receive-Only POS` (`cashier_pos`), and `Shop Manager · No Spend Access` (`shop_manager`) badges render exclusively in protected system UI slots visually distinct from user-editable display names (mitigating emoji/Unicode lookalike spoofing).
3. **Anti-Swap Checkout Gate:** Every outgoing spend beyond micro-zap presets displays dual Fiat + Sats, verification status (`Verified Merchant` signature-bound HTTPS target vs. `Unverified External`), target-change alerts, offer-price mismatch warnings, fee cap, rate age, and duplicate-payment protection.
4. **Public-Exposure & Zero Cross-Post Gate:** Zero 1-click private-to-public cross-posting or quote-reposting; mandatory confirmation sheet before first-time International public posts and every International media post; mandatory client-side EXIF stripping notice on all photo uploads; strict blocking of SVG, HTML, JS, active/scripted PDFs, video, and executables in MVP.
5. **Destructive Account / Device Wipe Gate:** Signing out or wiping local device keys requires explicit verification against both parts of the **Two-Part Sovereign Backup Kit** (*"Confirm both your 12 Money Recovery Words and your encrypted Community ID Card are saved before clearing this device"*).

---

## 5. Cross-Role Review Checkpoints, Locked Decisions & Remaining Open Questions

### 5.1 Locked Phase 1 & Phase 2 UX & Security Decisions (Human Operator Confirmed)

| Decision / Finding ID | Status | Locked Decision & Spec Coverage |
|---|---|---|
| `OQ-UX-01` / `OQ-UX-02` / **A2** / `SEC-P1-001` | **LOCKED (RESOLVED)** | **Separated Key Custody + Default-Offered Onboarding Backup + Hard Wallet-Activation Gate:** Strictly separate Bitcoin Wallet Seed from Nostr Identity Keypair. Flow A offers Part 1 (12-word Wallet Backup + interactive 3-word check) and Part 2 (`NIP-49` `ncryptsec` QR/printable card, never touching wallet seed) **directly during initial account creation** (~60s default path -> 100% live immediately), with an explicit secondary button **`"No pen & paper right now — explore community first"`** unlocking Nostr/Townsquare/Classroom/Directory browsing immediately while keeping the wallet in **`Locked (Backup Required)`** state. Enforces a **Hard Non-Skippable Wallet-Activation Gate** blocking **both Receive and Send** (invoices, Zaps, wallet funding, Merchant POS) until 12-word + 3-word verification completes—superseding the old `$5–$20` Tier-2 balance threshold (zero sats receivable unbacked-up). Paired with **Separate Wallet Spend PIN / Biometric Lock**, **1-Tap Hide Balance**, screenshot block, clipboard block, and localized audio guidance (Sections 0, 1.1, 1.3, 1.4, 2.1, 2.3, 3.2, 4.1, 4.3). |
| `OQ-UX-07` / `OQ-UX-07-FOLLOWUP` / **A1** / `SEC-P1-004` | **LOCKED (MVP — RESOLVED)** | **Built-In Merchant POS + Two MVP Merchant Staff Roles (`cashier_pos` + `shop_manager`):** `Verified Merchant` Owner (separate Business Nostr Identity) unlocks built-in **Merchant POS** and **Manage Shop Staff** covering **both MVP roles**: (1) **`cashier_pos` (Receive-Only Cashier POS)** — generate verified store checkout QRs/invoices & view live confirmations only (zero spend/listing/discount/payout/admin access); and (2) **`shop_manager` (Shop Manager — IN MVP)** — Receive-Only POS **PLUS** create/edit/pause/reuse Marketplace listings & Merchant Discount campaigns on behalf of the verified shop (strictly **zero** spend keys, zero treasury access, zero payout-address edits, zero staff management). Preserves **1-tap Owner revocation** for both roles without touching store treasury, paired with anti-swap checkout verification (Sections 0, 1.1, 1.3, 1.4, 2.3, 2.4, 3.2, 4.1, 4.3). |
| `OQ-UX-03` / `SEC-P1-002` / `P1-COND-02a` | **LOCKED** | **GPS Completely Removed -> Strictly Closed Pre-Join Lobby & Canonical 7-Field Public Directory Card:** Zero GPS collection, transmission, logging, or verification anywhere in onboarding or discovery. Replaced with In-Person Steward/Merchant QR Invite Scan (primary), Neighbor Vouching (primary), and Manual Community Directory -> **Strictly Closed Pre-Join Lobby** (no read-only feed or member roster). Canonical **7-Field Public Directory Card** strictly displays ONLY these 7 safe public fields matching `PHASE_2_INTEGRATION_CONTRACTS.md` §0.2.1 (`Community Name`, `Welcome Summary`, `Approx. Member Count`, `Verified Merchant Count`, `Supported Languages`, `Local Currency`, and optional `Public Classroom Preview`) (Sections 0, 1.2, 1.3, 2.1, 2.4, 3.2). |
| `OQ-UX-04` / **A5** (`OQ-003`) | **LOCKED (RESOLVED)** | **Board-Configurable Merchant Discount Anti-Spam Quotas:** Community Relays enforce per-shop defaults of **3 active campaigns/shop, 1 Townsquare broadcast / 24h, and max 30 days `NIP-40` expiry** (configurable per Community Board), surfaced transparently in Flow D composer and §3.2 `rate-limited` state (Sections 0, 1.3, 2.4, 3.2). |
| `OQ-UX-06` / **A4** / `SEC-P1-005` / `P1-COND-02f` | **LOCKED (RESOLVED)** | **Federated Classroom Attribution, Automatic `"Upstream lesson updated"` Sync & Flattened Static PDF Allowance:** Flow E displays protected **Verified Publisher Attribution** (Canonical Curriculum Publisher vs. Local Community Educator + adaptation provenance), enables Notion-free authoring & split-screen RTL translation, automatically surfaces **`"Upstream lesson updated"`** badge/banner in Educator Studio when a referenced canonical `NIP-23` lesson publishes a newer version with a **1-tap side-by-side compare & republish flow** (`A4`), allows **flattened/sanitized static non-scripted PDF handouts** in Classroom only verified via immutable `SHA-256` alongside compressed audio & EXIF-stripped raster images, and strictly blocks SVG/HTML/JS/active PDFs/video (`P1-COND-02f` / `INT-03`) (Sections 0, 1.1, 1.3, 1.4, 2.2, 2.5, 3.2, 4.1, 4.3). |
| **A3** / `SEC-P1-003` / `SEC-P1-005` / `SEC-P1-006` / `SEC-P1-008` | **LOCKED (RESOLVED)** | **Dual-Scope Isolation, Hybrid Blossom Class B-1/B-2 Media (`A3`), EXIF Stripping, `NIP-17` E2EE & Blind Push Privacy:** Flow B and Section 4.3 enforce zero 1-click private-to-public cross-posting/quote-reposting, mandatory confirmation before first-time public posts and every public media upload, client-side EXIF stripping trust cues on all photo attachments, `INT-03` safe MIME allowlists (safe raster images + audio; Classroom-only flattened static PDFs; zero SVG/HTML/JS/active PDFs/video in MVP), **Hybrid Blossom Class B-1 (Auth-Gated Community, no-mirror)** vs. **Class B-2 (Client-Side E2EE for `NIP-17` DMs & confidential `NIP-56` reports, no-mirror)** (`A3`), strict **NIP-17 / NIP-59 E2EE** for all DMs and confidential reports (banning `NIP-04`), first-contact unverified DM shields, and zero-content blind lock-screen push notifications (Sections 1.1, 2.2, 3.2, 4.3). |
| `OQ-UX-05` / `OQ-007` / `SEC-P1-008` | **LOCKED (RESOLVED)** | **Strict Reporter-Blind Moderation in ALL Cases & 8 Canonical `INT-06` Report Categories:** Steward Queue renders confidential `NIP-56`-in-`NIP-17`/`NIP-59` tickets **strictly reporter-blind in ALL cases** with **zero single-steward de-anonymization** (unlinkable ephemeral per-report alias; zero real reporter `npub` visible to Stewards or reported members). Abuse is throttled solely via a volatile blind per-reporter HMAC rate bucket (`<= 24h` rolling TTL, daily rotated secret destroyed in memory, never persisted to disk/DB/audit log). UI report categories map 1:1 to the 8 canonical `INT-06` wire categories (`scam_payment`, `physical_safety`, `impersonation`, `harassment`, `spam`, `doxxing_pii`, `misleading_offer`, `illegal_csam`), auto-prioritizing `scam_payment`, `physical_safety`, and `illegal_csam` to `P0_URGENT` (Sections 1.3, 3.2, 4.3). |
| `QA-P1-03` | **CLOSED** | **Complete 7-Row 6-State + Orthogonal State Contract (`view-state` + `connectivity-state`):** Section 3.2 & 3.3 include Row 7 (`Notifications & Blind Push — FR-010`), orthogonal `view-state` + `connectivity-state`, and all previously flagged minor sub-states (`FR-001` empty avatar fallback, `FR-002` invite/vouch loading, `FR-003` `#announcements` write denial, `FR-004`/`FR-005` Zap & Staff POS `pending-verification` + stale-rate `degraded`, `FR-006` offline `NIP-40` expiry, `FR-008` Member Appeal states, `FR-009` non-compliant `NIP-11` / cross-relay admin denial / last-owner guard). |

### 5.2 Ready-for-Review Alignment
- **`architect`:** Validate state/API/relay contracts for separated wallet-seed vs. Nostr-identity custody, `NIP-49` `ncryptsec` backup/restore, Hard Wallet-Activation Gate (`Locked (Backup Required)` blocking Receive & Send), `NIP-43` Steward/Merchant QR invite + Neighbor WoT vouch admission, strictly closed pre-join Lobby & **7-Field Public Directory Card** (`NIP-42` read+write), Hybrid Blossom **Class B-1 / Class B-2** (`A3`) & `INT-03` safe MIME allowlists (zero video in MVP), built-in Merchant POS + scoped `cashier_pos` and `shop_manager` pairing/1-tap revocation tokens (`A1`), Board-configurable Merchant Discount quotas (3 active / 1 per 24h / 30d `NIP-40` — `A5`), federated Classroom signed manifests + `SHA-256` Blossom verification (incl. flattened static PDFs) + canonical `NIP-23` upstream-update detection (`A4`), fail-closed `NIP-70`/`NIP-29` scope routing, strictly reporter-blind `NIP-56`-in-`NIP-17`/`NIP-59` reports (`OQ-UX-05`/`OQ-007`) & 8 canonical `INT-06` categories, and non-custodial in-flight `Pending Verification` recovery.
- **`security-auditor`:** Verify UX alignment against Phase 1 Unblock Criteria (`SEC-P1-001`–`SEC-P1-008`) and Phase 2 policy decisions (`A1`, `A2`, `A3`, `A4`, `A5`, `OQ-007`), confirming Hard Non-Skippable Wallet-Activation Gate blocking Receive & Send (`A2`), zero-spend/zero-payout-edit/zero-staff-admin isolation for `shop_manager` & `cashier_pos` (`A1`), Hybrid Blossom Class B-1 (auth-gated no-mirror) vs. Class B-2 (client-side E2EE for DMs/reports) + safe MIME/Classroom-only flattened static PDF allowlist banning SVG/HTML/JS/active PDFs/video (`A3`/`SEC-P1-005`/`INT-03`), zero GPS + **7-Field Public Directory Card** (`SEC-P1-002`/`INT-01`), Board-configurable Merchant Discount quotas (`A5`), strict reporter-blind moderation in ALL cases with volatile blind HMAC throttling (`OQ-UX-05`/`OQ-007`), zero 1-click private-to-public cross-posting + `NIP-17` (`SEC-P1-003`/`008`), and anti-swap checkout (`SEC-P1-004`).
- **`qa-strategist`:** Verify closure of `QA-P1-03` across Section 2 (Flows A–E), Section 3.2 (7-Row 6-State + Offline/Degraded Matrix), Section 3.3 (orthogonal `view-state` + `connectivity-state`), and Section 4.1 (WCAG 2.1 AA assertions).

### 5.3 Remaining Open Questions Requiring Resolution

*None (`0` open UX questions remaining for Phase 2 — `OQ-UX-05` is resolved and locked in §5.1 above per `OQ-007`, alongside all prior Phase 1 & Phase 2 UX decisions).*

---

## 6. Updated 6-Tab Shell & Feature Expansion UX Spec (Pre-Phase-3 Baseline)

> **Superseding Pre-Phase-3 Baseline:** This section locks the **9 Pre-Phase-3 Product & UX Decisions** into a stack-agnostic, WCAG 2.1 AA compliant specification. It supersedes the earlier 5-slot mobile thumb bar in §1.1 with a **Pubky-Style 6-Tab Mobile Icon-Only Dock + Desktop Sidebar** while preserving **100% of locked Phase 1–2 security, privacy, and role-isolation invariants** (`A1`–`A5`, `SEC-P1-001`–`SEC-P1-008`, `OQ-007` strict reporter-blind moderation, and `QA-P1-03` orthogonal `view-state` + `connectivity-state` observability).

### 6.1 Pubky-Style 6-Tab Mobile Icon-Only Dock, Consistent `+` FAB & Desktop Sidebar (+ Reserved 7th Tab `Workshop`)

```mermaid
flowchart TD
    Shell["Active Community Context Anchor (Community Switcher + Relay Health + Blind Push Bell)"]
    Shell --> MobDock["Mobile Bottom Dock (6 Icon-Only Slots, Safe-Area Aware, >= 44x44px Targets)"]
    Shell --> DeskRail["Desktop Persistent Left Sidebar (Icons + Labels + Role Workspaces)"]

    MobDock --> T1["1. Home (Role-Adaptive 6-Card Grid)"]
    MobDock --> T2["2. Market (3 Sub-Tabs + Unified Search + Consistent '+' FAB)"]
    MobDock --> T3["3. Classroom (Full LMS: Drip Locks, Quiz, E2EE Homework, Q&A, NIP-58)"]
    MobDock --> T4["4. Townsquare (Community Channels + International + NIP-17 DMs + '+' FAB)"]
    MobDock --> T5["5. Wallet (Scan/Pay, Receive, Contacts, History, Calculator, POS, L1)"]
    MobDock --> T6["6. Settings (7 Sections + WCAG AA Themes & Widget Toggles)"]

    DeskRail --> DT["Primary 6 MVP Tabs (Home | Market | Classroom | Townsquare | Wallet | Settings)"]
    DeskRail --> DRes["Reserved 7th Slot (Release 1.1): Workshop (Community Tools Hub + Opt-In AI)"]
    DeskRail --> DWork["Multi-Pane Role Workspaces: Educator Studio & Review Queue | Merchant Dashboard & POS | Steward Desk"]
```

#### Mobile Bottom Dock Contract (Pubky-Style 6-Tab Shell)
- **Six Side-by-Side Icon-Only Slots (Fixed Order, Left-to-Right in LTR / Automatically Mirrored in RTL `ur`):**
  1. `Home` — Role-adaptive Nostr-native dashboard card grid.
  2. `Market` — Unified search + `Deals / Discounts`, `Products Grid`, and `Merchants` sub-tabs.
  3. `Classroom` — Full LMS courses, drip-locked lessons, quizzes, E2EE homework, Q&A, and `NIP-58` certificates.
  4. `Townsquare` — Discord/Buzz-style `NIP-29` Community Channels, `International` feed, and `NIP-17` E2EE `DMs`.
  5. `Wallet` — Circular-economy Lightning/Spark wallet, Contacts, History/Receipts, Calculator, POS toggle, and L1 On-Chain.
  6. `Settings` — Profile, Backup Kit, Relays/Communities, Owner-Only Merchant Settings, Localization/Widgets, Blind Push/Privacy, and WCAG AA Appearance.
- **Ergonomics & WCAG 2.1 AA Compliance for Icon-Only Navigation:**
  - **Safe-Area Inset Awareness:** Dock padding dynamically clears bottom OS gesture bars and rounded screen corners without shrinking touch targets.
  - **Touch Targets:** Every icon slot enforces **`>= 44x44` logical px** (`touch.targetMin`) across narrow viewports (`320px–390px`), with clean horizontal distribution and zero hit-target overlap.
  - **Accessible Naming & Optional Label Aid:** Every icon-only slot MUST expose an explicit localized accessible name (`aria-label` equivalent, e.g., `"Home"`, `"Market"`, `"Classroom"`, `"Townsquare"`, `"Wallet"`, `"Settings"`, appending unread/alert state such as `"Townsquare, 3 unread messages"`). Users who prefer visible labels can enable `"Show Dock Labels"` in `Settings -> Appearance`.
  - **Non-Color Active Indicator Pill (`nav.activePill`):** Active tab combines a distinct rounded pill container behind the icon, filled/bold icon weight (vs. outline for inactive tabs), and semantic `aria-current="page"` state—100% distinguishable in grayscale.
  - **Counter-Pay Ergonomics Preserved:** With the center quick-scan slot retired in favor of the clean 6-tab dock, 1-tap `Scan / Pay` remains immediately reachable from the **Home** `Wallet Widget`, the **Wallet** tab header, and any Verified Merchant card in **Market** (all enforcing Decision `A2` Wallet-Activation Gate).
- **Consistent Floating `+` Primary Create FAB:**
  - Rendered at the exact same anchored screen position (`inline-end` above the mobile bottom dock, safe-area aware, automatically mirrored to the left edge in RTL `ur`, `>= 48x48` logical px touch target with `aria-label` describing the exact contextual action) on:
    - **`Market` Tab:** `aria-label="Add Product or Offer"` — opens `Add Product / Offer` composer (Residents create P2P `Member Listing`; `merchant_owner` and `shop_manager` choose P2P Listing, Shop Catalog Product, or Merchant Discount Campaign subject to `A5` quotas; hidden/disabled for `cashier_pos`).
    - **`Townsquare` Tab:** `aria-label="New Note or Post"` — opens context-scoped composer locked strictly to the active view (`Community` writable channel, `International` public feed with public-scope gate, or `New Encrypted Message` when on `DMs`). Hidden/disabled with an accessible notice when viewing read-only `#announcements` as a non-Steward.
  - Focus traps cleanly inside the opened create sheet and restores focus to the `+` FAB on close/cancel.

#### Desktop Persistent Left Sidebar & Multi-Pane Role Workspaces
- **Persistent Left Sidebar (Collapsible to Icon Rail on Medium Viewports):**
  - Top: **Community Switcher** (active community context anchor, unread badges, currency tag, `+ Join / Launch Community`).
  - Primary Nav: Icons **plus** visible text labels for all **6 MVP Tabs** (`Home`, `Market`, `Classroom`, `Townsquare`, `Wallet`, `Settings`).
  - Reserved 7th Navigation Slot (Release 1.1): Visual architectural placeholder for **`Workshop`** (hidden or cleanly disabled behind a feature flag in MVP 1.0 so navigation stays uncluttered).
  - Role Workspace Shortcuts (rendered only when granted in the active community): **Educator Studio** (with integrated **Educator Review Queue**), **Merchant Dashboard / POS** (`merchant_owner`, `shop_manager`, `cashier_pos` scoped strictly per `A1`), and **Steward Desk**.
- **Multi-Pane Adaptive Layouts (Desktop):**
  - **Educator Studio:** 3-pane workspace — Course/Cohort Outline & Review Queue Switcher (`inline-start`) + Block Lesson Editor or Homework Submission List (`center`) + Translation/Upstream Diff Preview OR Student Homework Grading Inspector (`inline-end`).
  - **Merchant Dashboard:** Storefront/POS Controls (`inline-start`) + Active Offers/Listings/Staff Management (`center`) + Live Settlement Feed / Counter Receipt Preview (`inline-end`).
  - **Steward Desk:** Reporter-Blind Queue / Invites / Audit Log (`inline-start`) + Ticket Inspection & High-Friction Confirmation Pane (`inline-end`).
- **Updated Desktop Keyboard Shortcuts (Discoverable via `?`):** `G` then `H` (Home), `M` (Market), `C` (Classroom), `T` (Townsquare), `W` (Wallet), `S` (Settings); `N` invokes context-aware `+` FAB create; `/` focuses search; `Esc` closes sheets/modals with focus restoration.
- **Web Companion First-Time Onboarding (`OQ-EXP-04` Fail-Closed):** Unauthenticated Web sessions render only the read-only 7-Field Public Community Directory plus **"Install Sovereign Mobile App"** (Android Direct APK QR + SHA-256 verification / stores) OR **"Sign In"** via `NIP-46` (`NIP-44`-only) mobile pairing QR / `NIP-07` browser signer—strictly **`0` browser `IndexedDB` seeds** or `nsec` keys and ephemeral in-memory session caching only (see [`AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md`](AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md) §3.1).

---

### 6.2 Home Tab (Role-Adaptive Card Grid — No Drag-and-Drop in MVP)

- **Layout Contract:** Clean, predictable responsive card grid (single-column stack with compact 2-up paired summary cards where space allows on mobile; 2–3 column masonry-free grid on desktop). **Strictly no drag-and-drop card reordering in MVP 1.0**—card ordering is deterministic and accessibility-safe, while every card is individually toggleable on/off inside `Settings -> Language, Currency & Home Widget Toggles`.
- **6 Nostr-Native Home Cards:**
  1. **`Wallet Widget`:** Displays dual Local Fiat + Sats balance, **1-Tap Hide Balance** (`privacy.balanceHidden`, `aria-pressed`), backup status pill (or persistent **`Wallet Locked (Backup Required)`** activation prompt when `A2` is incomplete), and two 1-tap action buttons: **`Quick Scan / Pay`** and **`Receive`** (both routed through the Hard Non-Skippable Wallet-Activation Gate if locked).
  2. **`My Shop` (Role-Adaptive Visibility — Zero Privilege Bleed):** Rendered **exclusively** for `merchant_owner`, `shop_manager`, and `cashier_pos` in the active community (completely omitted from the rendered view hierarchy for Residents, Probation Members, and Unjoined Visitors):
     - *`merchant_owner`:* 1-tap **Open Merchant POS**, active discount campaign count (`e.g., 2/3 active`), quick links to **Manage Shop Staff** & Shop Catalog.
     - *`shop_manager`:* Persistent `Shop Manager · No Spend Access` pill, 1-tap **Receive-Only POS**, and quick links to Shop Listings & Merchant Discounts (zero treasury totals, spend controls, payout edits, or staff controls).
     - *`cashier_pos`:* Persistent `Receive-Only POS` pill, 1-tap **Open Cashier POS**, and current-shift incoming payment count only.
  3. **`Events Widget` (`NIP-52`):** Displays next 2–3 upcoming local community meetups, workshops, and market days published as `NIP-52` calendar events on the active Community Relay (locale-formatted date/time, neighborhood/area text tag with zero GPS, RSVP status pill, and 1-tap `"View All Events"`).
  4. **`Agenda Widget` (`NIP-52`):** Personal chronological schedule combining the member's RSVP'd `NIP-52` events with upcoming enrolled Classroom **drip-schedule unlock dates** and **homework target dates**. Strictly local/private to the user (never broadcasts private program cohort enrollment to public relays).
  5. **`Bitcoin Price Widget`:** Shows `1 BTC` and a practical everyday unit (e.g., `1,000 sats`) in the active Local Fiat Currency with clear rate-age timestamp (`"Updated 4m ago"`), 1-tap shortcut into Wallet's **Sats <-> Local Fiat Calculator**, non-color amber `degraded` caution badge if cached rate is `> 60 min` to `<= 24h` old, and strict **`> 24h` stale-rate Sats-Only suppression** (completely hides unreliable fiat conversion with non-color alert + `"Retry Rate Update"` while keeping sats always operational per [`AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md`](AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md) §3.2).
  6. **`News Widget` (`NIP-23`):** Displays recent local Community Relay `NIP-23` long-form announcements, newsletters, and featured Educator literacy articles with verified publisher/author attribution and offline cached preview.

---

### 6.3 Market Tab (3 Sub-Tabs + Unified Search + `+` FAB)

- **Unified Top Search Bar:** Single persistent search input pinned above the sub-tabs that queries **both products/deals AND merchants** simultaneously, returning clearly grouped sections (`Deals`, `Products`, `Verified Merchants`), clear-query button (`aria-label="Clear search"`), and optional neighborhood/area text filter chips (**strictly zero GPS proximity search** per `SEC-P1-002`).
- **3 Clean Sub-Tabs (Accessible `tablist` with Keyboard Arrow Support & Non-Color Active Underline):**
  1. **`Deals / Discounts`:** Verified Merchant discount campaigns featuring live **`NIP-40` countdown badges** (clock icon + human-readable remaining time, e.g., `"Ends in 2d 6h"`; transitions deterministically to `"Offer Ended"` offline via local clock), dual Local Fiat + Sats pricing, protected `Verified Merchant` badge, and relay-enforced `A5` anti-spam quotas (default 3 active/shop, 1 Townsquare broadcast / 24h, max 30 days).
  2. **`Products Grid`:** Responsive 2-column mobile / multi-column desktop grid combining Peer-to-Peer (`Member Listing`) and Merchant shop catalog items. Includes:
     - Horizontal **Category Filter Chips** (`All`, `Food & Groceries`, `Baby & Family`, `Crafts & Goods`, `Services`, `Favorites`).
     - **`Available` / `Sold` Status Filter** plus non-color card badges (`market.statusAvailable` checkmark + `"Available"` vs. `market.statusSold` strikethrough/tag + `"Sold"`).
     - Client-side EXIF-stripped photos respecting Low-Bandwidth tap-to-load placeholders.
  3. **`Merchants`:** Directory of Steward-verified local shops operating under decoupled Business Nostr Identities (`A1`). Each card displays the protected `Verified Merchant` badge, business area tag, category, catalog preview count, and taps into the full **Merchant Storefront** (catalog + active `NIP-40` deals + business hours).
- **Direct Card & Detail Actions:**
  - **1-Tap `NIP-17` DM:** Launches an end-to-end encrypted `NIP-17 / NIP-59` private chat with the seller or merchant pre-contexted with the listing/deal reference (retains first-contact unverified shield for P2P sellers and strictly bans `NIP-04`).
  - **Direct Anti-Swap `Pay` Button (Verified Merchants Only):** Available directly on Verified Merchant cards, Merchant Storefronts, and Deal details—launches the **Anti-Swap Checkout Gate** (`SEC-P1-004`) bound to the merchant's Steward-signed HTTPS `LNURL` / Spark payout target (never exposed for unverified P2P listings without explicit manual invoice review; strictly routed through `A2` Wallet-Activation Gate if wallet is locked).
  - **Favorites (`NIP-51`):** Accessible 1-tap bookmark toggle (`aria-pressed`, non-color filled vs. outline star/heart icon) persisted in the member's private/encrypted **`NIP-51` Favorites list** so saved merchants, deals, and products sync privately across devices without revealing shopping habits publicly.
- **Consistent `+` Primary Create FAB:** Opens `Add Product / Offer` (P2P Listing for Residents; choice of P2P Listing, Shop Product, or Merchant Discount Campaign for `merchant_owner` and `shop_manager`; hidden/blocked for `cashier_pos`).

---

### 6.4 Classroom Tab (Full LMS UX in MVP 1.0 + Educator Review Queue)

MVP 1.0 elevates Classroom from a simple content viewer into a complete, offline-resilient, privacy-preserving **Federated LMS**:

- **Classroom Cards Home View:**
  - Grouped clearly into **My Enrolled Cohorts (Role-Gated)** (e.g., *Bitcoin Babies* cohort, scoped strictly to Community Relay + cohort role, never leaked publicly) and **Open Community Courses** (available to all joined members; approved samples optionally exposed as `Public Classroom Preview` on the 7-Field Directory Card).
  - Every card displays protected **Verified Publisher Attribution** (`Canonical Curriculum Publisher` vs. `Verified Local Educator`), non-color completion progress bar + text (`"3 of 8 lessons · 38%"`), offline download pill (`"Saved Offline"`), and (for Educators) the `status.upstreamUpdated` badge (`A4`).
- **Inside Each Classroom (3 Inner Tabs: `Lessons`, `Q&A`, `Certificate / Progress`):**
  1. **Lesson List with Week-by-Week Drip-Schedule Lock Badges:**
     - Organized into weekly/module sections (`Week 1`, `Week 2`, ...).
     - Unlocked lessons show completion checkmark, audio duration, offline status, and homework status pill.
     - Upcoming drip-scheduled lessons display a prominent non-color **drip-schedule lock badge** (`lms.dripLocked` — padlock icon + explicit unlock schedule, e.g., `"Unlocks Week 3 · Mar 18"`). Locked lessons remain keyboard-focusable and announce their exact unlock date/week to screen readers without dead taps or cryptic errors.
  2. **Offline-First Lesson Reader (`SHA-256` Verified):**
     - **Offline Download Toggle:** Downloads lesson text, EXIF-stripped images, compressed audio, and **flattened static PDF handouts** with deterministic **SHA-256** integrity verification (`SEC-P1-005` / `INT-03`; active/scripted PDFs, SVG, HTML, JS, and video blocked fail-closed).
     - **Persistent Audio Player:** Local-language voice-over with play/pause, `-15s`/`+15s` skip, playback speed, transcript drawer, and strictly **LTR timeline scrubber** (even in RTL `ur`).
     - **Static PDF Viewer:** Built-in accessible reader for flattened static non-scripted PDF handouts with zoom, page navigation, and offline support.
  3. **Inline Self-Check Multiple-Choice Quiz:**
     - Embedded directly inside the lesson flow using accessible radio-group semantics (`fieldset`/`legend` equivalents).
     - Provides instant non-color feedback (`[Correct]` checkmark + explanation OR `[Try Again]` caution icon + hint) via a `polite` screen-reader live region; supports unlimited offline retries and syncs completion automatically on reconnect.
  4. **Homework Submission Sheet (`Submitted -> Reviewed -> Passed`):**
     - Accessible from lessons requiring educator-verified practice/reflection.
     - Supports **three safe input modalities** (single or combined):
       - **Text Response** (continuously autosaved locally while offline/online),
       - **EXIF-Stripped Photo** (client-side EXIF stripping + inline `safety.exifStripped` cue + safe raster MIME check, encrypted client-side via **Blossom Class B-2** per `A3`), and/or
       - **Voice Recording** (built-in mic recorder with live timer, pause/play review, retake, and compressed audio upload encrypted client-side via **Blossom Class B-2**).
     - **End-to-End Encrypted Delivery (`NIP-17 / NIP-59` + Blossom Class B-2):** Homework submissions are encrypted directly to the Cohort Educator key(s)—never posted to public feeds or unencrypted relay logs, protecting learner and family privacy.
     - **Deterministic Learner Status Tracker (Non-Color Icon + Text):**
       - `Draft` (saved locally) -> `Submitted` (`lms.homeworkSubmitted` — sent E2EE to Educator Review Queue) -> `Reviewed` (`lms.homeworkReviewed` — private E2EE Educator feedback received; if revision requested, allows clean resubmission) -> `Passed` (`lms.homeworkPassed` — educator verified).
  5. **Per-Classroom `NIP-29` Q&A Tab:**
     - Dedicated course/cohort discussion feed bound strictly to that Classroom's `NIP-29` group (role-gated cohorts remain strictly closed to cohort learners & educators; zero 1-click cross-posting to International).
     - Educator responses carry protected `Verified Local Educator` badges and support pinned `"Helpful Answer"` markers plus confidential `NIP-17` moderation reporting.
  6. **`NIP-58` Certificate / Badge Award Screen:**
     - Automatically unlocks once required lessons, quizzes, and homework statuses reach `Passed` and the Educator signs the completion award.
     - Displays Course Title, Verified Issuer Attribution, Completion Date, cryptographic signature summary, and an accessible celebration view (static/zero-motion under OS Reduced Motion).
     - **Privacy-First Visibility Control:** Defaults to **`Keep Private in My Classroom`** with an explicit opt-in toggle to **`Display on Community Profile`**—**never** auto-published to International public relays so maternal/program beneficiary status cannot leak globally.
- **Educator Review Queue Pane (Desktop & Mobile Educator Studio):**
  - Integrated directly inside **Educator Studio** alongside the Block Lesson Editor & Upstream Sync (`A4`).
  - **Desktop Multi-Pane:** Cohort/Lesson Filter Rail (`inline-start`) -> Submission Queue List filtered by `Needs Review` / `Reviewed` / `Passed` (`center`) -> **Grading Inspector** (`inline-end`) displaying decrypted learner text, inline audio playback, EXIF-stripped photo preview, plain-language private E2EE feedback composer (text or voice), 1-tap **`Request Revision (Mark Reviewed)`** or **`Mark Passed`** controls, and **`Issue Signed NIP-58 Certificate`** action (single or cohort batch confirmation).
  - **Mobile Parity:** Clean queue list -> full-screen Grading Inspector drill-down with keyboard and focus-restoration parity.

---

### 6.5 Townsquare Tab (Discord/Buzz-Style Channels + International + DMs)

- **Persistent Top 3-Way Scope Switcher (High-Contrast Segmented Bar with Distinct Scope Icon + Label):**
  1. **`Community` (Default — `scope.community.accent` + `scope.community.icon`):**
     - **Discord/Buzz-Style `NIP-29` Channel Navigation:**
       - *Mobile:* Active `#channel-name` header pill opens a clean slide-over **Channel Drawer** (`inline-start`, mirrored in RTL `ur`, trapping focus and restoring on close) showing unread indicators and channel lock icons.
       - *Desktop:* Persistent collapsible **Channel Rail** (`inline-start`) beside the active channel timeline and thread detail pane.
     - **Explicit Open vs. Role-Gated Private Channel Partitioning:**
       - **Open Community Channels:** e.g., `#general`, `#announcements` (read-only for non-Stewards; displays `"Only Community Stewards can post in #announcements"`), and `#discounts` (syndicated Verified Merchant `NIP-40` offers).
       - **Role-Gated Private Channels:** e.g., `#program-mothers` (Program Participants + Educators) and `#merchants` (Verified Merchants + `shop_manager` coordination)—indicated with a non-color padlock icon + role pill; hidden from unauthorized members, with unauthorized deep links returning neutral `permission-denied` without leaking channel topics, participant lists, or message snippets.
     - **In-Channel Filter Chips:** Compact horizontally scrollable filter row pinned below the channel header: `All` | **`Discounts`** | **`Photos`** | **`Pinned`** (accessible toggle chips using `aria-pressed`, non-color active fill + checkmark, keyboard navigable, 1-tap reset to `All`).
  2. **`International` (`scope.international.accent` + `scope.international.icon`):**
     - Classic Nostr follow feed from configured public relays.
     - **Persistent Public Warning Banner:** Slim non-dismissible scope header (`"International · Public Worldwide — Posts here are permanent and visible outside [Community Name]"`).
     - **Zero 1-Click Private-to-Public Cross-Posting (`SEC-P1-003`):** Retains strict prohibition against 1-click sharing or quote-reposting from any `NIP-29` Community channel, cohort, or Classroom Q&A to International, alongside mandatory confirmation gates before first-time public text posts and every International media post.
  3. **`DMs` (`NIP-17 / NIP-59` E2EE + Unread Badge):**
     - Promoted directly into the Townsquare top switcher with a non-color **Unread Count Badge** (pill + numeric count + screen-reader label `"Direct Messages, 2 unread"`).
     - Enforces `NIP-17 / NIP-59` E2EE exclusively (strict `NIP-04` ban), Blossom Class B-2 client-side E2EE media attachments, and first-contact unverified DM safety shield.
- **Consistent `+` Primary Create FAB:**
  - Anchored identically to `Market` (`inline-end` above dock): opens `New Note / Post` pre-locked to the current writable `NIP-29` channel (with scope indicator pill), `New Public Post` on `International`, or `New Encrypted Message` on `DMs`. Disabled/hidden on read-only channels (`#announcements` for non-Stewards).

---

### 6.6 Wallet Tab (Full Circular-Economy Wallet)

- **Top Balance & Privacy Card:**
  - Prominent dual **Local Fiat + Sats** balance (strict LTR numerals even in RTL `ur`), **1-Tap Hide Balance** toggle (`privacy.balanceHidden`, `aria-pressed`), Two-Part Sovereign Backup Kit pill, and persistent **`Wallet Locked (Backup Required)`** activation banner whenever Decision `A2` onboarding backup has not yet been completed.
- **Primary Action Bar (`Scan / Pay` & `Receive`):**
  - High-contrast `>= 48x48px` primary action buttons.
  - **Hard Non-Skippable Wallet-Activation Gate (`A2`):** Tapping **either** `Scan / Pay` **or** `Receive` while locked immediately launches the 12-word + 3-word verification flow (zero sats receivable or sendable until completed).
- **Contacts Tab / Strip (2-Tap Circular-Economy Pay):**
  - Compact quick-pay horizontal strip on Wallet Home plus an expandable full **`Contacts`** sub-view grouped into **Verified Merchants** (protected `Verified Merchant` badge + bound payout target), **Community Neighbors**, and **Nostr Follows**.
  - **2-Tap Pay Flow:** Tap Contact -> enter Local Fiat or Sats amount & confirm inside the **Anti-Swap Checkout Gate** (`SEC-P1-004`, showing verified vs. unverified status, fee cap, rate age—enforcing **`> 24h` stale-rate Sats-Only suppression** that hides unreliable fiat equivalents while keeping exact-sats checkout operational per [`AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md`](AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md) §3.2—and Spend PIN prompt above micro-limits).
- **Transaction & Zap History (Counter Receipts + `Pending Verification`):**
  - Unified chronological ledger combining in-store payments, incoming/outgoing Lightning transfers, and **`NIP-57` Zaps** (linked context to Townsquare post/author when applicable; masked cleanly when Hide Balance is active).
  - **1-Tap Counter Receipt:** Tapping any settled outgoing payment opens a high-contrast, full-screen **Counter Receipt** displaying Shop/Recipient Name, Verified Merchant badge, bold Local Fiat + Sats paid, exact timestamp, and settled checkmark—legible outdoors across a shop counter.
  - **`Pending Verification` Rows (`view-state="pending-verification"`):** Any in-flight payment or Zap interrupted by network drop renders with a locked amber clock icon + `"Pending Verification — Checking status"` badge (blocking duplicate accidental resends) with manual `"Check Status"` and automatic reconciliation on reconnect.
- **Built-In Sats <-> Local Fiat Calculator:**
  - 1-tap accessible modal/drawer directly from Wallet (and linked from Home's `Bitcoin Price Widget`).
  - Bidirectional real-time conversion between **Local Fiat**, **Sats**, and **BTC** (all numeric fields strictly LTR-isolated), displays rate timestamp + `> 60 min` to `<= 24h` amber `degraded` caution, enforces strict **`> 24h` stale-rate Sats-Only suppression** (disables/hides unreliable Local Fiat conversion with accessible `aria-disabled="true"` notice while keeping Sats <-> BTC display and exact-sats Send/Receive always operational per [`AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md`](AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md) §3.2), and provides 1-tap **`Use to Pay`** or **`Use to Request (Receive)`** handoff.
- **Quick Merchant POS Toggle (Role-Gated per `A1`):**
  - Rendered **exclusively** for `merchant_owner`, `shop_manager`, and `cashier_pos` as a clear mode switch in the Wallet header (`"Open Merchant POS"` / `"Open Receive-Only POS"`), enforcing strict role isolation (`cashier_pos` and `shop_manager` never view treasury spend controls or payout-target edits).
- **Advanced On-Chain L1 Deposit / Withdraw (Spend PIN Gated):**
  - Collapsed under an explicit **`Advanced · On-Chain (L1)`** disclosure section so everyday Lightning/Spark users are never overwhelmed by base-layer complexity.
  - **Strict Security Gate:** Requires **both** `A2` Wallet-Activation Gate unlocked **AND** fresh **Separate Wallet Spend PIN / Biometric authentication** before revealing L1 Withdraw controls (and displays plain-language fee & confirmation guidance: *"On-chain L1 transactions take ~10–60 minutes and incur Bitcoin network mining fees"*).
  - *L1 Deposit:* Displays LTR-isolated Bitcoin on-chain address + high-contrast QR (`surface.qrQuietZone`) + copy confirmation + minimum deposit guidance.
  - *L1 Withdraw:* Validates Bitcoin address syntax and active **network prefix** (`bc1` [`bc1q`/`bc1p`] / `1` / `3` mainnet vs. testnet/regtest mismatch blocked fail-closed), displays explicit network fee tier estimate (`Economy` / `Standard`) in Sats (plus Local Fiat only when rate age `<= 24h`), blocks sub-dust `< 546 sats` outputs and triggers mandatory **`20%` dust-exit warning** (`WALLET_DUST_EXIT_WARNING` per `SEC-P1-007`), and requires a high-friction **4-character chunked full Bitcoin L1 address confirmation** (strict LTR monospace with **zero middle-ellipsis truncation**, emphasizing first/last 6 chars) plus fresh **Separate Wallet Spend PIN / Biometric authentication** (never bypassed by quick-zap limits) before broadcast ([`AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md`](AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md) §3.2).

---

### 6.7 Settings Tab & Lightweight WCAG AA Themes/Backgrounds (MVP 1.0)

Structured into **7 clear sections** (single-column grouped menu on mobile; left category rail + detail pane on desktop):

1. **Profile:** Editable display name, optional client-side EXIF-stripped avatar, personal bio, protected role badges summary (read-only), and clear scope note distinguishing public Nostr profile fields (`kind: 0`) from private community attributes.
2. **Wallet & Backup Kit:** Two-Part Sovereign Backup Kit health (`0/2`, `1/2`, `2/2` — Part 1: 12-Word Wallet Recovery behind Spend PIN + screenshot/clipboard block; Part 2: `NIP-49` `ncryptsec` QR/printable card), Separate Wallet Spend PIN / Biometric Lock settings, Default Hide Balance on Launch toggle, and micro-zap Spend PIN limit.
3. **Nostr & Communities:** Relay status & custom `wss://` relay configuration (`NIP-11` capability check), **Switch Community**, **Join Community** (QR / Neighbor Vouch / 7-Field Directory Card), **Launch a New Community** wizard, External Signer pairing (including **Web Companion** `NIP-46` mobile pairing QR with 1-tap `Revoke Web Session` and `NIP-07` signer—zero browser `IndexedDB` seeds per `OQ-EXP-04` fail-closed onboarding in [`AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md`](AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md) §3.1), and Role Workspace shortcuts (`Educator Studio`, `Steward Desk` when granted).
4. **Merchant Settings (`merchant_owner` Only):** Strictly **hidden and inaccessible** (`permission-denied`) for `shop_manager`, `cashier_pos`, and Residents (`A1`). Houses Business Nostr Identity profile, Spend-PIN-gated **Payout Target** configuration, **Manage Shop Staff** (`cashier_pos` & `shop_manager` pairing + 1-tap revocation), and Merchant verification status.
5. **Language, Currency & Home Widget Toggles:**
   - Language picker (`en`, `fr`, `sw`, `ur` with immediate RTL flip for `ur`),
   - Display Local Fiat Currency override (`KSH`, `BIF`, `PKR`, `USD`, `EUR`, `ZAR`, etc.),
   - Low-Bandwidth / Data-Saver Mode toggle,
   - **Home Widget Toggles:** Independent accessible switches (`role="switch"`, `aria-checked`) for all 6 Home cards (`Wallet Widget`, `My Shop` [visible only for merchant/staff roles], `Events Widget`, `Agenda Widget`, `Bitcoin Price Widget`, `News Widget`).
6. **Notifications (Blind Push) & Privacy / Blocked:**
   - Global **Blind Push Notifications** toggle (explaining zero-content lock-screen wakeups per `SEC-P1-006`) + per-community & category mute controls,
   - **Muted & Blocked Accounts** list (with honest Nostr protocol scope explanation + 1-tap Unmute/Unblock),
   - Confidential Moderation Notices & **Member Appeals** status log,
   - Destructive **Sign Out / Wipe Local Device** (strictly gated behind explicit confirmation of both parts of the Two-Part Sovereign Backup Kit).
7. **Appearance (Lightweight WCAG AA Themes & Static Backgrounds — MVP 1.0):**
   - **Color Scheme Selector:** `Light` | `Dark` | `System`.
   - **Curated Lightweight Contrast-Safe Themes & Static Backgrounds (`theme.surfaceContrastSafe`):** Small curated palette of stack-agnostic semantic themes and ultra-light static surface textures/patterns engineered so every text/card/button pairing mathematically maintains **WCAG 2.1 AA contrast (`>= 4.5:1` normal text, `>= 3.0:1` UI & large text)**.
   - **Community Accent Toggle:** Optional `"Adapt to Active Community Accent"` switch applying safe community brand accents without ever compromising `scope.community` vs. `scope.international` distinction or QR contrast (**`surface.qrQuietZone` strictly remains dark-on-light across all themes and backgrounds**).
   - **Navigation & Motion Accessibility Controls:** `"Show Labels on Mobile Dock"` toggle (optional text labels under the 6 mobile dock icons) and explicit reflection of OS Reduced Motion preference.
   - **Explicit Deferral to Release 1.1:** Animated **"Living Backgrounds"** are **out of MVP 1.0** and deferred to **Release 1.1**. When introduced in Release 1.1, they MUST default to **automatic off** whenever OS **Reduced Motion**, **Low-Power / Battery Saver**, or **Low-Bandwidth Mode** is enabled.

---

### 6.8 Release 1.1 Reserved Tab (`Workshop`) — Visual & Privacy Placeholder Spec

To keep MVP 1.0 uncluttered while reserving a clean architectural home for post-MVP circular-economy tools:
- **Placement:** Reserved as the **7th navigation slot** (`Workshop`) in the Desktop Sidebar and Release 1.1 navigation evolution (not active in the MVP 1.0 6-icon mobile dock).
- **Planned Surface 1 — Community Tools Hub:**
  - **BTCmap Explorer:** Browse Bitcoin-accepting merchants by manually selected city/community area (**strictly zero mandatory user GPS**; preserves `SEC-P1-002`).
  - **Live Calls (Coffee Corner / Audio Rooms):** Community-scoped live audio/call rooms with explicit host moderation controls and low-bandwidth audio-only default.
- **Planned Surface 2 — Opt-In Privacy-First AI Assistant:**
  - **Disabled by Default (Strictly Opt-In):** Zero background scraping, zero automatic feed/chat indexing, and zero obstruction of any core app workflow if declined.
  - **Mandatory First-Use `"What AI Can / Cannot See"` Disclosure Card:** Before activation, displays a plain-language, high-contrast two-column contract requiring explicit user opt-in confirmation:
    - **What AI Can See (Only When You Explicitly Share):** Only the prompt text you type or a specific public article / open Classroom excerpt you explicitly attach in that session.
    - **What AI Can NEVER See (Hard Architectural Isolation):** Your Bitcoin wallet seed, balances, transaction/Zap history, `nsec`/`ncryptsec` keys, Spend PIN, `NIP-17` E2EE Direct Messages, confidential `NIP-56` moderation reports, E2EE Classroom homework submissions, or unshared private `NIP-29` cohort channels.
  - Provides a persistent 1-tap **`Clear Session / Disable AI Assistant`** control in both the Workshop header and `Settings -> Privacy`.

---

### 6.9 Six-State, Accessibility & Security-Preservation Addendum (§6 Expansion Surfaces)

All new §6 surfaces inherit the orthogonal **`view-state`** (`default | loading | empty | error | permission-denied | rate-limited | pending-verification`) and **`connectivity-state`** (`online | degraded | offline`) contract from §3.3, add semantic tokens `nav.activePill`, `lms.dripLocked`, `lms.homeworkSubmitted`, `lms.homeworkReviewed`, `lms.homeworkPassed`, `market.statusAvailable`, `market.statusSold`, and `theme.surfaceContrastSafe`, and satisfy the deterministic matrix below:

| §6 Surface | `default` | `loading` | `empty` | `error` | `permission-denied` | `rate-limited` | `offline / degraded` |
|---|---|---|---|---|---|---|---|
| **Home Role-Adaptive Card Grid (6 Cards)** | Active enabled cards (`Wallet`, role-gated `My Shop`, `NIP-52` `Events`/`Agenda`, `Bitcoin Price`, `NIP-23` `News`) in stable non-draggable grid. | Dimension-matched card skeletons (static in reduced motion) preventing layout jump. | All widgets toggled off -> `"Home widgets hidden"` + 1-tap `"Customize Home Widgets"` button; zero upcoming events -> `"No upcoming events yet"`. | Individual card fetch failure isolates error to that single card (`"Couldn't load News"` + `"Retry"` + opaque `trace_id`) without breaking other cards. | `My Shop` card strictly omitted for non-merchant/non-staff roles; Wallet Widget `Scan`/`Receive` gated by `A2` when `Locked (Backup Required)`. | Rapid manual card refresh bursts throttled gracefully with cached timestamp preserved. | Displays cached events, agenda, news, and last-synced balance (respecting Hide Balance); `Bitcoin Price` card displays amber `degraded` caution for `> 60m`–`24h` and **`> 24h` Sats-Only suppression** (hiding unreliable fiat rates while keeping sats operational). |
| **Market 3-Sub-Tab + Unified Search + Favorites (`NIP-51`)** | Unified search bar + `Deals/Discounts` (`NIP-40` countdown), `Products Grid` (`Available`/`Sold` + category chips), `Merchants` directory, 1-tap `NIP-17` DM, Anti-Swap `Pay`, Favorites toggle, `+` FAB. | Grid/list skeletons with fixed aspect ratio; inline search debounce indicator. | Search zero-match -> `"No matching items or merchants"` + `"Clear Search"`; empty Favorites -> `"Tap the bookmark icon on any merchant or item to save it here"`. | Failed `NIP-51` favorite sync or listing publish -> inline retry preserving draft/state; rejected unsafe MIME shows accessible error. | `cashier_pos` blocked from `+` FAB / listing creation; `shop_manager` blocked from payout edits; direct Anti-Swap `Pay` gated by `A2` when wallet locked. | Merchant discount publishing enforces Board-configurable `A5` quotas (`3 active / 1 per 24h / 30d NIP-40`); P2P spam throttled cleanly. | Cached listings/favorites browsable offline; `NIP-40` deals expire locally to `"Offer Ended"`; `degraded` warns on stale fiat rates (`> 60m`) and defers remote images in Low-Bandwidth Mode. |
| **Classroom Full LMS (Drip Locks, Quiz, E2EE Homework, Q&A, `NIP-58`, Educator Queue)** | Open & role-gated Classroom cards; drip-locked lesson badges; offline audio & static PDF viewer; inline quiz; E2EE homework tracker (`Submitted -> Reviewed -> Passed`); `NIP-29` Q&A; `NIP-58` award screen; Educator Review Queue. | Course/submission skeletons + SHA-256 verification progress bar; E2EE upload encryption progress indicator. | Learner zero enrollments -> `"Explore Community Courses"`; Educator Review Queue caught up -> `"No pending homework submissions"`; Q&A empty -> `"Ask the first question"`. | SHA-256 mismatch or active/scripted PDF blocked fail-closed; E2EE homework upload failure preserves local text/photo/voice draft + `"Retry Send"`. | Non-cohort member blocked from gated cohort & cohort Q&A; **drip-locked lessons** show non-color unlock date/week (`lms.dripLocked`); non-educator blocked from Educator Review Queue & `NIP-58` issuance. | Rapid Q&A posting or homework resubmission bursts show calm cooldown while preserving draft locally. | Downloaded SHA-256-verified lessons, audio, static PDFs, and self-check quizzes work 100% offline; homework drafts save locally (`"Connect to submit E2EE homework"`); Educator grading actions disabled offline. |
| **Townsquare Discord/Buzz Channels + Filter Chips + `DMs` Tab** | Top switcher (`Community` / `International` / `DMs` with unread badge), Channel Drawer/Rail (open + role-gated channels), filter chips (`All` / `Discounts` / `Photos` / `Pinned`), persistent International public banner, `+` FAB. | Channel timeline skeletons + drawer channel-list loading placeholders. | Empty channel -> `"Start the conversation in #[channel]"`; empty filter match -> `"No matching [Photos/Pinned/Discounts] in #[channel]"` + `"Show All"`. | Relay fetch failure or blocked MIME -> inline recoverable error + `"Retry"` + opaque `trace_id`. | Unauthorized deep-link to private channel (`#program-mothers`, `#merchants`) -> neutral `"Limited to authorized members"` (zero leaked topic/count); `#announcements` write denied for non-Stewards; zero 1-click private-to-public cross-posting. | Probation/spam channel post or DM flood -> inline cooldown banner preserving composer draft. | Cached channel threads & decrypted `NIP-17` DMs readable offline; partial `degraded` banner isolates unreachable scope (`Community` vs. `International`); new posts save to Outbox Draft. |
| **Wallet (Contacts, Counter Receipts, Calculator, POS Toggle, L1 On-Chain)** | Balance + Hide Balance, `Scan/Pay` & `Receive`, Contacts 2-tap pay, History + 1-tap Counter Receipt, Sats <-> Fiat Calculator, role-gated POS toggle, Spend-PIN-gated `Advanced · On-Chain (L1)`. | Balance/history skeleton; payment/L1 broadcast locked `"Sending..."` state preventing double-tap. | Zero contacts -> `"Neighbors and Verified Merchants you interact with appear here"`; zero transactions -> `"Ready for your first payment"`. | Invalid/wrong-network L1 address (`bc1`/`1`/`3` vs. testnet), sub-dust/`> 20%` dust-exit fee warning, expired invoice, or price mismatch -> clear cause, `"Balance unchanged"`, safe retry. | **`A2` Hard Wallet-Activation Gate** blocks `Scan/Pay`, `Receive`, Contacts pay, POS, and L1 until 12-word + 3-word check passes; **L1 Withdraw** requires 4-character chunked full-address confirmation (zero truncation) + fresh Separate Spend PIN/Biometric; POS toggle hidden for non-merchant/non-staff roles. | Rapid failed Spend PIN or rapid payment retries enforce cooldown lock. | Last-synced balance (respecting Hide Balance), Counter Receipts, and Calculator (`> 60m`–`24h` amber `degraded` caution; **`> 24h` Sats-Only suppression** hiding fiat conversion while keeping sats operational) work offline; interrupted sends/Zaps enter **`pending-verification`**; new Lightning/L1 sends disabled offline. |
| **Settings (7 Sections) & WCAG AA Appearance** | Grouped 7-section menu, `Light`/`Dark`/`System` + curated contrast-safe themes/static backgrounds, Community Accent toggle, Home Widget toggles, `en`/`fr`/`sw`/`ur` RTL switcher, Blind Push controls. | Inline busy state while validating custom `wss://` `NIP-11` relay profile or updating Blind Push registration. | Muted/Blocked list empty -> `"You haven't muted or blocked anyone"`; Appeals empty -> `"No moderation notices or appeals"`. | Non-compliant `NIP-11` relay or push registration failure -> inline error + `"Retry"` + opaque `trace_id` (foreground relay parity preserved). | **Merchant Settings** strictly hidden/denied for `shop_manager`, `cashier_pos`, and Residents (`A1`); Device Wipe gated behind Two-Part Backup Kit verification; Recovery Phrase reveal requires Spend PIN. | Repeated failed Spend PIN or relay-probe attempts throttled cleanly. | Appearance themes, RTL language switching, Hide Balance default, and Home Widget toggles apply **100% locally offline**; remote relay/push changes queue or prompt `"Connect to update"`. |

- **Security-Friction Non-Regression Assertion:** None of the §6 enhancements weaken any locked anti-abuse or privacy guardrail (`A1` staff isolation & owner-only Merchant Settings, `A2` Hard Non-Skippable Wallet-Activation Gate across Home/Market/Wallet/L1, `A3` Blossom Class B-2 client-side E2EE for DMs/reports/homework + EXIF stripping, `A4` SHA-256 media & flattened static PDF verification, `A5` Board-configurable Merchant Discount quotas, `SEC-P1-002` zero GPS, `SEC-P1-003` zero 1-click private-to-public cross-posting, `SEC-P1-004` anti-swap checkout, `SEC-P1-006` Hide Balance + Spend PIN + Blind Push, or `OQ-007` strict reporter-blind moderation).

