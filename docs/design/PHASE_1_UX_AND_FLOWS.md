# Phase 1 UX Architecture, Core User Flows & Community Safety Spec

- **Status:** `Updated — Phase 1 Operator Decisions Locked (Ready for Cross-Role Gate Re-Verification)`
- **Owner:** `design` (Exclusive Write Path: `docs/design/**`)
- **Reviewers Required:** `architect` (feasibility & API/relay state needs), `security-auditor` (re-verification of `SEC-P1-001` through `SEC-P1-008` UX controls), `qa-strategist` (observable 6-state acceptance criteria), **Human Operator** (confirmed Phase 1 UX & Security decisions locked below)
- **Policy Compliance:** Strictly **tech-stack-open** (zero UI frameworks, CSS libraries, component kits, or vendor SDKs locked prior to Phase 3 ADRs). Aligns with [`PHASE_1_DISCOVERY.md`](../planning/PHASE_1_DISCOVERY.md), [`DESIGN_AND_SAFETY_PRINCIPLES.md`](DESIGN_AND_SAFETY_PRINCIPLES.md), [`SECURITY_BASELINES.md`](../security/SECURITY_BASELINES.md), [`PHASE_1_THREAT_MODEL.md`](../security/PHASE_1_THREAT_MODEL.md), and insights from [`LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md`](../planning/LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md).

---

## 0. Scope Alignment & Experience Principles

### MVP Modules Covered in This Spec
1. **1-Step Onboarding, Separated Key Custody & Zero-GPS Community Join:** Instant local creation of **strictly separated key material** (distinct non-custodial Bitcoin/Lightning wallet seed isolated from a distinct Nostr identity keypair—e.g., Spark-compatible non-custodial layer, final SDK locked in Phase 3 ADR) -> **Separate Wallet Spend PIN / Biometric Lock** & **1-Tap Hide Balance** privacy mode -> **Zero-GPS Community Join** (In-Person Steward/Merchant QR Invite Scan, Neighbor Vouching, or Manual Community Directory -> Strictly Closed Pre-Join Lobby) -> guided **Two-Part Sovereign Backup Kit** (Mandatory Progressive Wallet Recovery Phrase Gate + `NIP-49` password-encrypted `ncryptsec` QR/printable card).
2. **Townsquare (Nostr Client) & Private E2EE Messaging:** Clear switcher between **Community Relay** (local circular-economy feed) and **International** (followed accounts on public relays), with fail-closed dual-scope publishing guardrails (zero 1-click private-to-public cross-posting/quote-reposting, mandatory confirmation before first-time public posts and public media, client-side EXIF stripping notice) and **NIP-17 / NIP-59 E2EE DMs**.
3. **Non-Custodial Wallet, Merchant POS & Receive-Only Cashier POS:** Instant in-app Zaps, physical in-store merchant QR scan/pay (`BOLT11` / HTTPS `LNURL` / Spark address) with anti-swap payment-target verification, dual local-fiat + sats clarity, 1-Tap Hide Balance, built-in **Merchant POS** (unlocked for `Verified Merchant` role), and MVP Step 1 **Receive-Only Cashier POS** for linked shop staff.
4. **Marketplace & Independent Merchant Discounts:** Peer-to-peer listings plus a dedicated **Merchant Mode** (operating under a decoupled Business Nostr Identity) uniting **Merchant POS**, **Manage Cashier POS** (staff pairing/revocation hook), and direct discount campaign publishing without a central approval bottleneck.
5. **Federated Classroom (Replacing Legacy External Workspace Dependency):** Mobile-first offline- and audio-friendly courses displaying **Verified Publisher Attribution** (Canonical Curriculum Publisher vs. Local Community Educator) with cryptographic educator signatures and **SHA-256** media integrity checks + a Notion-grade, structured block-based **Educator Studio** supporting local course authoring and curriculum translation without Notion.
6. **Community Board & Role System:** Multi-community switching, Public Community Directory Cards & Strictly Closed Pre-Join Lobby, role-adaptive surfaces (including Receive-Only Cashier POS), and transparent confidential moderation/appeal workflows over **NIP-17 / NIP-59 E2EE**.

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
    DesktopShell --> D3["Role Workspace Switcher: Member | Merchant Mode | Cashier POS | Educator Studio | Steward Desk"]
    DesktopShell --> D4["Utility Footer: Sync/Relay Health + Two-Part Backup Health + Language/Settings"]
```

#### Mobile Navigation Contract (Primary Everyday Surface)
- **Bottom Bar (5 Fixed Slots, Ergonomic Thumb Zone):**
  1. `Townsquare` — Community & International social feed + `NIP-17` E2EE Direct Messages entry.
  2. `Market` — Local peer listings & Verified Merchant Deals.
  3. **`Pay / Scan` (Elevated Center Quick Action)** — Single-tap launch directly into QR camera scanner (with immediate tabs for *Scan*, *Receive QR*, and *Paste Invoice*). Eliminates 2–3 taps at busy physical shop counters.
  4. `Classroom` — Federated & local courses, audio lessons, offline downloads.
  5. `Wallet` — Balance (local fiat + sats with **1-Tap Hide Balance** toggle), transaction history, receive/send, and **Two-Part Sovereign Backup Kit** health indicator.
- **Top Compact Header:**
  - `Inline-Start`: **Community Switcher Pill** (Active community avatar + name + chevron; opens Community Switcher & Community Board sheet).
  - `Inline-End`: **Notifications Bell** (unread count badge + non-color dot; OS lock-screen push alerts strictly obey **Zero-Content / Blind Wakeup** privacy per `SEC-P1-006`—showing generic `"New notification"` with zero satoshi amounts, sender names, or message snippets) and **Account / Role Avatar** (opens drawer containing Profile, **Switch to Merchant Mode**, **Cashier POS** [when paired], **Educator Studio**, **Steward Desk**, **Two-Part Backup Kit**, Offline Downloads, Language, and Settings).
- **Sticky Contextual Banner Slot (Below Header, Max 1 Visible at a Time):** Priority-ordered banner slot so mobile screens never stack multiple noisy alerts:
  1. Critical wallet/network alert (e.g., pending in-flight payment check).
  2. Offline / Community Relay disconnected notice.
  3. **Two-Part Sovereign Backup Kit** status nudge (escalates into mandatory Wallet Backup Gate per balance tier; reminds gently for Nostr `NIP-49` ID Card backup).

#### Desktop Navigation Contract (Authoring, Merchandising & Governance Surface)
- **Persistent Left Sidebar (Collapsible to Icon Rail on Narrow Viewports):**
  - **Community Switcher** at top (shows joined communities, unread counts, local currency tag, and `+ Join / Launch Community`).
  - **Primary Modules:** `Townsquare`, `Marketplace & Deals`, `Classroom`, `Wallet`, `Community Board`.
  - **Role Workspace Section** (rendered only for granted roles):
    - `Merchant Mode` (Built-in **Merchant POS**, **Manage Cashier POS** staff pairing/revocation hook, Discount Campaigns, Shop Listings, Business Profile)
    - `Cashier POS (Receive-Only)` (Standalone minimal receive-only register view when device is paired as shop staff; hides all spend/admin surfaces)
    - `Educator Studio` (Course Builder, Adopt/Translate Canonical Curriculum, Block Lesson Editor, Audio & Translation Manager)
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
- **Strictly Closed Unjoined Preview Rule (`OQ-UX-03`):** Selecting an unjoined community from the Community Directory **never** opens a read-only Townsquare feed or member roster. It opens only the 5-field **Public Community Directory Card** and **Strictly Closed Pre-Join Lobby** (Flow A3–A5).
- **Switching Feedback:** Switching joined communities triggers a polite screen-reader announcement (`"Switched to [Community Name]. Currency set to [KSH]."`), preserves wallet balance (since the non-custodial wallet is global to the user's separated wallet custody), preserves Hide Balance state, and resets any unsent community-scoped composer drafts with an explicit confirmation prompt if a draft is non-empty.
- **Self-Service Community Creation Entry (Community Board):** Eligible users can initiate *"Launch a New Community"* from the switcher drawer (guided wizard: Community Name, Welcome Summary, Primary Language(s), Local Currency, Join Policy `[Steward/Merchant QR Invite + Neighbor Vouching | Invite-Only (Steward Approval)]`—zero GPS options, Community Rules template, optional Public Classroom Preview selection, and Relay endpoint configuration).

---

### 1.3 Role-Adaptive Surfaces & Identity Decoupling

Carrying forward the validated circular-economy domain model (`LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:81`) and `SEC-P1-001` / `SEC-P1-004`, a member's **Personal Nostr Identity**, **Non-Custodial Wallet Seed**, **Business / Merchant Identity**, and **Receive-Only Cashier POS Pairing** are strictly decoupled.

| Role (Per-Community Scoped) | Default Surface Access | Additional Role-Adaptive Surfaces | Visible Trust Indicator | Key UX Boundary / Guardrail |
|---|---|---|---|---|
| **Unjoined Visitor** | Onboarding flow, **Public Community Directory Card** (5 safe fields only), **Strictly Closed Pre-Join Lobby**, Public Help | None | None | **Strictly closed pre-join:** Cannot view read-only feed, member roster, Marketplace listings, merchant details, or DMs. Only sees Community Name, Welcome Summary, Aggregate Member Count, Aggregate Verified Merchant Count, and optional public Classroom Preview. |
| **New Member (Probation)** | Townsquare (Read + rate-limited post), Wallet, Marketplace (Browse + Buy), Open Classroom | None | `"New Member"` subtle tag (internal to stewards; non-stigmatizing) | Subject to progressive posting/listing rate limits (`rate-limited` state explains cooldown gently); cannot vouch for newcomers until probation clears. |
| **Resident / Neighbor** | Full Townsquare (Community + International), `NIP-17` DMs, Wallet, Marketplace (Buy + P2P Sell), Open Classroom | Neighbor Vouching (rate-limited QR vouch for local newcomers) | Optional community membership badge | Peer listings labeled `"Member Listing"` (never styled like a Verified Merchant); vouching subject to monthly quota and accountability linkage. |
| **Program Participant** *(e.g., Bitcoin Babies)* | All Resident surfaces + Program Announcements | Cohort-gated Classroom tracks, Cohort discussion threads | Cohort badge (visible only inside Community Relay, **never** leaked to International profile or public `kind: 0`/`3`) | Privacy default prevents exposing program/beneficiary status or individual aid/grant disbursements on global public relays or public feeds. |
| **Verified Merchant (Owner)** | All Resident surfaces + **Merchant Mode Switcher** (separate Business Nostr Identity) | **Merchant Mode:** Built-in **Merchant POS**, **Manage Cashier POS** (staff pairing/revocation hook), Discount Campaign Publisher, Shop Listings, Business Profile | System-controlled Steward-signed **Verified Merchant Badge** (business name + verification status) | Operates under distinct Business Identity decoupled from Personal Identity; badge rendered outside editable display name; payment target cryptographically bound (`SEC-P1-004`). |
| **Cashier / Shop Staff *(Receive-Only POS — MVP Step 1)*** | Dedicated minimal **Receive-Only Cashier POS** surface paired to the verified Business Identity | Live sale keypad (local fiat/sats), verified store checkout QR/invoice generator, live `"Payment Received!"` confirmation & current-shift incoming receipt view | Persistent **`Receive-Only POS`** header badge + Verified Shop Name | **Strict receive-only isolation (`OQ-UX-07`):** Zero access to store spend keys/wallet seed, withdrawals/sends, treasury totals, payout-address changes, discount campaign publishing, or shop admin controls. Instantly revocable by Merchant Owner. |
| **Educator *(Canonical Publisher or Local Educator)*** | All Resident surfaces + **Educator Studio** | Course/Module/Lesson block editor, **Adopt & Translate Canonical Curriculum**, Audio recorder/uploader, Multi-language & RTL translation manager, Draft/Publish controls | Protected **Canonical Curriculum Publisher** OR **Verified Local Educator** attribution badge | Cryptographically signed lesson snapshots + SHA-256 media integrity (`SEC-P1-005`); draft lessons isolated from learners until explicit `Publish`; local adaptations preserve upstream attribution cleanly. |
| **Community Steward / Moderator** | All Resident surfaces + **Steward Desk** | Reporter-Blind Moderation Queue (`NIP-17` / `BUD-09`), Merchant Verification Queue, **QR Invite Generator & Revocation**, Vouch/Role Manager, Community Rules, Signed Immutable Audit Log | **Community Steward Badge** (Community-scoped only, verified against pinned community authority key) | High-impact actions require confirmation dialog + reason code; reporter-blind by default; **cannot access, recover, or freeze any member's non-custodial wallet**. |

---

### 1.4 Stack-Agnostic Semantic Design Token Contract

All visual decisions are expressed as semantic contracts (not CSS/toolkit names) to enforce accessibility, scope clarity, shared-device privacy, and RTL readiness across Phase 3+ implementations:

| Token Category | Semantic Token Name | Purpose & Observable Behavioral Rule |
|---|---|---|
| **Scope Identity** | `scope.community.accent` + `scope.community.icon` | Anchors **Community Relay** surfaces (warm community hue + local/house/group icon + explicit text label `"Community"`). Never relies on color alone. |
| **Scope Identity** | `scope.international.accent` + `scope.international.icon` | Anchors **International** public relay surfaces (distinct high-contrast cool hue + globe icon + explicit text label `"International · Public Worldwide"`). |
| **Trust & Verification** | `trust.verifiedMerchant` | Dedicated system badge styling + checkmark-storefront icon; prohibited inside free-text user display names. |
| **Trust & Verification** | `trust.publisherCanonical`, `trust.publisherLocalEducator` | Protected Classroom attribution badges distinguishing **Canonical Curriculum Publishers** (e.g., *Bitcoin Babies* shield-book icon) from **Verified Local Educators** (educator icon + community tag) and adaptation provenance. |
| **Trust & Verification** | `trust.unverifiedWarning` | High-visibility caution badge + alert icon for unverified external payment targets, payment-target changes, unverified International DMs, or unverified P2P sellers. |
| **Role & Privacy** | `role.cashierReceiveOnly`, `privacy.balanceHidden` | `role.cashierReceiveOnly` anchors a persistent `"Receive-Only POS"` lock pill on Cashier screens; `privacy.balanceHidden` renders masked balance (`••••`) paired with an eye-off icon + accessible toggle label (`"Balance hidden — activate to show"`). |
| **Monetary & Action** | `action.payPrimary`, `status.settled`, `status.pending`, `status.failed` | High-contrast payment confirmation, pending lock (prevents double-tap), settled receipt, and safe failure states—each paired with distinct icon + text. |
| **Moderation & Safety** | `safety.contentWarning`, `safety.destructive`, `safety.stewardNotice`, `safety.exifStripped` | Clear distinction between reversible caution states, high-impact destructive confirmations, and calm inline EXIF-removal trust cues on media uploads. |
| **Contrast & Legibility** | `contrast.textNormal (>= 4.5:1)`, `contrast.uiAndLarge (>= 3.0:1)`, `surface.qrQuietZone` | High-contrast QR surface strictly forces light background + dark modules with mandatory quiet zone regardless of dark-mode preference (outdoor scanner & printable `NIP-49` backup card reliability). |
| **Touch & Spatial** | `touch.targetMin (>= 44px / 48px mobile POS)`, `layout.direction (logical inline-start/end)` | Prevents mis-taps on low-end screens; enforces native mirroring for RTL locales (`ur`). |
| **Motion** | `motion.standard`, `motion.reduced (instant/crossfade 0ms)` | Honors OS reduced-motion preference across all sheets, tabs, live feed inserts, and Zap feedback. |

---

## 2. Core End-to-End User Flows

### 2.1 Flow A: 1-Step Onboarding, Separated Key Custody, Zero-GPS Join & Two-Part Sovereign Backup Kit

```mermaid
flowchart TD
    A0["Entry: Language Selector (en / fr / sw / ur) + Start Fresh vs Restore"]
    A0 -->|Start Fresh| A1["1-Step Local Creation: Separated Bitcoin Wallet Seed + Separated Nostr Identity Keypair"]
    A0 -->|Restore| A1R["Independent Restore: Wallet 12 Words AND/OR NIP-49 ncryptsec QR Card or External Signer"]
    A1 --> A2["Set Separate Wallet Spend PIN / Biometric Lock + Hide-Balance Option + Optional Display Name"]
    A1R --> A2
    A2 --> A3["Zero-GPS Community Join Gate: Choose Admission Method"]
    A3 -->|Primary: In-Person QR| A4Q["Scan Steward / Verified Merchant Short-TTL Invite QR (or Enter Code)"]
    A3 -->|Primary: Neighbor Vouch| A4V["Show Personal Digital ID QR for Established Neighbor WoT Vouch"]
    A3 -->|Fallback: Directory| A4D["Manual Community Directory -> 5-Field Public Directory Card -> Strictly Closed Lobby"]
    A4Q --> A5["Community Rules Summary & Explicit Agree + Join"]
    A4V --> A5
    A4D -->|Scan QR / Vouch / Request Admission| A5
    A5 --> A6["Land in Townsquare (Community Relay) + Two-Part Sovereign Backup Kit Card (0/2)"]
    A6 --> A7W["Part 1: Wallet Recovery Phrase (12 Words) — Progressive Mandatory Gate Before Significant Sats or Merchant Mode"]
    A6 --> A7N["Part 2: Nostr Identity Backup (NIP-49 Password-Encrypted ncryptsec QR / Printable Card) — Zero Wallet Access"]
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
   - **1-Tap Hide Balance Setup:** Offers a clean toggle (`"Hide my Bitcoin balance by default on home screens"` — recommended for shared family phones) alongside an optional Display Name and optional profile photo (displaying `"Location & camera details automatically removed before upload"` via client-side EXIF stripping).
3. **Zero-GPS Community Join & Strictly Closed Pre-Join Lobby (`A3` -> `A5` — Resolves `OQ-UX-03` & `SEC-P1-002`):**
   - **Hard Privacy Invariant:** **GPS / device geolocation is completely removed** from onboarding, discovery, and access control. The app never requests OS location permissions for community admission and never collects, logs, stores, or publishes GPS coordinates or fine geohashes.
   - **Path 1 (Primary): In-Person Steward / Merchant QR Invite Scan (`A4Q`):**
     - Member scans a time-limited, single-use or bounded cryptographic invite QR (`NIP-43` claim) displayed in person by a Community Steward or Verified Merchant at clinics, meetups, or physical shops (with manual invite-code typing fallback for damaged cameras).
     - Instant validation card displays: `"Valid invite for [Community Name] · Role: [Resident / Program Participant]"`.
   - **Path 2 (Primary): Neighbor Vouching (`A4V`):**
     - Newcomer taps `"Get Vouched by a Neighbor"` to display their personal **Digital ID QR (`npub` only — zero wallet info)**.
     - An established, non-probationary neighbor scans the QR and submits a signed, rate-limited Web-of-Trust vouch (`"Vouching for [Display Name] to join [Community Name]"`).
     - Live status updates clearly (`"Vouch received from [Neighbor] — Welcome!"` or `"1 of 2 neighbor vouches received"` if the community policy requires 2-of-N).
   - **Path 3 (Fallback): Manual Community Directory -> Strictly Closed Pre-Join Lobby (`A4D`):**
     - Newcomer manually searches or selects their town/community from the public directory (zero GPS sorting/collection).
     - **Public Community Directory Card (Strictly Capped to 5 Safe Fields):** Every unjoined community card displays **ONLY**:
       1. **Community Name**
       2. **Welcome Summary**
       3. **Aggregate Member Count** *(integer only—zero member list)*
       4. **Aggregate Verified Merchant Count** *(integer only—zero merchant personal info)*
       5. **Optional Public Classroom Preview** *(only explicitly public sample lessons, if enabled by the community)*
     - **Strictly Closed Pre-Join Lobby:** Tapping a directory card enters a **Strictly Closed Pre-Join Lobby** (`permission-denied` isolation from private spaces: **no read-only Townsquare feed, no member roster, no private posts, no Marketplace listings, no DMs**). Displays the 5-field summary, Community Rules preview, and clear admission CTAs: `"Scan Steward / Merchant QR"`, `"Show My ID QR for Neighbor Vouch"`, or `"Request Steward Admission"` (rate-limited).
   - **Community Consent (`A5`):** Displays Community Name, local fiat currency, primary language(s), Steward verification notice, and 3–5 bullet **Community Rules Summary** with an explicit `"Agree & Join Community"` CTA.
4. **Guided Two-Part Sovereign Backup Kit (`A7W` & `A7N` — Zero-Key-Loss UX, Resolves `OQ-UX-01` & `SEC-P1-001`):**
   - To eliminate cognitive overload from separated keys while guaranteeing zero accidental key loss, Wallet and Settings present a single unified **Two-Part Sovereign Backup Kit** checklist (`"0 of 2 Saved"` -> `"2 of 2 Protected"`) featuring simple visual cards and **localized audio guidance (`en`, `fr`, `sw`, `ur`)** explaining why the two keys are separate (*"1. Your Money Words protect your Bitcoin. 2. Your Community ID Card protects your profile, shop badge, and courses."*).
   - **Part 1 — Wallet Recovery Phrase (12 Words — Protects Your Bitcoin):**
     - **Progressive Custody Gating (Strict Non-Skippable Above Threshold per `SEC-P1-001`):**
       - **Tier 0 (`0 sats`, Day 1 exploration):** Gentle non-blocking card in Wallet (`"Part 1 of 2: Save your 12 Money Recovery Words"`).
       - **Tier 1 (`> 0 sats` micro-balance below community threshold):** Persistent non-dismissible top card in Wallet + non-color status dot on Wallet nav icon (`"Backup Needed — Save 12 Money Words so Bitcoin isn't lost if phone breaks"`).
       - **Tier 2 (`>=` configurable community balance threshold, before receiving significant sats/grants, before enabling Merchant Mode / POS payouts, or before signing out/wiping device):** **Mandatory Blocking Backup Gate**. The user **must** complete the interactive 3-word verification check to proceed (**never** bypassable via a simple "I understand" checkbox alone).
     - **Wallet Backup Ceremony UX:**
       - Requires **Wallet Spend PIN / Biometric re-auth** before revealing words.
       - Enables **OS screenshot & screen-recording block** (screenshot-deterrent surface protection) and **disables clipboard copy** of recovery words to prevent clipboard snooping by other installed apps.
       - Displays 12 numbered BIP-39 words in 2 clean columns with **strict LTR isolation** (even in Urdu RTL mode), paired with visual + local-language audio warning: *"Write these 12 words on paper and keep them hidden. Never take a photo, never save to cloud, and NEVER share with anyone—even Community Stewards or Support."*
       - Interactive **3-Word Verification Check** confirms accurate transcription before marking Part 1 `Protected ✓`.
       - *Honest Recovery-Bundle Status (`SEC-P1-007`):* Displays a quiet `"Wallet state backup: Encrypted & Synced"` status indicator (plus honest plain-language guidance on Spark unilateral-exit fees/small balances) without exposing cryptographic jargon or locking Phase 3 storage vendors.
   - **Part 2 — Nostr Identity Backup (`NIP-49` Password-Encrypted `ncryptsec` QR / Printable Card — Protects Social, Merchant & Classroom Identity):**
     - Accessible anytime from the Backup Kit checklist (strongly nudged after joining a community, earning a Verified Merchant/Educator role, or completing Classroom lessons).
     - **Hard Separation Invariant:** Part 2 **never** reads, displays, or exports Bitcoin Wallet seed material.
     - **Guided 3-Step Flow:**
       1. *Create Backup Passphrase:* User sets a memorable passphrase (with localized audio tip: *"Choose 3–4 easy-to-remember words, different from your Wallet PIN. Keep them safe—this locks your Community ID Card"*).
       2. *Generate `NIP-49` Encrypted Card:* Client generates a password-encrypted **`ncryptsec` QR & Printable Sovereign ID Card** displaying: Community Member Display Name, public `npub` preview, high-contrast dark-on-light QR with mandatory quiet zone (`surface.qrQuietZone`), LTR-isolated `ncryptsec1...` string, and an unmistakable label: **`"Community ID Backup (Encrypted) · Contains NO Bitcoin"`**.
       3. *Save & Verify:* User saves/prints the card offline (or stores the card on a secondary safe medium) and confirms their passphrase once to mark Part 2 `Protected ✓`.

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
    B6 -->|Community Relay| B7C["Attach Optional Media (Client-Side EXIF Stripped Notice + Private Media Class)"]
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
   - Enforces safe media allowlists (raster images & approved audio/video only; SVG, HTML, scripts, and active files strictly rejected with an accessible field error).
   - Private Community & DM media visibly indicates private handling (client-side E2EE or auth-gated community Blossom with auto-mirroring disabled), whereas International media triggers the public-media confirmation gate above.
5. **Scope-Separated Profiles & Social Graph Clarity (`SEC-P1-003`):**
   - Profile settings clearly separate **Local Community Profile** (local nickname, cohort/program badge, neighbor contacts—strictly confined to the authenticated Community Relay) from optional minimal **Public International Profile** (`kind: 0` / `kind: 3` / `kind: 10002` never sync local member rosters or private community relay URLs to public relays).
   - Honest protocol cues clarify: Community Relay posts are *"Moderated by local Community Stewards (avoid sharing sensitive medical/ID records in group feeds)"*, while International posts are *"Permanent on public Nostr relays; local Stewards cannot delete them."*
6. **Private Direct Messages Strictly Over `NIP-17` / `NIP-59` E2EE (`SEC-P1-003`, `SEC-P1-008`, `SEC-P1-010`):**
   - All 1:1 DMs (neighbor-to-neighbor, customer-to-merchant, steward-to-member) strictly use **NIP-17 / NIP-59 Gift-Wrapped End-to-End Encryption** (hiding content AND sender/recipient metadata from relay operators; legacy `NIP-04` is strictly prohibited).
   - Every DM thread header displays a calm non-color lock indicator (`"Encrypted private chat (NIP-17)"`).
   - **First-Contact Impersonation Shield:** When an unverified International pubkey sends a DM, the thread opens behind an explicit caution header (`trust.unverifiedWarning`): *"Outside your community · Unverified account. Never share Recovery Words or send unverified payments."* paired with immediate `Block` and `Report` actions.

---

### 2.3 Flow C: In-Store Merchant QR Payment, Built-In Merchant POS, Receive-Only Cashier POS & In-App Zaps

```mermaid
flowchart TD
    C0["Trigger: Bottom Bar Quick Pay / Scan QR (Balance Masked if Hide-Balance Active)"]
    C0 --> C1["QR Scanner (Camera + Torch + Paste Invoice + Switch to Receive)"]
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
- **1-Tap Hide Balance & Spend PIN Integration (`SEC-P1-001`):**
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
- Tapping the Zap button on a post/lesson opens a compact bottom sheet (mobile) or popover (desktop) with 3–4 customizable presets showing **both sats and local fiat equivalent** (e.g., `21 sats (~KSH 3)`, `100 sats (~KSH 14)`, `500 sats (~KSH 70)`, `Custom`) + optional short appreciation note.
- Presets below user's Quick-Zap limit confirm in 1 deliberate tap (`"Send 100 sats Zap"`); amounts above threshold route through full confirmation + Separate Wallet Spend PIN / Biometric Lock.
- Displays pending -> settled indicator on the post; if network drops mid-flight, transitions to persistent **`pending-verification`** (do NOT re-zap) and auto-reconciles on reconnect; definite Zap failures never auto-retry silently without user visibility.

#### Sub-Flow C3: Member Receive, Built-In Merchant POS & MVP Step 1 Receive-Only Cashier POS (`OQ-UX-07`, `SEC-P1-004`)
- **Member Receive:** 1-tap from Wallet or Quick-Pay tab; displays high-contrast QR (strictly forced dark-on-light quiet zone `surface.qrQuietZone`), Lightning/Spark receive copy button, and optional `"Set Amount"` toggle (Fiat or Sats), while honoring 1-Tap Hide Balance on the header.
- **Built-In Merchant POS (Merchant Owner Mode — Unlocked by `Verified Merchant` Role):**
  - Automatically unlocked inside **Merchant Mode** (separate Business Nostr Identity) once a Community Steward issues the shop's cryptographic `Verified Merchant` role (and after the owner completes Part 1 Wallet Recovery Phrase backup per Tier 2 gate).
  - Features an oversized outdoor-readable keypad (`>= 48px` targets) defaulting to local fiat currency -> generates an instant customer-facing checkout QR/invoice cryptographically bound to the verified shop -> triggers a clear audio chime + high-contrast `"Payment Received!"` banner and logs to the merchant's daily local shift ledger (exportable summary, zero custodial lock-in).
- **MVP Step 1: Receive-Only Cashier POS Mode (Linked Shop Staff):**
  - **Owner Staff Management Hook (`Merchant Mode -> Manage Cashier POS`):**
    - Merchant Owner can tap `"+ Link Cashier POS Device"` (requires Wallet Spend PIN / Biometric re-auth) to generate a short-TTL pairing QR/code binding a staff phone or counter tablet strictly as a **Receive-Only Cashier POS** for that verified Business Identity.
    - Displays active linked cashier devices (label, paired date, last checkout time) with a **1-Tap `"Revoke POS Access"`** button (with confirmation dialog) so lost devices or departed employees are cut off instantly.
  - **Cashier POS Experience:**
    - Launches straight into a focused register view anchored by a persistent non-color **`Receive-Only POS · [Verified Shop Name]`** badge (`role.cashierReceiveOnly`).
    - **Permitted Actions:** Enter customer total (fiat/sats), generate verified shop checkout QRs/invoices bound to the shop's payout target, view live `"Payment Received!"` confirmations (entering persistent **`pending-verification`** if connectivity drops during an active checkout check so settlement reconciles automatically on reconnect without prompting duplicate customer payment), and check current-shift incoming payment receipts.
    - **Strictly Blocked Actions (Zero Privilege Surface):** No store treasury balance visibility, no Send/Withdraw/Zap actions, no wallet recovery phrase or spend keys on device, no payout-address editing, no discount campaign publishing/pausing, and no shop profile or staff settings.
  - *Phase 1/2 Follow-Up Logged (`OQ-UX-07-FOLLOWUP`):* Deeper multi-employee granular delegation (e.g., permitting trusted staff to publish/pause discount campaigns or edit shop inventory) is intentionally deferred beyond MVP Step 1.

---

### 2.4 Flow D: Independent Merchant Discount Campaign Creation & Discovery

#### Design Goal: Autonomy Without Fraud or Chaos (`SEC-P1-004`)
- **No Central Approval Bottleneck:** Once a local Community Steward physically verifies a shop once—issuing a revocable cryptographic `Verified Merchant` role/badge bound to the shop's separate **Business Nostr Identity**—the Merchant Owner independently creates, edits, pauses, and publishes discount campaigns directly to the Community Relay and Marketplace Deals tab.
- **Relay-Enforced Role Gating & Anti-Spam Guardrails:** Community relays reject official `Merchant Discount` event kinds unless signed by an active `Verified Merchant` pubkey, and enforce transparent per-merchant cadence/active-campaign limits so no shop floods Townsquare. Unverified residents can still post peer-to-peer items in Marketplace (`"Member Listing"`) under probation/rate limits, but cannot publish official Discount Campaigns or display a Verified Merchant Badge. *(Receive-Only Cashier POS staff cannot create or modify campaigns in MVP Step 1.)*

#### Merchant Creation Flow (Mobile & Desktop — Merchant Owner Only)
1. **Enter Merchant Mode:** Tap role switcher -> `Merchant Mode` (uniting **Merchant POS**, **Manage Cashier POS**, and **Discount Campaigns**; persistent banner confirms active Business Identity: *"Operating as: Mama Amina Fresh Produce · Verified Merchant"*).
2. **Guided Campaign Composer (1-Page Split Preview on Desktop; 2 Compact Steps on Mobile):**
   - **Offer Details:** Headline (e.g., *"10% off fresh vegetables when paying with Bitcoin"*), Discount Value (% off, fixed fiat/sats off, or bundle), Category tag, optional **Neighborhood / Area Tag** *(manual shop label only—zero GPS)*, optional photo (auto-compressed + client-side EXIF stripped with inline `"Location & camera details removed"` notice; zero SVG/HTML).
   - **Link & UGC Safety (`SEC-P1-004`):** Arbitrary clickable external URLs are disabled inside discount cards by default (preventing phishing redirects); zero raw HTML or inline scripts.
   - **Validity & Availability:** Start/End date-time (presets: *Today Only*, *This Weekend*, *7 Days*, *Custom*), optional quantity-cap text (e.g., *"First 20 customers"* — **informational display text only**, never an atomic server-side coupon counter; merchants manually close availability early via 1-tap `Pause / Sold Out`, matching the MVP exclusion of atomic server-side coupon counters), Shop Hours & Landmarks (auto-filled from Business Profile).
   - **Cryptographic Payment Link:** Auto-attaches the shop's signature-bound HTTPS LNURL / Spark payment target signed by the Verified Merchant `pubkey` so customers tapping `"Pay Merchant"` get automatic anti-swap and price-mismatch verification in Flow C.
   - **Publish Scope (Explicitly Anchored):** Locked to active **Community Relay** (`"Publish to [Kibera Community] Deals & Townsquare"`), showing remaining campaign quota if applicable.
3. **Live Preview & Publish:** Displays exact card preview with protected **Verified Merchant Badge**, expiry countdown, and `"Publish Offer"` confirmation.
4. **Live Campaign Lifecycle Controls:**
   - Dashboard tabs: `Active`, `Scheduled`, `Paused / Sold Out`, `Expired`.
   - **1-Tap `"Pause / Sold Out"` Button:** Lets a busy shopkeeper immediately stop an offer mid-day when stock runs out; updates discovery cards to `"Offer Ended"` cleanly.
   - **1-Tap `"Reuse Offer"`:** Duplicates a past campaign with fresh dates for effortless recurring market-day specials.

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
2. **Cryptographic Integrity & Anti-Poisoning Verification (`SEC-P1-005`):**
   - **Verified Educator Signature Gate:** Before rendering any lesson, the client verifies that the lesson index/snapshot is cryptographically signed by an authorized `Canonical Curriculum Publisher` or community-verified `Educator` pubkey against the pinned trust root. Spoofed or unverified lesson events are **blocked fail-closed** (protecting mothers from fake medical advice or seed-phishing lessons).
   - **Immutable SHA-256 Media Verification:** Every audio track and lesson image fetched from Blossom is checked against the signed lesson's immutable **SHA-256 content hash**. If a blob fails hash verification, playback/rendering is blocked with an accessible recoverable warning (`"Lesson media failed safety verification — blocked for your safety"` + `"Retry Download"` / `"Report Issue"`).
3. **Accessible Lesson Consumption View:**
   - **Sticky Audio Lesson Bar (Top or Bottom Dock):**
     - Play/Pause, `-15s / +15s` rewind/forward, playback speed (`0.75x`, `1x`, `1.25x`), accessible scrub slider, and offline-cached indicator (`Ready Offline · Verified`).
     - Supports listening with screen locked / while scrolling text transcript, essential for low-literacy learners and busy parents.
   - **Readable Structured Content:**
     - Headings, concise paragraphs, highlighted **Key Takeaway** callouts, bullet checklists, compressed EXIF-stripped images (with mandatory alt text + `"Tap to load image"` option when Low-Bandwidth Mode is active).
     - Optional quick self-check quiz (instant non-punitive feedback with audio/plain-language explanations).
   - **Completion & Community Reinforcement:**
     - Clear `"Mark Lesson Complete"` button (updates progress locally immediately; queues sync when offline with subtle badge `"Saved locally · syncs when online"`).
     - Contextual `"Ask a Question in Classroom Thread"` button launches a scoped composer locked to the Community/Cohort Relay.
     - Optional `"Zap Educator"` gratitude button (routes to Flow C2 if educator enabled tips).

#### Sub-Flow E2: Educator CMS Authoring & Federated Translation Flow (Notion-Free Studio — Resolves `OQ-UX-06` & `SEC-P1-005`)

```mermaid
flowchart LR
    E1["Educator Studio: Start New Local Course OR Adopt Canonical Curriculum"]
    E1 --> E2["Course Workspace: Module & Lesson Outline (Drag or Keyboard Reorder)"]
    E2 --> E3["Structured Block Editor (Slash / Plus Menu: Heading, Text, List, Callout, Image, Audio, Quiz)"]
    E3 --> E4["Media & Audio: Client EXIF Strip + Safe MIME Check + Auto SHA-256 Hash + Voice Recorder"]
    E3 --> E5["Federated Translation & RTL Switcher (Source Canonical / Target EN, FR, SW, UR Split View)"]
    E5 --> E6["Preview Modes: Mobile Learner | Low-Bandwidth | Verified Attribution & Offline Check"]
    E6 --> E7["Explicit Signed Publish (Verified Educator Key + Immutable Provenance & SHA-256 Manifest)"]
```

- **Why Local Educators Will Never Need Notion:**
  1. **Federated Curriculum Adoption & Local Authoring (`OQ-UX-06`):**
     - Local verified Educators can either **create original local courses** OR browse **Verified Canonical / Shareable Curricula** (e.g., *Bitcoin Babies* foundational maternal & Bitcoin literacy modules) and tap **`"Adopt & Translate for [Community Name]"`**.
     - Adopting imports every structured block directly into Educator Studio while locking immutable upstream attribution metadata (`Based on Verified Canonical Curriculum: [Publisher] · vX`), and surfaces non-disruptive `"Upstream curriculum update available — review changes"` alerts when the Canonical Publisher improves a lesson.
  2. **Zero-Friction Outline Management:** Add modules and lessons inline from the left sidebar (desktop) or collapsible outline drawer (mobile); reorder via drag-and-drop AND accessible `"Move Up / Move Down"` buttons.
  3. **Clean Structured Block Editor:** Pressing `/` on desktop or tapping `+ Add Block` on mobile opens a compact block picker:
     - `Heading (H2/H3)`, `Text Paragraph`, `Bullet / Numbered List`, `Checklist`, `Key Takeaway Callout`, `Image` (prompts for required **Alt Text**, strips EXIF client-side, rejects SVG/HTML, computes immutable **SHA-256 hash**), `Audio Lesson Block` (record local-language voice-over directly via mic with pause/retake OR upload verified audio file + SHA-256 hash, paired with optional written transcript), `Quick Check Question`.
     - **Security & Portability Guarantee:** Strict structured block schema—zero raw HTML/script embedding (`SECURITY_BASELINES.md` UGC invariant).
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
| **Fully Offline** | Single slim, non-blocking top status pill (`"Offline Mode · Showing saved content"`). | Read cached Townsquare & Marketplace posts, listen/read downloaded SHA-256-verified Classroom lessons, record offline lesson completion, draft Educator lessons/translations locally, view last-synced wallet balance (respecting Hide Balance) & static Receive QR. | Publishing posts/offers (offers `"Save to Outbox Draft"`—never silently drops user text!), sending Lightning payments (disabled with `"Connect to internet to pay"`), live QR/vouch redemption & Cashier POS live settlement confirmation. |

### 3.2 Module-by-Module 6-State + Offline Matrix (QA Acceptance Baseline)

Every screen in `Project_Communty_App` MUST implement all 6 core states from `DESIGN_AND_SAFETY_PRINCIPLES.md` plus `offline/degraded`:

| Module / Surface | `default` | `loading` | `empty` | `error` | `permission-denied` | `rate-limited` | `offline / degraded` |
|---|---|---|---|---|---|---|---|
| **1. Onboarding, Separated Keys, Zero-GPS Join & Two-Part Backup** | Language picker, 1-step separated keygen, Spend PIN + Hide Balance, QR/Vouch/Directory join, Two-Part Sovereign Backup Kit (`0/2 -> 2/2`). | Plain-language step label (`"Creating private Bitcoin Wallet & Community ID on this device..."`); submit disabled to prevent duplicate keygen. | Directory search finds no matching community -> immediate CTAs for `"Scan Steward/Merchant QR"`, `"Show My ID QR for Neighbor Vouch"`, or `"Launch a Community"`. | Invalid/expired invite QR, corrupted 12-word phrase, or wrong `NIP-49` `ncryptsec` passphrase -> accessible field error + retry (zero raw crypto traces). | Unjoined visitor inside **Strictly Closed Pre-Join Lobby** sees ONLY the 5-field Public Directory Card + rules (never feed or roster); Tier 2 balance triggers **mandatory non-skippable** Wallet 12-word backup check. | Too many failed Spend PIN, invite-code, or admission attempts -> clear cooldown timer (`"Try again in 45s"`) without hinting whether an invite exists. | Separated local keygen, Spend PIN setup, and viewing offline Backup Kit work offline; Community Join defers cleanly (`"Connect to redeem invite or vouch"`). |
| **2. Townsquare (Community & International) & `NIP-17` DMs** | Populated feed cards with clear Scope header, verified local vs. international cues, Merchant Deal cards, Zap & Reply counts; `NIP-17` E2EE DM inbox. | Dimension-matched skeleton cards (static in reduced motion) preventing layout shift; inline spinner for pagination. | *Community:* `"Welcome! Start the first neighborhood conversation."` + Compose CTA.<br>*International:* `"Follow accounts or communities to see global posts."`<br>*DMs:* `"Your encrypted chats appear here."` | Relay timeout/parse error or rejected disallowed file type (e.g., SVG) -> inline recoverable error + `"Retry"` + opaque `trace_id` (EXIF stripping runs pre-upload). | Opening a cohort-locked thread, removed post, or attempting private-to-public cross-post -> `"Limited to [Cohort/Community] members — cannot share to International"` (zero leaked snippet). | Probation/spam posting or DM burst limit reached -> inline banner `"Posting limit reached. Try again in X minutes."` (draft preserved!). | Displays cached posts & cached decrypted DMs with `"Last updated Xm ago"` chip; composer saves to Outbox Draft cleanly. |
| **3. Non-Custodial Wallet, Built-In Merchant POS & Receive-Only Cashier POS** | Dual Fiat + Sats balance (with 1-Tap Hide Balance toggle), Backup Kit pill, quick Pay/Receive, Merchant POS keypad, or minimal `Receive-Only POS` cashier view. | Skeleton balance + `"Syncing wallet..."`; during payment broadcast, locked `"Sending payment..."` state preventing double-tap. | New wallet (`0 sats / KSH 0`) -> encouraging zero-state + `"Show Receive QR"`; Cashier shift start -> `"Ready for first customer payment."` | Definite payment failure, expired invoice, plaintext `http://` LNURL rejected, or offer price mismatch -> clear cause, `"Balance unchanged"`, safe `"Scan New QR"` / `"Retry"`. | High-value spend or Recovery Phrase view without Separate Spend PIN/Biometric -> re-auth prompt; revoked Cashier POS device OR cashier attempting spend/admin -> `"Receive-Only POS — Ask shop owner"` / `"POS link revoked"`. | Rapid failed payment/Zap or failed Spend PIN bursts -> cooldown lock protecting against accidental loops or brute-force attempts on shared phones. | Shows last known balance (`"Offline snapshot"`, respecting Hide Balance) & static Receive QR; disables new Send/Zap; **in-flight drops across standard sends, `NIP-57` Zaps, and active Cashier POS settlement checks enter `pending-verification` (anti-double-pay) and reconcile automatically on reconnect**; Cashier POS notes `"Connect for live payment confirmation"`. |
| **4. Marketplace & Independent Merchant Discounts** | Tabbed `Local Deals` & `Listings` (filterable by category/area tag—zero GPS), Verified Merchant badges, expiry timers, Fiat + Sats; Merchant Mode unites POS, Staff POS Hook & Campaigns. | Card grid skeletons + stable media aspect boxes (zero jump). | *Deals:* `"No active merchant discounts today — check back soon."`<br>*Merchant:* `"Create your first Bitcoin discount offer"` CTA.<br>*Staff Hook:* `"No Cashier POS devices linked yet."` | Upload/publish failure or disallowed media MIME -> retains all form inputs & draft media + `"Retry Publish"` button (EXIF always stripped client-side). | Non-merchant accessing Merchant Mode OR Receive-Only Cashier accessing Campaign Publisher -> `"Merchant Owner verification required"` + `"How to get verified by your Community Steward"`. | Merchant exceeds relay-enforced discount broadcast quota or P2P listing limit -> `"Active offer limit reached (X/Y). Pause an existing offer or wait until tomorrow."` | Cached deals & listings remain browsable with `"May be outdated offline"` notice; Merchant campaign draft saves locally until online. |
| **5. Federated Classroom (Learner & Educator Studio)** | *Learner:* Protected Publisher Attribution (Canonical vs. Local Educator), progress, sticky audio player, readable blocks.<br>*Educator:* Outline, Adopt/Translate Canonical Curriculum, block canvas, language pills. | Skeleton outline/lesson + explicit media/audio buffering & SHA-256 verification bar (`"Verifying & loading audio 42%"`). | *Learner:* `"No courses joined yet"` + Browse Catalog.<br>*Educator:* `"Start a local course or adopt a Canonical Curriculum"` CTAs. | Audio stream/download fail OR **SHA-256 media integrity mismatch** -> `"Lesson media failed safety verification and was blocked — read text below or Retry"`; Educator publish error preserves local autosave. | Non-cohort member opening Cohort Course -> `"Available to [Program] participants"`; unsigned/spoofed lesson event -> blocked fail-closed (`"Unverified lesson blocked"`); non-educator blocked from Educator Studio. | Rapid course/media upload bursts -> `"Upload limit reached temporarily — your draft is safely saved locally."` | **Downloaded SHA-256-verified courses play full audio + text 100% offline**; progress & Educator block/translation edits save locally with `"Sync pending"` badge. |
| **6. Community Board, Roles & Steward Desk** | Community rules, active stewards, privacy-scoped Board info; Steward Desk shows reporter-blind `NIP-17`/`BUD-09` queue, QR Invite manager, Vouch review, and signed audit log. | List skeletons + disabled action buttons while signed mutation confirms. | *Steward Queue:* `"All caught up — no pending reports or merchant applications."` | Moderation, QR revocation, or role update fails -> explicit `"Action NOT applied — Retry"` (never pretends a ban/verification succeeded). | Non-steward accessing Steward Desk URL/action -> neutral `"Permission required: Community Stewards only"` (leaks zero queue counts or ticket IDs). | Rapid bulk moderation or QR invite generation bursts -> rate-limit pause + audit log flag protecting against compromised steward account. | Community Rules & cached Board info readable offline; all Steward mutations, role grants, and QR redemptions strictly disabled offline (`"Connection required for verified Steward actions"`). |
| **7. Notifications & Blind Push (`FR-010`)** | Notifications bell with non-color unread badge, categorized in-app inbox, per-community/category mute toggles, global push opt-in/opt-out, and strictly zero-content blind lock-screen wakeups (`"New notification"` — zero amounts, names, community titles, or snippets). | Dimension-matched inbox skeletons (static in reduced motion) while fetching missed events after a blind wakeup. | `"No notifications yet"` zero-state with direct link to notification & mute preferences. | Push registration or wakeup-sync failure -> non-blocking inline/settings notice (`"Push alerts unavailable — in-app updates remain active"`) + `"Retry"` + opaque `trace_id`, keeping 100% foreground relay parity. | OS notification permission denied or user opted out of push -> silent in-app badge mode preserving 100% core functionality, paired with a clear non-blocking settings link to re-enable alerts. | Mention, reaction, or micro-zap spam bursts coalesced into a single throttled blind wakeup (`"Multiple new alerts"`) preventing harassment floods without dropping unread inbox items. | Cached unread notifications remain readable offline; missed events and deferred wakeups gracefully sync locally on reconnect with zero missed critical events (payment receipts, `NIP-17` DMs, Steward notices). |

### 3.3 Observable Testability & R3 Error-Reporting Hooks

To ensure `qa-strategist` can write deterministic acceptance tests and future R3 bug triage receives clean diagnostics without PII (`SEC-P1-009`):
- **Deterministic Orthogonal UI State Contracts:** Every major module container exposes **two orthogonal observable state attributes** (conceptually stack-agnostic equivalents) plus human-readable status announcements for assistive tech and automated E2E assertions:
  1. **`view-state`:** `default | loading | empty | error | permission-denied | rate-limited | pending-verification`
  2. **`connectivity-state`:** `online | degraded | offline`
  - *Simultaneous Assertion Guarantee:* Splitting `view-state` and `connectivity-state` allows tests to assert compound offline-first states simultaneously without conflict—e.g., cached content (`view-state="default"` + `connectivity-state="offline"`), stale fiat rates (`view-state="default"` + `connectivity-state="degraded"`), or mid-flight reconciliation across standard sends, `NIP-57` Zaps, and Cashier POS reconnect checks (`view-state="pending-verification"` + `connectivity-state="offline"`).
- **Sanitized Error Taxonomy & `trace_id` Disclosure:** Every recoverable `error` view displays:
  1. Plain-language explanation (localized, zero stack traces, zero raw relay JSON).
  2. Clear recovery action (`Retry`, `Save Draft`, `Check Status`, `Back`).
  3. Expandable `"Technical Reference"` showing only an opaque `trace_id` + typed error code (e.g., `ERR-WALLET-TIMEOUT · Ref: <TRACE_ID>`) with a `"Copy Reference"` button—strictly omitting `nsec`, `ncryptsec`, BIP-39 seeds, Spark bundles, invoices/preimages, invite tokens, IP addresses, DMs, or reporter IDs (`R3.3` PII boundary).

---

## 4. Accessibility (WCAG 2.1 AA), Localization & Community Safety UX

### 4.1 WCAG 2.1 AA Baseline & Interaction Contracts

| WCAG Domain | Mandatory UX Specification | QA Verification Assertion |
|---|---|---|
| **Keyboard Parity** | 100% of core journeys (Onboarding, Two-Part Backup Kit & 3-word quiz, Townsquare switching & posting, `NIP-17` DMs, Wallet Receive/Send/Hide Balance, Merchant POS & Receive-Only Cashier POS, Merchant Campaign CRUD, Classroom audio player & Educator block/translation editor, Steward Queue) completable via keyboard alone. Logical focus order follows visual reading order (automatically mirrored in RTL). | Tab/Shift+Tab reaches every interactive control with visible focus indicator (`>= 3:1` contrast); zero keyboard traps; block reordering, POS keypad, and audio scrubbing work via arrow/enter keys. |
| **Focus Management** | Opening any modal, bottom sheet, Payment Review Sheet, Public-Exposure Confirmation Gate, Mandatory Wallet Backup Gate, or Moderation Confirmation Dialog moves focus cleanly to the dialog title/first interactive control, traps focus inside while open, and **restores focus to the exact triggering control** on close or cancel. | Automated + manual focus-trap test passes on Payment Confirm, Public Post Gate, Report Sheet, Scope Switcher, Backup Ceremony, and Educator Block Picker. |
| **Semantic Landmarks & Live Regions** | Clear single `H1` per view, hierarchical headings (`H2`/`H3`), semantic regions (`banner`, `navigation`, `main`, `complementary`), explicit `<label>` bindings for all inputs, `aria-pressed` on 1-Tap Hide Balance toggle, and `aria-describedby` equivalents for validation/helper text. Status regions use `polite` announcements (autosave, balance hidden/shown, community switch, offline sync) and `assertive` announcements (payment failure, anti-swap warning, SHA-256 media block, rate-limit, security warnings). | Screen-reader pass verifies all controls announce role, label, and state; form and safety errors announce immediately. |
| **Contrast & Non-Color Signaling** | Minimum `4.5:1` contrast for normal text, `3:1` for large text and UI boundaries. **Zero color-only state indicators:** Scope (`Community` vs. `International`), Payment status (`Pending` / `Paid` / `Failed`), Protected badges (`Verified Merchant`, `Canonical Curriculum Publisher`, `Verified Local Educator`, `Receive-Only POS`), Backup completion (`0/2`, `1/2`, `2/2`), Hide Balance state, Unread counts, and Moderation statuses MUST pair color with distinct icon + visible/accessible text. | Grayscale/color-blind audit confirms every state remains 100% distinguishable without color. |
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
   - **Low-Bandwidth / Data-Saver Mode:** Single toggle in Settings (auto-suggested on slow connections) defers feed/classroom image downloads behind compact placeholders (`"Tap to load photo · 85 KB"`), disables video autoplay, and prioritizes text + compressed audio.

---

### 4.3 Community Trust, Safety, Moderation & Anti-Scam UX

#### 1. Low-Friction Confidential Reporting (`NIP-17` / `BUD-09`) & Reporter Confidentiality
- **Entry Point:** 2 taps from any UGC item (`...` menu -> `Report`) across Townsquare posts/replies, `NIP-17` DMs, Marketplace listings, Merchant Discounts, User Profiles, Blossom media (`BUD-09` blob report), and Classroom items.
- **Structured Categories:**
  - `Scam / Fake Payment Request` (auto-prioritized in Steward Queue!)
  - `Impersonation / Fake Merchant`
  - `Harassment or Threats`
  - `Spam / Flood`
  - `Private Info / Doxxing Leak`
  - `Misleading Merchant Offer`
  - `Unsafe or Illegal Content / Media` (triggers emergency hide + `BUD-09` / `INT-06` takedown workflow)
- **Transport Privacy (`SEC-P1-008`):** Member moderation reports travel over **NIP-17 / NIP-59 Gift-Wrapped E2EE** so neither the reported account nor a passive relay operator learns who submitted the report.
- **Immediate Self-Protection:** Submission screen offers immediate checkboxes: `[x] Mute this person so I don't see them` or `[ ] Block this person`.
- **Reporter Confidentiality Invariant (Blocking Gate Rule):**
  - Confirmation copy explicitly states: *"Your report is encrypted and confidential. [Account Name] will never be told who reported them."*
  - Steward Queue renders tickets **reporter-blind by default** (shows anonymized report count/category and content snapshot; never exposes reporter handle to the reported user, and separates Steward accountability logs from member-facing notifications).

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
1. **Separated Custody & Backup Phishing Shield:** Viewing the 12-word Wallet Recovery Phrase requires Spend PIN / Biometric re-auth, enforces screenshot-blocking, disables clipboard copy, requires interactive 3-word verification at the Tier 2 mandatory gate (non-skippable), and displays plain-language + audio anti-phishing warnings. The `NIP-49` `ncryptsec` Community ID backup strictly never touches wallet seed material.
2. **Protected System Attribution & Role Badge Slots:** `Verified Merchant`, `Canonical Curriculum Publisher`, `Verified Local Educator`, `Community Steward`, and `Receive-Only POS` badges render exclusively in protected system UI slots visually distinct from user-editable display names (mitigating emoji/Unicode lookalike spoofing).
3. **Anti-Swap Checkout Gate:** Every outgoing spend beyond micro-zap presets displays dual Fiat + Sats, verification status (`Verified Merchant` signature-bound HTTPS target vs. `Unverified External`), target-change alerts, offer-price mismatch warnings, fee cap, rate age, and duplicate-payment protection.
4. **Public-Exposure & Zero Cross-Post Gate:** Zero 1-click private-to-public cross-posting or quote-reposting; mandatory confirmation sheet before first-time International public posts and every International media post; mandatory client-side EXIF stripping notice on all photo uploads.
5. **Destructive Account / Device Wipe Gate:** Signing out or wiping local device keys requires explicit verification against both parts of the **Two-Part Sovereign Backup Kit** (*"Confirm both your 12 Money Recovery Words and your encrypted Community ID Card are saved before clearing this device"*).

---

## 5. Cross-Role Review Checkpoints, Locked Decisions & Remaining Open Questions

### 5.1 Locked Phase 1 UX & Security Decisions (Human Operator Confirmed)

| Decision / Finding ID | Status | Locked Decision & Spec Coverage |
|---|---|---|
| `OQ-UX-01` / `SEC-P1-001` | **LOCKED** | **Separated Key Custody + Zero-Key-Loss Backup UX:** Strictly separate Bitcoin Wallet Seed from Nostr Identity Keypair; elevated Flow A into the guided **Two-Part Sovereign Backup Kit** — (1) mandatory non-skippable Progressive Wallet Recovery Phrase (12 words) gate with local-language audio/visual guidance, screenshot blocking, clipboard block, and interactive 3-word quiz + (2) `NIP-49` password-encrypted `ncryptsec` QR/printable card (never touching wallet seed). Added **Separate Wallet Spend PIN / Biometric Lock** and **1-Tap Hide Balance** mode for shared family phones (Sections 0, 1.1, 1.4, 2.1, 2.3, 3.2, 4.2, 4.3). |
| `OQ-UX-03` / `SEC-P1-002` | **LOCKED** | **GPS Completely Removed -> Strictly Closed Pre-Join Lobby & 5-Field Public Directory Card:** Zero GPS collection, transmission, logging, or verification anywhere in onboarding or discovery. Replaced with In-Person Steward/Merchant QR Invite Scan (primary), Neighbor Vouching (primary), and Manual Community Directory -> **Strictly Closed Pre-Join Lobby** (no read-only feed or member roster). Public Community Directory Card strictly displays only: Community Name, Welcome Summary, Aggregate Member Count, Aggregate Verified Merchant Count, and optional public Classroom Preview (Sections 0, 1.2, 1.3, 2.1, 2.4, 3.2). |
| `OQ-UX-07` / `SEC-P1-004` | **LOCKED (MVP Step 1)** | **Built-In Merchant POS + Receive-Only Cashier POS & Staff Management Hook:** `Verified Merchant` role (separate Business Nostr Identity) unlocks built-in **Merchant POS** inside Merchant Mode, plus MVP Step 1 **Receive-Only Cashier POS** for linked shop staff (checkout QR/invoice generation + live payment confirmations with zero access to spend keys, treasury totals, payout editing, or campaign/profile admin controls) and an Owner **Manage Cashier POS** pairing/1-tap revocation hook. Paired with anti-swap payment-target verification (Sections 0, 1.1, 1.3, 1.4, 2.3, 2.4, 3.2). Deeper granular staff delegation logged as `OQ-UX-07-FOLLOWUP`. |
| `OQ-UX-06` / `SEC-P1-005` | **LOCKED** | **Federated Multi-Community Classroom Attribution & Integrity:** Flow E displays protected **Verified Publisher Attribution** (Canonical Curriculum Publisher such as *Bitcoin Babies* vs. Local Community Educator + adaptation provenance), enables Notion-free local authoring and split-screen curriculum translation inside Educator Studio, and enforces verified Educator signatures + immutable **SHA-256** media integrity checks (Sections 0, 1.3, 1.4, 2.5, 3.2, 4.1). |
| `SEC-P1-003` / `SEC-P1-005` / `SEC-P1-006` / `SEC-P1-008` | **LOCKED** | **Dual-Scope Isolation, EXIF Stripping, `NIP-17` E2EE & Blind Push Privacy:** Flow B and Section 4.3 enforce zero 1-click private-to-public cross-posting/quote-reposting, mandatory confirmation before first-time public posts and every public media upload, client-side EXIF stripping trust cues on all photo attachments, strict **NIP-17 / NIP-59 E2EE** for all DMs and confidential reports (banning `NIP-04`), first-contact unverified DM shields, and zero-content blind lock-screen push notifications (Sections 1.1, 2.2, 3.2, 4.3). |

### 5.2 Ready-for-Review Alignment
- **`architect`:** Validate state/API/relay contracts for separated wallet-seed vs. Nostr-identity custody, `NIP-49` `ncryptsec` backup/restore, `NIP-43` Steward/Merchant QR invite + Neighbor WoT vouch admission, strictly closed pre-join Lobby isolation (`NIP-42` read+write), built-in Merchant POS + Receive-Only Cashier POS pairing/revocation tokens, federated Classroom signed manifests + `SHA-256` Blossom verification, fail-closed `NIP-70`/`NIP-29` scope routing, `NIP-17` E2EE DMs/reports, and non-custodial in-flight `Pending Verification` recovery.
- **`security-auditor`:** Re-verify UX alignment against Phase 1 Unblock Criteria (`SEC-P1-001` through `SEC-P1-008`), confirming removal of GPS (`SEC-P1-002`), non-skippable Tier 2 Wallet Backup Gate + separated keys + Spend PIN/Hide Balance (`SEC-P1-001`), zero 1-click private-to-public cross-posting + public-post/media confirmation + `NIP-17` (`SEC-P1-003`/`008`), anti-swap checkout + Receive-Only Cashier isolation (`SEC-P1-004`), and EXIF stripping + verified Classroom signatures/`SHA-256` integrity (`SEC-P1-005`).
- **`qa-strategist`:** Directly derive deterministic E2E and state-machine test cases from Section 2 (Flows A–E), Section 3.2 (6-State + Offline Matrix), and Section 4.1 (WCAG 2.1 AA verification assertions).

### 5.3 Remaining Open Questions Requiring Resolution

| Question ID | Open Question | Impacted Flows | Assigned Owner | Target Resolution Gate |
|---|---|---|---|---|
| `OQ-UX-02` | **Progressive Wallet Backup Mandatory Gate Threshold (`OQ-SEC-02`):** Above what exact configurable local-fiat / satoshi balance threshold (e.g., `$5–$20` local equivalent) does Part 1 Wallet Recovery Phrase backup transition from a persistent Tier 1 card to the mandatory non-skippable Tier 2 blocking gate? | Flow A (`A7W`), Flow C | **Human Operator** + `security-auditor` | Phase 2 Exit Gate |
| `OQ-UX-04` | **Verified Merchant Discount Cadence & Expiration Defaults:** Should each Community Board configure its own active-campaign cap (e.g., max 3 active discounts / 1 Townsquare broadcast per day per merchant) to balance shop freedom with feed signal-to-noise? | Flow D | **Human Operator** + `brainstorm` | Phase 2 Exit Gate |
| `OQ-UX-05` | **Steward Reporter-Blind Edge Policy:** Should Stewards always remain strictly reporter-blind (`NIP-17` anonymized tickets), or should Lead Stewards have an audited reveal capability exclusively for suspected coordinated false-reporting abuse? | Section 4.3 (Safety UX) | `security-auditor` + **Human Operator** | Phase 2 Exit Gate |
| `OQ-UX-07-FOLLOWUP` | **Deeper Multi-Employee Merchant Delegation (Post-MVP Step 1):** Beyond MVP Step 1 Receive-Only Cashier POS (checkout QR + live confirmations only), what granular staff delegation roles—if any—should Phase 2 design support (e.g., trusted store manager publishing/pausing discount campaigns or updating shop inventory without treasury spend keys)? | IA 1.3, Flow C3, Flow D | **Human Operator** + `design` + `security-auditor` + `architect` | Phase 1 / Phase 2 Design Gate |
