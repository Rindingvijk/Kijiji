# Phase 1 Security & Threat Assessment (`Project_Communty_App`)

- **Review Date:** `2026-12-10`
- **Reviewer Role:** `security-auditor` (Strictly Read-Only Gatekeeper)
- **Target Scope:** Proposed Phase 1 Circular-Economy Community Architecture (Nostr-first identity & community relays, non-custodial Spark Bitcoin wallet, GPS/invite community onboarding, dual-scope Townsquare, decentralized merchant discounts, Blossom/Nostr Classroom, minimal push bridge)
- **Governing Baselines:** `docs/security/SECURITY_BASELINES.md`, `.agents/rules/10-security-invariants.md`, `docs/AUTOMATED_BUGFIX_PREREQUISITES.md` (Pillars R3.1, R3.3, R3.4, R3.7), `docs/planning/LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md`
- **Tech-Stack-Open Compliance Notice:** Per `docs/FOUNDATIONAL_PLAN.md:7-15`, this assessment evaluates **protocol semantics, trust boundaries, and structural security classes** (e.g., hardware-backed OS keystore vs. browser storage; protocol-level NIPs/BUDs/Spark statechain mechanics) without locking in programming languages, mobile/web frameworks, specific wallet SDK packages, databases, or cloud hosting vendors before Phase 3 ADRs are `Accepted`.
- **Current Phase 1 Gate Verdict:** **`BLOCKED` (Provisional Security Veto Active)** — 5 `Critical` and 4 `High` structural risks must be explicitly mitigated in `docs/planning/PHASE_1_DISCOVERY.md` and `docs/design/` before Phase 1 Exit Gate sign-off (exact unblock criteria in Section 7).

---

## Executive Threat Context: Vulnerable Users & High-Stakes Asset Custody

Unlike a generic social forum, `Project_Communty_App` merges **irreversible bearer financial custody (non-custodial Bitcoin)** with **vulnerable real-world communities** (mothers with infants/young children, local neighbors, and physical shop merchants in Kenya, Burundi, and Pakistan operating primarily on low-cost, intermittent-connectivity, and frequently shared mobile phones).

Consequently, security failures carry **life-altering financial and physical-safety consequences**:
- A leaked seed or cleared browser cache means **permanent, unrecoverable loss of family livelihood or merchant working capital**.
- A leaked GPS coordinate, unstripped photo EXIF tag, or misrouted public post can expose **mothers' homes, children's identities, or merchants' cash/Bitcoin holdings** to stalking, coercion, or physical robbery.
- A fraudulent merchant offer or swapped Lightning invoice directly steals scarce funds from community members and destroys trust in the entire circular economy.

This threat model directly addresses every failure class observed in the legacy system (`docs/planning/LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:53-59`) and prevents introducing new decentralized failure modes.

---

## 1. Key Custody & Single-Seed Risk (Nostr ID + Non-Custodial Spark Wallet)

### 1.1 Single BIP-39 Mnemonic (Spark + NIP-06) vs. Separated Key Material

Using one BIP-39 mnemonic to derive both the **Spark Bitcoin wallet** and the **Nostr identity** via NIP-06 (`m/44'/1237'/0'/0/0`) is seductive for "1-step onboarding," but introduces asymmetric blast-radius and usability hazards:

| Dimension | Single BIP-39 Seed (Hardened Derivation: Spark + NIP-06) | Separated Key Material (Distinct Wallet Seed + Distinct Nostr Key / Signer) |
|---|---|---|
| **Compromise of Mnemonic Backup** | **Catastrophic Dual Compromise (`Critical`):** Any single leak (shoulder-surfing, stolen paper backup, cloud photo, shared phone, phishing) simultaneously drains **all Bitcoin** AND **permanently hijacks the Nostr identity** (irreversible on Nostr—attacker can impersonate the mother/merchant forever). | **Contained Blast Radius:** Compromising a Nostr `nsec` does **not** touch Bitcoin funds; compromising a hot wallet seed does **not** forfeit social/merchant reputation. |
| **Compromise of Derived `nsec` Only** | Hardened BIP-32 derivation prevents mathematically reversing a derived `nsec` back to the master seed or Spark key. **However**, users with a single seed are routinely phished into pasting their **12-word mnemonic** into third-party Nostr clients supporting NIP-06 login—exposing the wallet root key! | Exporting/importing Nostr `nsec` to external Nostr clients carries **zero** risk of exposing Bitcoin wallet seed material. |
| **Backup Burden (Low-Literacy Users)** | Lower cognitive burden (1 backup artifact to secure). | Higher cognitive burden (2 secrets increases user dropout or insecure "screenshot everything" behavior) *unless* Nostr identity recovery is decoupled or delegated via key rotation/NIP-46/social re-issuance. |
| **Business vs. Personal Identity** | Violates separation if a merchant uses one seed for personal life and shop operations (`LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:81`). | Cleanly separates Personal Account, Merchant Identity, and Cashier/POS Receive-Only roles. |

**Security Auditor Recommendation:**
- **Strongly prefer Separated Key Material** (Wallet Root Seed isolated strictly inside the non-custodial wallet vault; Nostr Identity Key generated independently or isolated behind a signer interface that **never** exports a BIP-39 mnemonic for Nostr login).
- **If Single-Seed Derivation is selected in Phase 3 (requires explicit trade-off ADR + compensating controls):**
  1. **Hardened-Path Isolation Only:** Wallet and Nostr keys MUST use independent hardened BIP-32 derivation paths; the client MUST **never** allow "Export 12-word seed for Nostr login" (only export derived `nsec` with severe phishing warnings, or strictly use NIP-46/NIP-55 external signers).
  2. **Signing-Domain Firewall:** Social signing routines (Townsquare posts, NIP-42 auth, Blossom BUD-11 auth) MUST have **zero memory/API access** to the master BIP-39 entropy or Spark signing keys.
  3. **Mandatory Merchant Separation:** Physical shop / Merchant accounts MUST NEVER share a spend-capable seed with personal mother/neighbor accounts or cashier POS devices (`LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:81`).

### 1.2 `nsec` Exposure & Storage Surface Risks (OS Enclave vs. Web/PWA Browser Storage)

The legacy system stored `nsec` and custodial Blink API keys in `localStorage` and weakly encrypted `nsec` in Firestore using the public Firebase UID as KDF input (`LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:54-56`, referencing `lib/security.ts:123-128`, `lib/encryption.ts:11-18`, `contexts/NostrContext.tsx:77`). The new architecture MUST enforce strict storage-tier security:

| Storage Class | Security Posture | Key Risks | Phase 1 Gate Verdict |
|---|---|---|---|
| **Browser `localStorage` / `sessionStorage`** | **Unacceptable** | Any XSS, malicious dependency, or browser extension trivially steals plaintext/weakly wrapped keys (`nsec` + wallet seed). | **FORBIDDEN (`Critical` Blocker)** |
| **Server/Cloud DB with UID/App-Derived Key** | **Unacceptable** | Compromised DB or client-side KDF secret compromises every user simultaneously (`lib/security.ts:123-128`). | **FORBIDDEN (`Critical` Blocker)** |
| **Browser `IndexedDB` + WebCrypto (Web/PWA)** | **Weak / High-Risk for Non-Custodial Funds** | (1) **Silent Storage Eviction:** Mobile browsers (Safari ITP, Android low-storage cleanup, user clearing cache) silently wipe IndexedDB -> **permanent loss of non-custodial Bitcoin** if unbacked-up. (2) **XSS Signing Oracle:** Even with non-extractable WebCrypto keys, any XSS in origin can invoke `wallet.send()` directly. (3) No hardware-backed tamper resistance on shared phones. | **BLOCKED for holding significant funds** unless strictly paired with external hardware/OS signer (NIP-55/NIP-07/NIP-46) or strong Phase 3 risk-acceptance ADR + mandatory verified backup before funding. |
| **OS Hardware-Backed Keychain / Keystore / Secure Enclave (Native Mobile or OS Signer / NIP-55)** | **Recommended Baseline** | Protected by OS sandboxing, hardware keystore, and biometric/PIN gate; immune to browser cache eviction and web-origin XSS. Residual risks: rooted/compromised OS, coerced unlock on shared phone. | **RECOMMENDED BASELINE** (must be heavily weighted in Phase 3 Stack Evaluation Matrix). |

Additional `nsec` exposure vectors requiring explicit controls:
- **Clipboard Snooping:** Copy-to-clipboard of `nsec` or seed words exposes secrets to other installed Android apps; forbid clipboard copy of seeds where possible, or enforce explicit warning + short clipboard auto-clear (where OS permits).
- **Screen Capture / Shoulder-Surfing:** Seed backup screens MUST set OS screenshot/screen-recording prevention flags (`FLAG_SECURE` equivalent) and mask sensitive values by default.
- **Telemetry / Crash-Log Leakage:** Any crash handler or debug logger capturing memory/state dumps risks leaking `nsec` or mnemonics (strictly prohibited by Pillar R3.3, `docs/AUTOMATED_BUGFIX_PREREQUISITES.md:52`).

### 1.3 Spark-Specific Non-Custodial Threat Surface

Because the proposed wallet uses the **Spark Bitcoin L2 protocol** (statechain-style collaborative transfers with threshold/FROST Spark Operators + pre-signed Bitcoin L1 unilateral exit trees), three protocol-specific threats MUST be explicitly designed for in Phases 1–3:
1. **State / Recovery-Bundle Loss Risk:** Unilateral exit without cooperative Spark Operators requires locally preserved pre-signed exit transaction trees / recovery bundles—not just the raw 12-word mnemonic. Browser storage eviction or device loss during an operator outage could strand funds unless encrypted state bundles are durably persisted/synced (using user-seed-derived AEAD encryption so operators/sync servers learn nothing).
2. **Bitcoin L1 Dust-Limit Unilateral Exit Trap (`High`):** Circular-economy balances in Kenya/Burundi/Pakistan are often small ($2–$50 equivalent in sats). During an L1 fee spike or operator failure, broadcasting a multi-level pre-signed unilateral exit chain may cost **more in on-chain fees than the balance itself**, making small leaves practically un-exitable. Phase 1–2 UX/discovery must transparently model balance thresholds, fee hygiene/leaf consolidation, and honest user risk disclosures (avoiding deceptive "zero-risk" claims).
3. **1-of-N Honest Operator Assumption & Collusion/Censorship:** Spark guarantees safety as long as at least one independent operator deletes historical key shares during transfers; Phase 3 evaluation must verify operator diversity, open-source auditability, and fallback if operators censor a jurisdiction.

### 1.4 Recovery, Onboarding & Shared-Device Threats (Low-Literacy / Emerging Markets)

- **The "1-Step Frictionless Onboarding" Silent Fund-Loss Trap (`Critical`):** Creating a non-custodial wallet in 1 tap *without* seed backup is great for zero-balance social exploration, **but catastrophic once real Bitcoin enters the wallet** (e.g., a mother receives a Bitcoin Babies grant or a merchant accepts store sales, then loses or resets her phone).
  - **Mandatory Mitigation — Progressive Custody Gating:** Allow 1-step frictionless onboarding for browsing, Classroom, and zero/micro-balance social onboarding, **BUT enforce a mandatory, verifiable Backup Checkpoint** (interactive confirmation—never a skippable checkbox alone) before receiving/holding above a low configurable community threshold (e.g., dust/micro-tip cap) or before enabling merchant payouts.
- **Shared Family Devices & Domestic Coercion (`High`):** In target regions, spouses or relatives frequently share one smartphone; mothers receiving financial support may also face social/domestic pressure if wallet balances or disbursements are visibly advertised.
  - **Mandatory Mitigations:**
    - Separate **App/Wallet Spend PIN or Biometric Lock** with short inactivity auto-lock (independent of phone screen unlock) required before signing payments, viewing seed/keys, or changing payout addresses.
    - **One-Tap Balance Privacy Mode** ("Hide Balance" default/toggle on home screen) and **strict prohibition** on publicly broadcasting individual aid/grant disbursements or member balances to Townsquare.
    - **Low-Literacy Backup UX:** Guided visual/audio backup instructions in local languages (`en`, `fr`, `sw`, `ur`, per `LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:82`), warning explicitly against photographing seeds into cloud galleries or sharing words with anyone—including people claiming to be "Support" or "Community Admins."
    - **No Custodial Backdoors:** Community Stewards/Admins MUST NEVER hold copies of member mnemonics or `nsec`s. If social recovery (e.g., threshold secret sharing) is ever explored post-MVP, require strict anti-collusion thresholds so no single steward or relative can reconstruct a wallet.

---

## 2. GPS Verification Threat Model (Spoofing + Physical Safety / PII)

> **Security Auditor Determination:** Using client-reported GPS coordinates as a community access-control gate is **fundamentally broken on both security and human-safety axes**. It MUST NOT be used as an authorization mechanism.

### 2.1 Why GPS Verification Fails as a Security Gate (Trivial Spoofing)
1. **Zero Spoofing Resistance on Mobile & Web:** Any attacker can spoof arbitrary GPS coordinates in under 30 seconds using standard Android Developer Options ("Mock Location" apps), browser DevTools Geolocation overrides, rooted/jailbroken devices, or by intercepting the client-to-relay HTTP/WebSocket verification payload.
2. **False Sense of Safety:** Because community stewards and mothers would *believe* the relay is restricted to physical neighbors, they will share more sensitive local details—while remote scammers, stalkers, and automated spam bots bypass the GPS check trivially.
3. **Legitimate User Exclusion (False Negatives):** Low-cost Android phones indoors, in dense urban areas, or with disabled Location Services (to save battery/data or protect privacy) routinely fail GPS locks, blocking real community mothers while letting spoofers right in.

### 2.2 Why GPS Creates a Severe Physical-Safety & PII Hazard (`Critical`)
1. **Physical Targeting of Vulnerable Mothers & Bitcoin Merchants:** Target users include mothers with infants and local merchants holding Bitcoin/cash in regions with elevated physical robbery, domestic coercion, and harassment risks.
2. **Irreversible Exposure on Nostr Relays:** If GPS coordinates—or even medium-precision geohashes (`g` tags < 5–10 km resolution)—are ever attached to a Nostr event (`kind: 0`, join request, post, or merchant listing), that location becomes **permanently replicated and practically undeletable**.
3. **Toxic PII Honey-Pot on Verification Services & Logs:** Any verification backend, relay log, or crash telemetry storing `npub <-> (lat, lon, accuracy, timestamp, IP)` violates data minimization (`docs/security/SECURITY_BASELINES.md:16`) and Pillar R3.3 (`docs/AUTOMATED_BUGFIX_PREREQUISITES.md:52`). A single breach, rogue operator, or legal seizure compromises the real-world physical location history of the entire community.
4. **Indirect Location Leakage via Media EXIF:** Even without explicit GPS check-ins, smartphone photos uploaded to Townsquare or Marketplace embed raw GPS coordinates inside EXIF metadata (`docs/security/SECURITY_BASELINES.md:15`).

### 2.3 Concrete Privacy-Preserving Alternatives (Required Replacement Architecture)

Replace GPS gating with **physical-presence + social-trust onboarding** that never collects or transmits device coordinates:

| Mechanism | How It Works (Stack-Neutral) | Security & Privacy Benefit | Abuse Controls |
|---|---|---|---|
| **1. In-Person Steward / Merchant QR Invite Codes *(Primary)*** | Local Community Stewards or verified physical shop merchants display/issue time-limited, single-use (or small-cap) cryptographic invite tokens (e.g., NIP-43 invite claims) scanned in person at clinics, meetups, or shops. | Proves physical/local community presence **with zero GPS data ever collected**. Works offline-friendly until scan/redemption. | Short TTL (e.g., 15 min–24h), single-use nonce/HMAC binding, issuer audit trail, instant steward revocation if a printed QR leaks online. |
| **2. Web-of-Trust (WoT) Neighbor Vouching *(Primary)*** | An established, non-probationary community member vouches for a newcomer's `npub` via a signed relay admission request (or 2-of-N vouches for higher-trust tiers). | Scales organically without central org bottlenecks; builds real social accountability. | Per-member vouch quota (e.g., max 2–3/month), cooldown for new members, accountability linkage (if a vouched account is banned for scamming, voucher's vouching privilege is paused/reviewed). |
| **3. Manual Community Directory + Probation Lobby *(Fallback)*** | User selects their town/community manually from a public directory and enters a strictly **unprivileged Lobby** (can view public welcome info & Classroom preview; cannot see member roster, private posts, or DMs) until admitted via Method 1 or 2. | Eliminates GPS exclusion for travelers/low-end phones while preserving closed-community privacy. | Strict read/write isolation between Lobby and Member spaces; rate-limited admission requests. |
| **4. Optional Client-Only Coarse Proximity *UX Hint* *(Strictly Non-Security)*** | *Only if UX strongly desires auto-sorting nearby towns:* Client performs an **ephemeral, device-local** coarse lookup against a bundled town-centroid list, immediately discards coordinates from RAM, and **never transmits, logs, or signs coordinates** to any server or relay. | Convenience only; zero server/relay PII exposure. | **Hard Invariant:** Never accepted as proof of membership; opt-in only; strict zero-egress test verified in QA/Security gates. |

---

## 3. Community Relay Isolation & Cross-Scope Leakage

### 3.1 Accidental Publishing of Private Local Data to Public "International" Relays (`Critical`)

A dual-scope Townsquare ("Community Relay" vs. "International") introduces an extreme **context-collapse / mode-error risk**:
- **Slip-of-the-Thumb Exposure:** A mother intending to share her baby's birthday, clinic schedule, local meetup address, or support request posts while the UI toggle is still on **"International."** Once broadcast to public Nostr relays, scraping bots and archive relays retain it **permanently** (`kind: 5` deletion on Nostr is advisory and unenforced by public relays).
- **Silent Protocol Metadata Leakage (`kind: 0`, `kind: 3`, `kind: 10002`):** Standard Nostr clients frequently auto-publish `kind: 0` (profile metadata), `kind: 3` (contact/follow list), and `kind: 10002` (relay list) to *all* configured relays. Doing so would publicly broadcast:
  - The **entire local community social graph / member roster** (`kind: 3`),
  - Private community relay URLs (`kind: 10002`), and
  - Personal identifiers (`kind: 0` full names, shop locations, phone handles) onto public relays.

**Mandatory Isolation Controls:**
1. **Hard Client-Side Relay-Routing Firewall (Fail-Closed):**
   - Every event generated by the client MUST carry an explicit internal `scope` classification (`LOCAL_COMMUNITY` vs. `PUBLIC_INTERNATIONAL`).
   - All `LOCAL_COMMUNITY` events MUST include **NIP-70 (`["-"]` protected event tag)** and explicit community/group scope tags (e.g., NIP-29 `h` tag).
   - The client transport layer MUST enforce a non-bypassable invariant: **refuse to serialize or transmit any `LOCAL_COMMUNITY` or `["-"]`-tagged event to any public/international relay.**
   - *Crucial Caveat:* NIP-70 prevents *compliant* public relays from accepting third-party rebroadcasts, **not** non-compliant scrapers or author-client bugs—so client routing isolation + UX guardrails remain mandatory.
2. **Scope-Separated Identity & Social Graph:**
   - **Never** sync local community member lists or local follow graphs (`kind: 3`) to public relays.
   - Support **pseudonymous/minimal public `kind: 0` metadata** (or scope-distinct profiles) so sensitive local attributes (program role such as `Program Mother`, real name, local neighborhood, clinic group) NEVER leave the authenticated community relay.
   - **Never** include private community relay URLs in public `kind: 10002` broadcasts.
3. **Unmistakable UX Friction on Public Posting (`design` Coordination):**
   - Composer MUST default to **Local Community** (or explicitly force scope selection) and reset after switching away from International.
   - Public ("International") mode MUST display an unmistakable persistent visual boundary (e.g., high-contrast globe banner + explicit warning: *"Public Worldwide — Anyone on the internet can see this permanently"*), plus a mandatory confirmation step before publishing media or first-time public posts.
   - Forbid one-click "cross-post" or "quote-repost" of private Community Relay events into the International feed!

### 3.2 NIP-42 AUTH Enforcement, Replay & Downgrade Threats (`Critical`)

If "Community = Nostr Relay," the relay is the **primary AuthZ enforcement point**. Weak NIP-42 implementation creates complete community takeover or silent data scraping:
- **Read-Path Bypass (`REQ` without AUTH):** If a closed community relay enforces NIP-42 only on `EVENT` (writes) and forgets to enforce it on `REQ` (reads/subscriptions), anyone discovering the `wss://` domain can scrape all posts, profiles, and events anonymously. **Mandatory Rule: Deny-by-default NIP-42 AUTH + membership check on BOTH `REQ` and `EVENT`.**
- **NIP-42 Replay & Cross-Relay Confusion:** Relays MUST validate all four NIP-42 invariants on `kind: 22242` events:
  1. Cryptographically random, high-entropy, per-WebSocket-connection `challenge` string (single-use; invalidated on disconnect/timeout).
  2. Exact canonical match of the `["relay", "<wss-url>"]` tag against the relay's own public URL (preventing an attacker on Malicious Relay A from replaying a signed challenge to Community Relay B).
  3. Tight `created_at` freshness window (e.g., within ±5–10 minutes of server UTC clock).
  4. Strict rule that `kind: 22242` events are **never stored, indexed, or rebroadcast**.
- **Client-Side Signing Guard:** Before signing any `kind: 22242` challenge, the client signer MUST verify that the `relay` tag exactly matches the WebSocket URL currently connected and authorized by the user.

### 3.3 Rogue or Compromised Community Relay Operators (`High`)

Even with perfect NIP-42 enforcement, **a Nostr relay sees plaintext of all unencrypted events, member IP addresses, connection times, and membership graphs**. A compromised VPS or rogue local operator can exfiltrate the entire private feed, silently censor dissenting members/merchants, or fabricate moderation actions.

**Mandatory Mitigations:**
1. **Mandatory E2EE for Private Communications (NIP-17 / NIP-59 Only):** All 1:1 DMs, moderation reports (protecting reporter anonymity per `docs/security/SECURITY_BASELINES.md:16`), and private steward-to-mother messages MUST use **NIP-17 / NIP-59 (Gift-Wrapped NIP-44 AEAD encryption)**—which hides both content *and* sender/recipient metadata from the relay operator. **Legacy NIP-04 is strictly forbidden** (leaks sender/recipient/timestamps in plaintext and lacks authenticated encryption).
2. **Data-Minimization Policy for Plaintext Group Feeds:** Explicitly classify plaintext community Townsquare feeds as *"Community-Semi-Private (visible to relay operator & admitted members)"*—**prohibit** storing high-sensitivity PII (national IDs, medical/birth records, exact home addresses, grant banking/payout ledgers, children's full legal DOBs) in plaintext Nostr events.
3. **Multi-Steward Governance & Signed Moderation Audit Trail:** Relay admin privileges (adding/removing members, revoking merchant badges, deleting events via NIP-29) MUST produce signed, immutable moderation audit events (`docs/security/SECURITY_BASELINES.md:12`) and support multi-steward oversight rather than a single opaque server root admin.
4. **Sovereign Portability / Exit Plan:** Because member identities (`npub`) and Spark wallets are non-custodial and relay-independent, document a clean community relay migration path so a community can evacuate a rogue or failed relay operator cleanly.

### 3.4 Impersonation & Name-Cloning Across Scopes (`High`)

In Nostr, `kind: 0` display names, avatars, and bios are trivially copyable by anyone with a fresh keypair. Attackers in the "International" feed (or compromised accounts) will clone a Community Steward's or Mother's profile to solicit fake emergency Bitcoin donations or phish seed words.
- **Mitigations:**
  - Never treat `kind: 0` display names or avatars as identity proof.
  - Display **cryptographically verified community role badges** (e.g., `Community Steward`, `Verified Local Merchant`, `Verified Member`) signed by the Community Authority pubkey and verified locally against the community's pinned trust root.
  - Visually distinguish **Unverified / International** accounts from **Admitted Local Community** accounts in all threads, replies, and DMs (including warning banners when an unverified international pubkey sends a DM or requests payment).

---

## 4. Decentralized Merchant Discounts & Payment Fraud

Allowing merchants to publish discount campaigns directly to the community relay without central organization pre-approval is vital for local circular-economy autonomy—**provided we enforce cryptographic role gating and payment-target integrity rather than trusting raw UGC.**

### 4.1 Threat Scenarios in Direct Merchant Publishing

1. **Fake Merchant Impersonation (`Critical`):** A newly joined attacker (or compromised neighbor account) creates a discount post: *"Mama Grace Groceries — 40% Off Today! Pay Lightning QR below."* Neighbors pay the attacker's wallet.
2. **Swapped Lightning Invoice / LNURL Hijack (`Critical`):**
   - Attacker replies under a legitimate merchant's discount post with a spoofed BOLT11/LNURL QR ("Use this updated QR, our main one is down!").
   - Attacker exploits an insecure HTTP LNURL endpoint or typosquatted Lightning Address (`mamagrace@fakedomain.tld`) to redirect checkout payments.
   - Malicious merchant/attacker creates a discount advertising "1,000 sats" while the embedded BOLT11 invoice secretly encodes "100,000 sats" (amount-mismatch fraud).
3. **Discount Spam Floods & Feed Hijacking (`High`):** One abusive or automated merchant floods the local Townsquare with dozens of promotional posts per hour, degrading UX and drowning out community/safety messages.
4. **Malicious Media & Phishing Links (`High`):** Discount cards contain clickable phishing URLs (fake wallet recovery pages), XSS via raw HTML/SVG uploads, or multi-megabyte media payloads exhausting members' mobile data.
5. **Owner vs. Cashier Key Compromise (`High`):** A physical shop shares one wallet seed / `nsec` across owner and multiple cashiers (`LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:81`). A departed employee steals the shop's treasury or posts fake discounts.

### 4.2 Required Controls: Decentralized Yet Fraud-Resistant Architecture

1. **Cryptographic Merchant Verification Badges + Relay-Level Role Gating (Zero Per-Post Central Bottleneck):**
   - Separate **one-time local physical verification** from **ongoing campaign publishing**: Local Community Stewards (after physically verifying a neighborhood shop) issue a **revocable cryptographic Merchant Role/Badge** (e.g., NIP-58 badge + NIP-29/relay `merchant` role bound to the **Merchant's dedicated `pubkey`**).
   - **Relay Write-Policy Enforcement:** The community relay MUST reject dedicated `Merchant Discount / Marketplace Offer` event kinds unless the signing `pubkey` holds an active `merchant` role on that relay. Regular members cannot forge merchant-offer cards; unverified merchants cannot publish directly into the verified Marketplace/Discount stream.
   - **Instant Local Revocation:** If a merchant commits fraud or loses their device, local stewards can immediately revoke the `merchant` role/badge on the community relay without waiting for any central organization.
2. **Cryptographic Payment-Target Binding & Checkout Verification:**
   - Every Merchant Offer MUST bind its payment destination (Spark address, verified Lightning Address, or HTTPS-only LNURL-pay endpoint) inside an event **signed by the verified Merchant `pubkey`**.
   - **Strict TLS / Anti-Downgrade:** Reject plaintext `http://` LNURL endpoints; validate domain integrity and pin/warn if a verified merchant's payment target (`lud16` / Spark address) suddenly changes!
   - **Anti-Swap Checkout Screen:** Before executing any payment, the client wallet MUST display a tamper-evident confirmation sheet showing:
     - Verified Merchant Badge + Registered Shop Name (derived from the signed Merchant Badge/Role, **not** mutable reply text),
     - Exact decoded invoice amount in **both sats and local currency (`KSH`/`BIF`/`PKR`)** — flagging any mismatch against the advertised offer price,
     - Hard warning banner when paying an **unverified `pubkey`** or scanning an out-of-band payment string pasted in comments/DMs.
3. **Anti-Spam Rate Limits & Feed Isolation:**
   - Enforce **per-merchant relay write quotas** (e.g., max active discount campaigns, max posts per 24h window, minimum cooldown between reposts) at the relay level (`docs/security/SECURITY_BASELINES.md:14`).
   - Tag Merchant Discounts as distinct structured event types rendered in a dedicated Marketplace/Discounts tab (with bounded/curated visibility in Townsquare) so promotional bursts can never flood peer/safety discussions.
4. **Strict UGC & Link Hygiene (`docs/security/SECURITY_BASELINES.md:13`):**
   - Zero raw HTML, zero inline scripts, zero SVG rendering in merchant listings.
   - Disable clickable arbitrary external URLs inside discount cards by default (or gate behind explicit external-link warning + allowlist/phishing check); forbid `nostr:` or wallet deep-links in untrusted comments from auto-invoking payment flows.
5. **Decoupled Personal, Merchant Owner & Cashier/POS Roles:**
   - Carry forward the legacy domain insight (`LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:81`): a Business/Merchant MUST have its own distinct identity decoupled from the owner's personal member account.
   - Support **Receive-Only POS / Watch-Only Invoice Generation** (and delegated campaign publishing where needed) so shop cashiers can accept customer Bitcoin payments at the counter **without** holding the shop treasury's spend seed.

---

## 5. Minimal Non-Nostr Services, Classroom, Blossom & Relay Hardening

### 5.1 Push Notification Bridge Privacy (`nostr-listener` Pattern) (`High`)

The legacy audit identified `nostr-listener/` as the cleanest architectural pattern to evaluate (`docs/planning/LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:43,83`), but a push notification bridge introduces serious metadata and privacy risks:

- **Threats:**
  1. **Central Surveillance Mapping:** Storing `npub <-> FCM/APNs/WebPush token <-> Community Relay <-> IP` lets an attacker (or subpoena/breach) de-anonymize pseudonymous Nostr pubkeys to Google/Apple accounts and real devices.
  2. **Cleartext Payload Leakage to Apple/Google & Lock Screens:** Passing message bodies, sender names, community names, or payment amounts ("You received 25,000 sats!") through third-party push networks leaks sensitive financial/personal metadata to cloud push providers AND exposes it on locked **shared family phones**.
  3. **Over-Privileged Listener Key:** A single global push bridge holding admin read credentials across all communities creates a catastrophic single point of compromise.
  4. **Push Harassment / Quota Exhaustion:** Attackers triggering rapid mentions/reactions/micro-zaps to spam victims' phones or incur backend costs.
- **Mandatory Controls:**
  - **Zero-Content / Blind Wakeup Payloads Only:** External push payloads MUST contain **zero** message text, zero satoshi amounts, zero sender/merchant names, and zero community titles—only an opaque wakeup signal (or end-to-end encrypted payload decrypted locally on device only after policy check) with generic lock-screen display (*"New notification"*).
  - **Minimal Retention & Ephemeral Binding:** Store only the opaque push token + subscribed pubkey/encrypted filter with short expiry TTL, instant delete on logout/unsubscribe, zero IP logging, and opt-in user control (users must be able to run the app with push completely disabled).
  - **Least-Privilege Isolation:** Push bridge MUST hold zero user signing keys, zero wallet secrets, and operate strictly scoped per-community (ideally co-hosted with or self-hostable alongside each community relay).
  - **Per-Recipient Rate Limiting & Muting:** Deduplicate/coalesce bursts and enforce per-sender/per-recipient push throttles.

### 5.2 Blossom Media Hosting, Classroom Integrity & CSAM / Abuse Takedowns (`Critical`)

Moving Classroom assets and community media off Notion toward Nostr + Blossom introduces **four mandatory safety boundaries**—especially acute given this platform serves **mothers and babies**:

1. **Private Media Exposure via Unauthenticated SHA-256 URLs (`Critical`):**
   - Standard Blossom (BUD-01) serves blobs publicly to anyone holding the SHA-256 hash (`GET /<sha256>`). Uploading private community photos (mothers, babies, local meetups) or private records to a public Blossom server makes them permanently downloadable by anyone who leaks/scrapes the URL and allows third-party servers to mirror them indefinitely.
   - **Mandatory Control:** Enforce **two strict media classes**:
     - *Public / Open Assets* (e.g., public Classroom curriculum, public International posts): Hosted on public/community Blossom servers with explicit user warning before upload.
     - *Private Community / DM Media:* MUST either (a) be **client-side end-to-end encrypted before hashing/upload** (Blossom stores only opaque ciphertext; decryption key travels exclusively inside the authenticated community/NIP-17 event), **OR** (b) be hosted exclusively on the community's own **auth-gated Blossom endpoint** enforcing NIP-42/BUD-11 authenticated `GET` reads with **auto-mirroring strictly disabled**.
2. **CSAM, NCII & Illegal Content Takedown Pipeline (`Critical`):**
   - Hosting UGC images/audio/video without an enforceable takedown pipeline exposes vulnerable children/mothers to extreme harm and community operators to severe legal liability.
   - **Mandatory Control:**
     - Authenticated uploads only (BUD-11 signed Nostr auth by admitted community pubkeys—zero anonymous uploads).
     - Implement **BUD-09 (Blob Reports)** integrated with in-app one-tap reporting (`docs/security/SECURITY_BASELINES.md:14-15`), local steward emergency hide/purge controls, and a **SHA-256 cryptographic deny-list** on community Blossom servers preventing re-upload of banned hashes.
     - Define a vendor-neutral **Media & Abuse Scanning Integration Contract (`INT-06`)** in Phase 2 (`docs/security/SECURITY_BASELINES.md:14-15`) covering async malware/CSAM hash scanning (where applicable to unencrypted/publicly hosted community blobs), legal takedown SLA, and zero-retention purge verification.
3. **EXIF / GPS Metadata Stripping & Malicious Payload Defense (`High`):**
   - All client uploads MUST strip EXIF/IPTC/XMP metadata (GPS coordinates, camera serial, timestamps) **client-side prior to hashing/encryption** AND enforce server-side verification/re-stripping for unencrypted blobs (`docs/security/SECURITY_BASELINES.md:15`).
   - Enforce strict MIME + magic-byte allowlists (safe raster images, standard audio/video for low-literacy Classroom audio lessons per `LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:82`), **explicitly blocking SVG, HTML, JavaScript, PDFs with active scripts, and executables**, enforcing strict file-size/per-user storage quotas, serving from an isolated media origin with `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox`, and blocking server-side URL fetching (SSRF egress protection per `SECURITY_BASELINES.md:15`).
4. **Classroom Curriculum Integrity & Anti-Poisoning (`High`):**
   - Moving Classroom off Notion onto Nostr/Blossom means anyone on open relays could publish spoofed "Lesson" events (e.g., malicious medical advice for mothers or phishing lessons instructing users to enter their 12-word Bitcoin seed!).
   - **Mandatory Control:** Classroom lesson index/content events MUST be published exclusively by pubkeys holding the community's cryptographically verified `Educator` / `Community Admin` role (enforced at relay write-policy AND verified client-side against the community's pinned authority list), with Blossom media referenced by immutable **SHA-256 content hashes** so tampered media files fail integrity verification automatically.

### 5.3 Buzz.xyz-Style Closed / Semi-Open Community Relay Hardening (`High`)

Community relays operating on Buzz-style self-hosted or managed models (NIP-42 + NIP-43 / NIP-29) MUST enforce a minimum hardening baseline before onboarding real communities:
1. **Fail-Closed Membership Configuration:** Relay startup MUST fail closed if authentication/membership enforcement (`REQUIRE_RELAY_MEMBERSHIP` / NIP-42 on reads & writes) is misconfigured or absent—preventing accidental open-relay leaks analogous to legacy `firestore.rules:5-7` (`LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:53`).
2. **DoS & Resource-Exhaustion Controls:** Enforce per-IP and per-pubkey WebSocket connection limits, max event byte size, max filter count / time-range bounds, write rate limits, and progressive trust tiers / probation limits for newly admitted members (`docs/security/SECURITY_BASELINES.md:14`).
3. **Invite-Code Lifecycle Hygiene (NIP-43):** Single-use or bounded-redemption invite tokens with short expiry, rate-limited redemption attempts (anti-brute-force), instant revocation by stewards, and zero raw invite codes written to logs.
4. **Transport, Admin & Backup Hardening:** Mandatory TLS (`wss://`), zero exposed unauthenticated admin/metrics ports, encrypted off-host backups with verified restore drills, and short rolling IP-address retention strictly bounded for anti-DoS (stripped from all application/agent telemetry).

### 5.4 R3 Automated Bug-Fixing Security Boundaries (Pillars R3.1, R3.3, R3.4 & R3.7) (`High`)

Per `docs/AUTOMATED_BUGFIX_PREREQUISITES.md:113` and `docs/security/SECURITY_BASELINES.md:16,24`, Phase 1 NFRs MUST lock in two mandatory R3 safety foundations:

1. **Mandatory Pillar R3.3 PII & Secret Redaction Deny-List (Before Any Telemetry Leaves Device or Reaches Agents):**
   - **Strictly Redacted / Never Logged:** BIP-39 mnemonics, raw seeds, Spark key shares & recovery bundles, Nostr `nsec` / private keys, NIP-42 `kind: 22242` auth signatures/challenges, invite tokens, push device tokens, BOLT11 invoices / payment memos, LNURL secrets, raw GPS coordinates / geohashes, EXIF metadata, plaintext or ciphertext DMs, member legal names / phone numbers / emails / baby birthdates, IP addresses.
   - **Allowed Sanitized Telemetry:** `trace_id` / `correlation_id`, typed `error_code`, `module_boundary`, `build_commit_sha`, coarse non-identifying error class (e.g., `RELAY_AUTH_TIMEOUT`).
2. **Mandatory Pillar R3.4 & R3.7 Tier-1 Immutable Protected Paths (`HITL_REQUIRED` Always):**
   - Zero automated bug-fix agents may ever modify or propose autonomous merges for:
     - Non-custodial Spark wallet engine, BIP-39/BIP-32 key derivation, signing, and recovery-bundle persistence,
     - Nostr key custody, NIP-06/NIP-46/NIP-55 signer bridge, and client-side scope-routing firewall,
     - NIP-42 / NIP-29 / NIP-43 authentication, membership allowlists, and moderation privilege enforcement,
     - Merchant verification badge validation and payment-target anti-swap binding,
     - NIP-17 / NIP-59 E2EE DM cryptography and private media encryption,
     - EXIF stripping, Blossom upload validation, and R3.3 PII redaction pipeline,
     - `.agents/rules/`, `.agents/agents/`, `.agents/hooks.json`, and CI security gates.

---

## 6. Phase 1 Security Requirements & Findings Register (Severity-Ranked, Stack-Neutral)

| ID | Severity | Threat Domain | Finding / Risk Summary | Mandatory Stack-Neutral Requirement / Mitigation | Target Gate | Owner |
|---|---|---|---|---|---|---|
| `SEC-P1-001` | **Critical** | Key Custody & AuthN | Single-seed coupling (`Spark + NIP-06`), browser `localStorage`/IndexedDB eviction/XSS risks, and 1-step unbacked-up wallet silent fund loss. | Prefer separated Wallet vs. Nostr keys (or hardened isolation with zero seed export for Nostr); forbid `localStorage` & cloud UID-derived key storage (`LEGACY_AUDIT:54-56`); mandate hardware-backed OS keystore/enclave baseline for Phase 3 scoring; enforce progressive backup checkpoint before holding/receiving significant sats; add separate wallet spend PIN/biometric lock & balance-hide mode for shared phones. | Phase 1 Discovery -> Phase 3 Stack ADR | `architect`, `design`, Human |
| `SEC-P1-002` | **Critical** | Privacy, PII & Physical Safety | GPS proximity verification is trivially spoofable (zero AuthZ security) AND creates severe physical-safety / stalking / PII honey-pot hazards for vulnerable mothers & merchants. | **Remove GPS as an access-control gate.** Replace with in-person Steward/Merchant short-TTL QR invite codes (NIP-43) + rate-limited Neighbor Web-of-Trust vouching + restricted Probation Lobby. Prohibit ever transmitting, persisting, logging, or publishing GPS coordinates or fine geohashes to relays/servers. | Phase 1 Exit Gate (Blocking) | `brainstorm`, `design`, `architect` |
| `SEC-P1-003` | **Critical** | AuthZ & Data Isolation | Accidental cross-scope leakage of private local community posts, baby/mother info, or member rosters (`kind: 0`/`3`/`10002`) to immutable public International relays; NIP-42 read/write bypass. | Enforce hard fail-closed client relay-routing firewall (`LOCAL_COMMUNITY` + NIP-70 `["-"]` + NIP-29 `h` tag never routed to public relays); separate public vs. local profile/follow metadata; require unmistakable public-mode UI friction & ban 1-click private-to-public cross-posting; enforce NIP-42 AUTH + membership check on **both** `REQ` (reads) and `EVENT` (writes) with strict replay validation. | Phase 1 Discovery -> Phase 2/3 Contracts | `architect`, `design` |
| `SEC-P1-004` | **Critical** | Payment Fraud & AuthZ | Decentralized merchant publishing enables fake merchant impersonation, swapped Lightning/Spark payment targets, amount-mismatch scams, and shared owner/cashier wallet theft. | Require local Steward-issued revocable cryptographic Merchant Role/Badges (NIP-58 + relay-enforced write policy for Discount event kinds); cryptographically bind HTTPS-only payment targets to verified Merchant `pubkey`; mandate anti-swap checkout UI showing verified shop badge + sats & local fiat; separate Personal, Merchant Owner, and Receive-Only Cashier POS keys. | Phase 1 Discovery -> Phase 2/3 Contracts | `architect`, `design`, `brainstorm` |
| `SEC-P1-005` | **Critical** | Media Safety, UGC & Child Protection | Unauthenticated Blossom SHA-256 URLs expose private mother/baby photos; EXIF leaks home GPS; lack of CSAM/abuse takedown & Classroom content signing enables severe harm and seed-phishing lessons. | Enforce two media classes (client-side E2EE or auth-gated community Blossom with auto-mirroring disabled for private media); mandatory client+server EXIF stripping; strict MIME/magic-byte allowlist (zero SVG/HTML/JS) + isolated media origin + SSRF blocks; BUD-11 authenticated uploads + BUD-09 reporting + SHA-256 deny-list + Phase 2 `INT-06` abuse/CSAM scanning contract; require verified `Educator`/`Admin` signatures + SHA-256 media integrity for Classroom lessons. | Phase 1 Discovery -> Phase 2 `INT-06` | `architect`, `design`, `deploy-ops` |
| `SEC-P1-006` | **High** | Privacy & Push Bridge | Push listener (`nostr-listener` pattern) risks central `npub <-> device_token` surveillance graph and cleartext financial/DM leakage via Apple/Google push & locked shared-phone screens. | Mandate zero-content blind wakeup push payloads (generic lock-screen text; zero amounts, names, or message bodies); ephemeral token TTL with opt-out toggle and zero IP logging; per-community least-privilege scoping (zero user keys); per-recipient push throttling. | Phase 1 Discovery -> Phase 2 Integration Matrix | `architect`, `deploy-ops` |
| `SEC-P1-007` | **High** | Non-Custodial Wallet Resilience | Spark L2 unilateral exit requires local recovery-bundle persistence and on-chain L1 fees (micro-balances risk dust-limit un-exitability; operator liveness/collusion risks). | Explicitly specify encrypted recovery-bundle durability, micro-balance/dust-exit thresholds, fee/leaf hygiene, and honest user risk disclosures in Phase 1 NFRs and Phase 3 Wallet ADR; score operator diversity and auditability in Phase 3 Matrix. | Phase 1 NFRs -> Phase 3 Wallet ADR | `architect`, `brainstorm`, `qa-strategist` |
| `SEC-P1-008` | **High** | Relay Hardening & Confidentiality | Rogue/compromised community relay operator can read plaintext traffic or silently misconfigure open access; legacy NIP-04 DMs leak metadata; WebSocket DoS can knock offline volunteer relays. | Mandate **NIP-17/NIP-59 Gift-Wrapped E2EE** for all DMs & anonymous moderation reports (forbid NIP-04); prohibit high-sensitivity PII in plaintext group feeds; require fail-closed relay auth config, multi-steward signed moderation audit logs, WebSocket/rate/probation quotas, TLS (`wss://`), encrypted backups, and documented relay exit/migration portability. | Phase 1 Discovery -> Phase 2/3 Ops | `architect`, `deploy-ops` |
| `SEC-P1-009` | **High** | R3 Telemetry & Agent Safety | Missing Phase 1 R3.3 PII/secret redaction deny-list and R3.4/R3.7 Tier-1 Protected Path scope for crypto/wallet/Nostr/moderation boundaries. | Embed the Section 5.4 R3.3 redaction deny-list (keys, seeds, Spark bundles, BOLT11, GPS, tokens, DMs, member PII) and Tier-1 Immutable Protected Paths (`HITL_REQUIRED` always) directly into Phase 1 NFRs and Phase 3 Architecture Map. | Phase 1 Exit Gate (Blocking) | `architect`, `qa-strategist`, `security-auditor` |
| `SEC-P1-010` | **Medium** | Spam & Social Engineering | Cross-scope profile name-cloning (spoofing stewards/mothers in International feed) and merchant promotional spam bursts. | Pin community authority keys in client; display clear Verified Local vs. Unverified International UI badges & first-contact DM warnings; enforce relay-level per-merchant campaign quotas and separate Marketplace/Discounts feed lane from Townsquare safety announcements. | Phase 1–2 Design & Contracts | `design`, `architect` |
| `SEC-P1-011` | **Medium** | Legacy Live Operations *(Advisory)* | Legacy `Bitcoin Babies Dashboard` has live `Critical` exposures (`firestore.rules:5-7`, UID-derived cloud `nsec` encryption, exposed Blink keys) while remaining active during greenfield build (`LEGACY_AUDIT:28-29`). | Track as an urgent parallel operational task for Human Operator: lock down legacy `firestore.rules` and rotate exposed legacy credentials immediately (do not wait for `Project_Communty_App` launch), while ensuring zero legacy key material or insecure encryption patterns are migrated into the new app. | Immediate Parallel Ops (Human) | **Human Operator** |

---

## 7. Phase 1 Security Gate Unblock Criteria (`BLOCKED` -> `PASS_WITH_CONDITIONS` / `PASS`)

Per `docs/security/SECURITY_BASELINES.md:21-24`, any unresolved `Critical` or `High` finding triggers a mandatory **`BLOCKED`** Security Gate veto. To clear this veto and pass the **Phase 1 Exit Gate**, `docs/planning/PHASE_1_DISCOVERY.md` (plus `docs/design/` safety flows) MUST satisfy all of the following verifiable criteria:

1. **GPS Gate Removed (`SEC-P1-002`):** Phase 1 Discovery formally removes GPS proximity as a community admission/AuthZ mechanism, adopts Steward/Merchant QR Invite Codes + Neighbor WoT Vouching + Probation Lobby, and establishes a zero-GPS-persistence/zero-relay-publication hard invariant.
2. **Key Custody & Shared-Device Safeguards Locked (`SEC-P1-001`, `SEC-P1-007`):** Phase 1 Discovery explicitly forbids `localStorage`/cloud-UID key storage, adopts Progressive Backup Gating before holding/receiving significant sats, mandates Spend PIN/Biometric lock + Hide-Balance mode + Merchant/Personal/Cashier key separation, and records Spark dust-exit / recovery-bundle requirements as Phase 3 evaluation criteria (keeping concrete platform/SDK open until Phase 3 ADR).
3. **Relay Isolation & Scope Firewall Specified (`SEC-P1-003`, `SEC-P1-008`):** Phase 1 Discovery mandates NIP-42 read+write enforcement, client-side `LOCAL_COMMUNITY` vs. `PUBLIC_INTERNATIONAL` routing firewall with NIP-70 (`["-"]`), scope-separated metadata (`kind: 0`/`3`/`10002`), NIP-17/NIP-59 E2EE DMs/reports (banning NIP-04), and unambiguous public-posting UX friction.
4. **Decentralized Merchant Anti-Fraud Model Specified (`SEC-P1-004`):** Phase 1 Discovery specifies Steward-issued revocable cryptographic Merchant Role/Badges, relay-enforced write gating for Discount event types, verified signature-bound HTTPS payment targets, and anti-swap checkout confirmation UX.
5. **Media / Child-Safety & Classroom Integrity Locked (`SEC-P1-005`):** Phase 1 Discovery specifies encrypted or auth-gated private community media (no public Blossom auto-mirroring for private photos), mandatory EXIF stripping, safe MIME allowlists (no SVG/HTML), BUD-09 + `INT-06` abuse/CSAM takedown pipeline, and Educator-signed Classroom lessons with SHA-256 asset verification.
6. **Push Privacy & R3 Boundaries Embedded (`SEC-P1-006`, `SEC-P1-009`):** Phase 1 NFRs mandate zero-content blind wakeup pushes, the Section 5.4 Pillar R3.3 PII/secret redaction deny-list, and Pillar R3.4/R3.7 Tier-1 Immutable Protected Paths (`HITL_REQUIRED` always).
7. **Risk Acceptance Path (If Any Item Contested):** If the Human Operator chooses to accept residual risk on any `Critical` or `High` item (e.g., accepting web-only IndexedDB key storage instead of native OS secure enclave), a **Human-signed Risk-Acceptance ADR** recording compensating controls and review expiration date is mandatory per `docs/security/SECURITY_BASELINES.md:23`.

---

## Structured Artifact Handoff (`security-auditor` -> `coordinator`)

1. **Scope & Target Artifact Paths:**
   - **Mode:** Strictly Read-Only Security Audit (`workspace: "inherit"`, zero files written/modified).
   - **Files Read:**
     - `b:\Vibecode_Projects\Project_Communty_App\.agents\skills\security-review\SKILL.md` (lines 1–32)
     - `b:\Vibecode_Projects\Project_Communty_App\docs\security\SECURITY_BASELINES.md` (lines 1–24)
     - `b:\Vibecode_Projects\Project_Communty_App\docs\planning\LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md` (lines 1–98)
     - `b:\Vibecode_Projects\Project_Communty_App\docs\workflow\COORDINATION_AND_GATES.md` (lines 1–93)
     - `b:\Vibecode_Projects\Project_Communty_App\docs\AUTOMATED_BUGFIX_PREREQUISITES.md` (lines 1–117)
     - `b:\Vibecode_Projects\Project_Communty_App\docs\FOUNDATIONAL_PLAN.md` (lines 1–62)
     - `b:\Vibecode_Projects\Project_Communty_App\docs\planning\PHASE_1_DISCOVERY_TEMPLATE.md` (lines 1–73)
   - **Recommended Archival Target (for `doc-steward` / `coordinator`):** `docs/security/PHASE_1_THREAT_MODEL.md`

2. **Direct Observations & Evidence:**
   - `docs/security/SECURITY_BASELINES.md:9-17, 21-24` — Mandatory threat domains (AuthN, AuthZ, UGC, Spam/Bots, Media/EXIF/SSRF, Privacy/PII/R3.3, Secrets/Supply Chain) and automatic `BLOCKED` veto on any unresolved `Critical`/`High` finding.
   - `docs/planning/LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:28-29, 43, 53-59, 81-83` — Legacy Critical exposures (`firestore.rules:5-7`, `lib/security.ts:123-128`, `lib/encryption.ts:11-18`, `contexts/NostrContext.tsx:77`, `storage.rules:33-98`, `lib/wallet.ts:28-43`), proven decoupled Business/Merchant Identity (`types/user.ts:56-76`), `nostr-listener/` pattern, and emerging-market accessibility context (`KSH`/`BIF`/`PKR`, `en`/`fr`/`sw`/`ur`, audio Classroom lessons).
   - `docs/AUTOMATED_BUGFIX_PREREQUISITES.md:31-33, 47-52, 56-64, 90-95, 113` — Phase 1 R3.3 PII redaction gate and R3.4/R3.7 Tier-1 Immutable Protected Paths (`HITL_REQUIRED` always for security/AuthN/AuthZ/crypto/payment/PII defects).
   - `docs/FOUNDATIONAL_PLAN.md:7-15, 24` — Tech-stack-open policy in Phases 0–2 and Phase 1 Exit Gate requirements.
   - `docs/planning/PHASE_1_DISCOVERY.md` — Verified via `read_file` that this file does **not yet exist**, confirming this threat assessment is a Phase 1 framing input that must be integrated into the live discovery specification before Phase 1 Gate verification.

3. **Decisions Made & Rationale:**
   - Evaluated all 6 requested threat domains against community baselines and emerging-market vulnerable-user realities.
   - Issued a **provisional `BLOCKED` Security Gate verdict** covering 5 `Critical` (`SEC-P1-001` through `SEC-P1-005`) and 4 `High` (`SEC-P1-006` through `SEC-P1-009`) findings, plus 2 `Medium` items (`SEC-P1-010`, `SEC-P1-011`).
   - Preserved **tech-stack-open** compliance by specifying protocol/structural security invariants rather than selecting frameworks, languages, wallet SDK packages, or cloud hosts ahead of Phase 3 ADRs.

4. **Open Questions, Risks & Assumptions:**
   - **OQ-SEC-01 (Owner: `architect` + Human, Target: Phase 1/3):** Will `Project_Communty_App` target a native mobile client (hardware-backed OS Keystore/Secure Enclave / NIP-55) or Web/PWA? *Security Risk:* Pure Web/PWA storage (`IndexedDB`) carries Critical storage-eviction and XSS signing-oracle risks for non-custodial Bitcoin wallets unless backed by an external native/hardware signer.
   - **OQ-SEC-02 (Owner: `brainstorm` + Human, Target: Phase 1):** What exact micro-balance threshold triggers the mandatory Progressive Backup Checkpoint during 1-step onboarding, and how are existing `Bitcoin Babies` mothers onboarded in person via Steward QR codes?
   - **OQ-SEC-03 (Owner: `architect` + `design`, Target: Phase 1/2):** For private community media (mother/baby photos), will Phase 2 standardize on client-side E2EE before Blossom upload (strongest relay/host-operator privacy) or auth-gated community-hosted Blossom (simpler media preview/scanning)?
   - **OQ-SEC-04 (Owner: **Human Operator**, Target: Immediate Parallel Ops):** Confirm urgent triage/lockdown of legacy live `Bitcoin Babies Dashboard` (`firestore.rules` & rotated Blink/channel credentials) independently of this greenfield build.
   - **Assumption:** Community relays are operated by local community stewards or managed hosts (Buzz-style) and are therefore modeled as *semi-trusted for availability/AuthZ, untrusted for private DM confidentiality*.

5. **Exit Gate Status & Next Role:**
   - **Exit Gate Status:** **`BLOCKED`** *(Provisional Phase 1 Security Veto Active — clears to `PASS_WITH_CONDITIONS` or `PASS` upon verification that `docs/planning/PHASE_1_DISCOVERY.md` and `docs/design/` incorporate all 6 Unblock Criteria in Section 7, or Human signs Risk-Acceptance ADR for any waived item).*
   - **Next Role:** Return to **`coordinator`** to:
     1. Have `doc-steward` archive this report to `docs/security/PHASE_1_THREAT_MODEL.md`.
     2. Route findings to **`brainstorm`** (to update `docs/planning/PHASE_1_DISCOVERY.md`), **`design`** (to incorporate scope-switch friction, Progressive Backup UX, Hide-Balance, anti-swap checkout, and Steward QR flows), **`architect`** (to codify relay/Nostr/Blossom/Spark/push trust boundaries), and **`qa-strategist`** (to convert `SEC-P1-001`–`SEC-P1-010` into testable acceptance criteria).
     3. Re-dispatch **`security-auditor`** for final Phase 1 Exit Gate re-verification once `docs/planning/PHASE_1_DISCOVERY.md` is authored.