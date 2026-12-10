# Legacy Audit: Bitcoin Babies Dashboard (`Phase 1 Discovery Input`)

- **Audit Date:** `2026-12-10`
- **Audited Source (Read-Only):** `C:\Users\Rindi\OneDrive\Bureaublad\Bitcoin Babies Dashboard`
- **Purpose:** Establish an objective baseline of where the current application stands, identify risks and structural blockers, and provide an honest **Rebuild vs. Refactor** recommendation for `Project_Communty_App`.
- **Policy Compliance:** Docs-only, zero secrets/PII copied, **tech-stack-open** for `Project_Communty_App` (legacy stack details are documented strictly as factual observations of the existing system).

---

## 1. Executive Verdict: Greenfield Rebuild vs. Refactor

**Honest Recommendation: Build `Project_Communty_App` from scratch (Greenfield Rebuild).**

Your instinct to start fresh—while keeping `Bitcoin Babies Dashboard` running for current participants until the new app is production-ready—is **100% the right call**. Refactoring the existing codebase to meet your new vision (Nostr-first backbone, true non-custodial Bitcoin wallet, multi-community self-service, mobile-first + desktop UX, and future R3 automated bug-fixing) would cost **more time and carry far higher risk** than building a clean foundation.

### Why Refactoring Is a Trap Here
1. **Fundamental Architecture Mismatch (Identity, Wallet, Multi-Tenancy):**
   - The legacy app is **Firebase Auth + Firestore + Notion first**, with Nostr bolted on as a secondary context.
   - Its real wallet is **custodial Blink** (`lib/blink.ts`); the non-custodial file (`lib/wallet.ts`) is an unimplemented stub with a ~140-word partial wordlist and no real Lightning SDK connection.
   - Multi-community support is **hardcoded by country** (`type CountryCode = 'KE' | 'BI' | 'PK'` in `lib/countryConfig.ts`), not dynamic multi-community / self-service.
2. **Severe Structural & Monolith Debt (~128,000+ LOC, 0 Automated Tests):**
   - `functions/index.js` alone is **12,266 lines** in a single JavaScript file (even containing a duplicate `exports.nostrJson` overwrite at lines `10287` and `12185`).
   - `components/` holds **211 files (~79,359 LOC)**, `app/` holds **~13,784 LOC**, and there are **zero** automated unit, integration, or E2E tests (`0` test files, no `test` script in `package.json`).
   - Refactoring a 128k-LOC untested monolith while active participants depend on it guarantees regressions and completely blocks future R3 automated bug-fixing.
3. **Deeply Embedded Security Weaknesses:**
   - The current security model (open Firestore rules, UID-derived cloud encryption, hardcoded client-side encryption fallback, `localStorage` key storage, disabled static-export middleware) cannot be safely patched piecemeal without rewriting AuthN, AuthZ, key custody, and data boundaries anyway.

> [!CAUTION]
> **Urgent Operational Note for the Existing Live App:** Even though we are building the new app greenfield, the existing `Bitcoin Babies Dashboard` currently contains **Critical** security exposures (`firestore.rules` allows `read, write: if true` globally, `encryptForCloud` derives keys from the public Firebase UID, and Blink API keys/channel `nsec`s are exposed). If this exact configuration is deployed to live Firebase right now, consider hardening `firestore.rules` and rotating exposed keys in the legacy project as an urgent side-task while we build the new app.

---

## 2. Legacy Codebase Snapshot & Metrics

| Area | Files | Approx. LOC | Key Observations |
|---|---:|---:|---|
| `app/` | 34 | ~13,784 | Next.js 14 (`output: 'export'` static export); includes 3 raw `.mp4` files inside `app/login/Video/` |
| `components/` | 211 | ~79,359 | Heavy concentration in `townsquare/` (57), `dashboard/` (32), `classroom/` (19), `ui/` (17), `settings/` (15), `merchant/` (12), `admin/` (10), `sponsor/` (10) |
| `contexts/` | 10 | ~3,926 | Large monolithic contexts (`AudioRoomContext.tsx` 55 KB, `NostrContext.tsx` 23 KB, `NotificationContext.tsx` 17 KB) |
| `hooks/` | 15 | ~1,969 | Custom UI/data hooks |
| `lib/` | 40 | ~9,740 | Mix of Blink, Nostr, Notion, Firebase, Gemini, Telegram, Daily.co, mocks |
| `functions/` | 6 | ~12,367 | Single `functions/index.js` (**12,266 LOC**) combining an ~8,300-line Express API + 20+ Firestore/PubSub/Scheduled functions |
| `nostr-listener/` | 15 | ~2,023 | **Cleanest module in the repo:** modular Node service for 24/7 Nostr relay WebSocket listening, push notifications, rate updates, maintenance, scheduler, Telegram reports |
| `scripts/` + root clutter | 26+ | ~3,609+ | Dozens of ad-hoc `debug_*.js`, `search_*.mjs`, `print_*.mjs` scripts in root; 3 full backup directories (`_backup_*`, `_legacy_backup_*`, `.backups/`) + `.next_trash*` |
| **Automated Tests** | **0** | **0** | No unit, integration, or E2E test runner configured |

---

## 3. Security & Architecture Findings (Legacy Baseline)

| Severity | Finding | Evidence (Legacy Path) | Impact on New App Design |
|---|---|---|---|
| **CRITICAL** | Global open database rules (`allow read, write: if true`) | `firestore.rules:5-7` | New app must enforce deny-by-default server/relay-level AuthZ from Day 1 (`SECURITY_BASELINES.md`). |
| **CRITICAL** | Cloud `nsec` encryption uses public Firebase UID as key material | `lib/security.ts:123-128` (`deriveKeyFromPin(uid, salt)`) | Never store plaintext or weakly-encrypted private keys (`nsec` or wallet seeds) in cloud DBs. Design proper Nostr signer/custody architecture (e.g., NIP-07, NIP-46 remote signer, NIP-55 Android signer, hardware/OS keychain, encrypted client-only backup with user passphrase). |
| **CRITICAL** | Hardcoded client-side encryption fallback key for channel `nsec`s | `lib/encryption.ts:11-18` + `lib/nostr-channel.ts:36` | Browser bundles cannot hold server secrets; never derive shared channel/community signing keys with client fallback strings. |
| **CRITICAL** | Custodial Blink API keys (`blinkApiKey`, `chamaApiKey`) stored on user profile & `localStorage` | `types/user.ts:35-37`, `lib/blink.ts:57-60`, `contexts/NostrContext.tsx:77` | New app replaces custodial API keys with a true **non-custodial** wallet architecture and keeps signing material isolated from `localStorage`. |
| **HIGH** | Auth middleware disabled by static export + `?sandbox=true` bypass | `next.config.mjs:9` (`output: 'export'`), `middleware.ts:9-19, 41` | Auth enforcement must never rely solely on client-side routing or unsigned cookies. |
| **HIGH** | Over-permissive Storage write rules (no ownership/role check) | `storage.rules:33-98` | Media uploads (`/businesses/`, `/market/`, `/classrooms/`, `/channels/`, etc.) must enforce owner/role checks and content validation. |
| **MEDIUM** | Unimplemented non-custodial wallet stub with incomplete wordlist | `lib/wallet.ts:28-43, 93-101` | Non-custodial wallet must use audited, spec-compliant BIP-39 / Lightning primitives—never custom partial wordlists. |
| **MEDIUM** | Dependency/tooling drift & duplicate exports | `package.json:30,45-46` (`next 14.1.0` vs `eslint-config-next 16.1.1`); `functions/index.js:10287,12185` | Enforce strict CI checks (lint, typecheck, tests) from Phase 4 walking skeleton. |

---

## 4. Gap Analysis: Legacy App vs. New Vision

| Capability | Legacy App (`Bitcoin Babies Dashboard`) | Target Vision (`Project_Communty_App`) |
|---|---|---|
| **Identity & Auth** | Firebase Auth (email/SMS) primary; Nostr `nsec` secondary & stored in `localStorage`/Firestore | **Nostr-native identity** (keypair/signer-first login, Nostr profile metadata, verifiable handles/NIP-05) |
| **Bitcoin Wallet** | Custodial Blink API (`lib/blink.ts`); non-custodial Breez file is a mock stub | **True non-custodial Bitcoin/Lightning wallet** supporting in-app Zaps (NIP-57) + physical merchant POS/QR/BOLT11/LNURL payments |
| **Data Backbone** | Heavy Firebase Firestore + Notion database coupling (`NOTION_SCHEMA.md`) | **Nostr-first backbone** wherever protocol-fit (profiles, Townsquare, Zaps, marketplace listings, community boards/groups), with minimal, clearly bounded non-Nostr infrastructure only where Nostr falls short (e.g., private course progress, push relays, media hosting, moderation indices) |
| **Multi-Community** | Hardcoded 3-country config (`KE`, `BI`, `PK`) in TypeScript | **Multi-community & self-service**: open to local residents/merchants, ability to add a 2nd/3rd community or let a community launch its own space with configurable Community Board & local roles |
| **Core Modules** | Dashboard widgets, Townsquare, Classroom, Merchant Portal, Chama, Sponsor Portal, Coffee Corner | **Focused, coherent core**: (a) Nostr Account, (b) Non-custodial Wallet, (c) Marketplace, (d) Classroom, (e) Townsquare (Nostr client), (f) Community Board & Role System |
| **Platform UX** | Desktop-heavy dashboard adapted for mobile | **Mobile-first** (critical for emerging-market circular economies & in-store QR payments) with a clean, first-class **Desktop** experience |
| **R3 Auto Bug-Fixing** | Impossible (128k LOC monolith, 0 tests, no module boundaries) | **Built-in from Day 1** via modular bounded contexts, deterministic mocks, strict typing, and test pyramid |

---

## 5. Valuable Domain Assets to Carry Forward (Do Not Lose!)

Even with a clean greenfield rebuild, the legacy project represents **months of real-world field learning** that gives `Project_Communty_App` a massive head start:
1. **Proven Circular Economy Domain Model:** Roles (`Admin`, `Team`, `Program Mother`, `Sovereign Mother`, `Neighbor`, `Sponsor`, `Guest`), decoupled **Business/Merchant Identity** (`types/user.ts:56-76` — a member can also own/work at a merchant with its own Nostr identity & BTCmap location), and local currency display (`KSH`, `BIF`, `PKR`, `USD`, `EUR`, `ZAR`).
2. **Real Community Workflows:** Townsquare (social feed + channels + DMs + events + quick zaps), Classroom (lessons + audio lessons for low-literacy/low-bandwidth accessibility), Marketplace, Merchant discounts/QR `/pay`, Chama savings groups, and multi-language support (`en`, `fr`, `sw`, `ur`).
3. **The `nostr-listener` Architecture Pattern:** Keeping a lightweight, always-on background relay listener for **push notifications**, **exchange-rate caching**, and **scheduled reminders** is a strong architectural pattern to evaluate (stack-neutrally) in Phases 2–3.
4. **Offline-First & Sandbox Awareness:** `lib/offline-cache.ts` and `lib/mocks/` show awareness of flaky mobile connectivity and demo/test isolation—both directly support circular-economy reliability and R3 deterministic testing.

---

## 6. Recommended Next Steps (Phase 1 Execution)

1. **Create the Live Phase 1 Discovery Document** (`docs/planning/PHASE_1_DISCOVERY.md`) instantiated from `PHASE_1_DISCOVERY_TEMPLATE.md`, capturing:
   - Exact MVP vs. Post-MVP scope (e.g., are Chama, Sponsor Portal, Coffee Corner audio rooms, and Notion sync in MVP or Phase 2/Post-MVP?).
   - The **Nostr-First Boundary Research** (which capabilities run natively on Nostr NIPs vs. what requires minimal app-layer/relay services).
   - Multi-community & role model (global roles vs. per-community roles + Community Board governance).
2. **Parallel Multi-Agent Framing Reviews:** Once the Phase 1 Discovery draft is aligned with you, dispatch `design`, `security-auditor`, `qa-strategist`, and `architect` in parallel to produce:
   - UX & Mobile/Desktop Safety Flows (`docs/design/`)
   - Community, Nostr Key-Custody & Non-Custodial Wallet Threat Model (`docs/security/`)
   - Testable Acceptance Criteria & NFRs (`docs/qa/`)
   - Stack-Neutral Bounded Contexts & Nostr vs. App-Layer Boundary Spec (`docs/architecture/`)
