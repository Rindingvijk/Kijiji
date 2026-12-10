# Phase 3 Stack Evaluation Matrix (`Project_Communty_App`)

- **Document Status:** `Phase 3 Populated Evaluation — Pending Independent Multi-Role Gate Review & Human Operator ADR Sign-Off`
- **Owner Role:** `architect` (Exclusive Write Path: technical boundary sections of `docs/planning/`)
- **Last Updated:** `2026-12-10`
- **Policy Compliance:**
  - **Docs-Only (Phases 0–3):** Zero application source code, package manifests, build files, runnable scripts, or `.agents/hooks.json`.
  - **100% Objective & Core-Values-First Evaluation:** Every candidate across all 4 architectural layers is scored transparently with zero personal stack lock-in and with **Open-Source, Decentralization, and User Sovereignty** enforced as both a top-tier weighted criterion (`15%`) and an automatic `BLOCKED` disqualifier gate.
  - **No Self-Approval (`author != verifier`):** All recommended selections are recorded strictly as **`Status: Proposed`** in `docs/adr/ADR-0002`–`ADR-0005` and require independent `PASS` verdicts from `security-auditor`, `qa-strategist`, `deploy-ops`, `code-reviewer`, and `design` plus **Human Operator** sign-off before transitioning to `Accepted`.
- **Upstream Signed-Off Baselines:**
  - [`docs/planning/FEATURE_EXPANSION_ROADMAP.md`](FEATURE_EXPANSION_ROADMAP.md) *(Decisions `EXP-01`–`EXP-09`, `P3-REQ-01`–`09` & §6.1 Disqualifiers)*
  - [`docs/architecture/PHASE_2_INTEGRATION_CONTRACTS.md`](../architecture/PHASE_2_INTEGRATION_CONTRACTS.md) *(Policies A1–A5, `INT-01`–`INT-09`, `FE-01`–`FE-06`, 12 Domain Ports + 4 Determinism Ports, `NEG-01`–`NEG-14`)*
  - [`docs/ops/PHASE_2_INTEGRATION_OPS_AND_SLAS.md`](../ops/PHASE_2_INTEGRATION_OPS_AND_SLAS.md) *(3G/CGNAT SLAs, `$5–$10/mo` BYOR vs. Managed Parity, 1-Click Sovereign Exit, `INT-06` Takedown & R3.3)*
  - [`docs/reviews/sec-feature-expansion.md`](../reviews/sec-feature-expansion.md) *(Mandatory Carry-Forward Security Conditions `SEC-EXP-01`–`SEC-EXP-05`)*
  - [`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md) *(R3 Pillars R3.1–R3.8)*
  - [`docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`](../architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md) *(Canonical Bounded Contexts, Acyclic DAG & Blast-Radius Tiers 1–3)*

---

## 1. Decision Layer Architecture (4 Independent Layers)

To prevent monolithic vendor lock-in and preserve independent exit portability per subsystem, Phase 3 evaluates and locks choices across **four decoupled architectural layers** paired with four `Proposed` ADRs:

| Layer # | Architectural Decision Layer | Target ADR (`Status: Proposed`) | Key Phase 1–2 / Expansion Carry-Forwards Closed |
|---|---|---|---|
| **Layer 1** | **Client Platform, Multi-Surface Distribution & Shared Core** | [`ADR-0002-client-platform-and-shared-core.md`](../adr/ADR-0002-client-platform-and-shared-core.md) | `EXP-01`, `EXP-09`, `P3-REQ-01/02/05/06/07/09`, `P3-CARRY-01` (`OQ-008`), `OQ-EXP-04`, `SEC-EXP-03`, `SEC-EXP-04`, `SEC-EXP-05` (Tools Hub) |
| **Layer 2** | **Non-Custodial Bitcoin Wallet & Nostr Protocol Stack** | [`ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md) | `EXP-04/06`, `P3-REQ-03/04`, `P3-CARRY-02` (`OQ-009`, `SEC-P1-007`), `OQ-EXP-03`, `SEC-EXP-02`, `SEC-EXP-03`, `SEC-EXP-04` (`NIP-46`), `SEC-EXP-05` |
| **Layer 3** | **Community Relay, Dual Persistence (BYOR/Managed) & Embedded Blossom** | [`ADR-0004-community-relay-and-blossom-stack.md`](../adr/ADR-0004-community-relay-and-blossom-stack.md) | `INT-03/05/08`, `A1`–`A5`, `P3-REQ-04`, `P3-CARRY-03` (`ARCH-Q5`), `OQ-EXP-01`, `SEC-EXP-01`, `SEC-EXP-05` |
| **Layer 4** | **Supporting Services: Blind Push, Media Scanning, Fiat Rates, Reproducible Builds, CI/CD & Observability** | [`ADR-0005-supporting-services-push-scanning-and-cicd.md`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md) | `INT-02/03/04c/06/07/08`, `P3-REQ-08`, `P3-CARRY-03` (`OQ-005`, `INT-06`), `SEC-EXP-04` (Reproducible APK), R3.3/R3.5/R3.6 |

---

## 2. Weighted Evaluation Rubric (Open-Source, Sovereignty & R3-Weighted)

Scores use a strict `1.0` (Poor) to `5.0` (Strong) scale. Combined **Open-Source / Decentralization / Sovereignty (`15%`)**, **Security & Safety (`20%`)**, and **R3 Automated Bug-Fix Readiness (`35%` across criteria 4–6)** account for **`70%`** of every stack score.

| # | Criterion Category | Weight | Scoring Rubric (`1.0` = Poor, `5.0` = Strong) | Primary Reviewer |
|---|---|---|---|---|
| **1** | **Open-Source, Decentralization & User Sovereignty** | **15%** | Permissive/FOSS license, self-hostability (`$5–$10/mo` BYOR / Start9 / Umbrel), de-Googled Android APK + UnifiedPush path, zero custodial lock-in, clean exit portability. | `architect` / `security-auditor` / **Human** |
| **2** | **Phase 1–2 & Expansion Fit (`P3-REQ-01`–`09`)** | **15%** | Meets emerging-market low-RAM (`2–3 GB`) Android & 2G/3G NFRs, full LMS/Market/Townsquare/Wallet/POS scope, and Mobile + Desktop/Web parity without over-engineering. | `architect` |
| **3** | **Security & Community Safety Posture** | **20%** | Hardware Keystore/StrongBox & Secure Enclave, zero browser `IndexedDB` seeds, memory safety, minimal supply-chain risk, cross-boundary policy integrity, PII/EXIF/PDF/E2EE controls. | `security-auditor` |
| **4** | **R3: Static Typing & Acyclic Module Enforcement** | **15%** | Sound compile-time typing, exhaustive error enums, schema-first wire/DB contracts, compile-time acyclic bounded-context isolation (incl. R1.1 `Workshop`/`AiAssistantPort`). | `architect` / `code-reviewer` |
| **5** | **R3: Deterministic Testing & Fast Local Harness** | **15%** | Single-command zero-network offline tests (`ClockPort`, `EntropyPort`, `LocalPersistencePort`), fast local agent sandbox iteration, full `NEG-01`–`NEG-14` parity. | `qa-strategist` / `bugfix-triage` |
| **6** | **R3: Observability, Redaction & Reversible Migrations** | **5%** | Native `trace_id` propagation, allowlist-first structured JSON logs, 16-class R3.3 redaction hooks, safe expand-and-contract reversible migrations (`R3.6`). | `deploy-ops` / `bugfix-triage` |
| **7** | **UX, Accessibility (WCAG AA + Urdu RTL) & Ergonomics** | **10%** | Native Urdu RTL logical mirroring + LTR crypto/numeric isolation, WCAG 2.1 AA screen-reader parity, Pubky dock + Desktop multi-pane clarity, contributor/agent ergonomics. | `design` / `code-reviewer` |
| **8** | **Operational Simplicity, Cost & Exit Portability** | **5%** | Low ops burden, predictable `$5–$10/mo` BYOR footprint, unified build/release toolchain, clean adapter boundaries preventing vendor lock-in. | `deploy-ops` |

---

## 3. Mandatory Disqualifiers (Automatic `BLOCKED`)

Any candidate option failing **ANY** of the 12 mandatory gates below is automatically **`BLOCKED`** regardless of its raw weighted score:

### A. R3 Automated Bug-Fixing Disqualifiers (`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`)
1. **No Offline Deterministic Harness (`R3.2`):** Cannot run unit, contract, and negative security tests deterministically offline without live external cloud dependencies.
2. **No Automated CI Type/Schema Gate (`R3.5`):** Cannot enforce automated static type and contract checks in CI prior to merge.
3. **Unredacted Third-Party Telemetry (`R3.3`):** Requires shipping unredacted member PII or secrets to third-party telemetry without an in-process pre-egress redaction gate.
4. **Irreversible Migrations / No Single-Action Rollback (`R3.6`):** Prevents single-action release rollback or reversible expand-and-contract schema migrations.

### B. Product & Platform Security Disqualifiers (`FEATURE_EXPANSION_ROADMAP.md` §6.1)
5. **No Native Hardware Keystore / Browser Seed Custody (`SEC-P1-001` / `OQ-008`):** Cannot access Android Hardware Keystore/StrongBox & iOS Secure Enclave natively, OR requires persisting non-custodial Bitcoin seeds / `nsec` in browser `IndexedDB`/`localStorage` on Web.
6. **Unmockable Wallet Rail (`INT-04`):** Cannot isolate Spark-compatible L2 + Lightning + L1 capabilities behind a mockable `WalletPaymentPort`.
7. **Broken Urdu RTL / LTR Isolation (`EXP-07`):** Cannot enforce native logical RTL mirroring for Urdu alongside strict LTR isolation islands for sats/fiat, `lnbc...`, `npub...`, BIP-39 words, and bech32 addresses.
8. **No Structural R1.1 `Workshop` / `AiAssistantPort` Isolation (`EXP-08` / `FE-05`):** Cannot structurally prevent Release 1.1 tools/AI modules from accessing Tier-1 key, wallet, DM, or private homework boundaries.

### C. Core Values — Open-Source, Decentralization & Sovereignty Disqualifiers (Human Directive)
9. **Proprietary / Closed-Source Core Dependency:** Core runtime, relay, wallet SDK, or protocol engine is closed-source or restricted by non-FOSS commercial terms that prevent independent audit or community forking.
10. **Mandatory Google Play / Proprietary Store / FCM-Only Lock-In:** Cannot produce independently verifiable, de-Googled Android APKs (direct sideload / Obtainium / Zapstore / F-Droid path) OR mandates proprietary Firebase Cloud Messaging (FCM) without a UnifiedPush / zero-push parity path.
11. **Non-Portable Proprietary Cloud Database or Hosting Lock-In:** Community Relay or Blossom storage requires a proprietary cloud DB/PaaS (e.g., Firestore, DynamoDB) that cannot run cleanly on a grassroots `$5–$10/mo` BYOR Linux VPS, Start9, or Umbrel node.
12. **Opaque Custodial Escrowing (`SEC-P2-001`):** Requires any host or third party to escrow user Bitcoin seeds, user `nsec`, Shop Treasury keys, or shared Steward reporting private keys.

---

## 4. Layer-by-Layer Objective Evaluation Matrices

### 4.1 Layer 1 — Client Platform, Multi-Surface Distribution & Shared Core (`ADR-0002`)

**Architectural Baseline Across All 4 Options:** Every option embeds a **Shared Zero-I/O Rust Core** (`CoreProtocolEngine` + `rust-nostr` + `breez-sdk-spark` + local SQLite/redactor) so Tier-1 crypto, protocol validation, and financial state remain memory-safe, UI-agnostic, and cleanly portable. The options below compare the **client UI / multi-platform shell** wrapping that Rust Core.

| Criterion (Weight) | **Option A: Flutter (Dart UI) + Shared Rust Core (`flutter_rust_bridge` v2)** | **Option B: React Native (Expo Bare/Prebuild) + Rust Core + Separate Web/Desktop (Next.js/Tauri)** | **Option C: Tauri v2 (TypeScript/Web UI + Shared Rust Core across Mobile/Desktop/Web)** | **Option D: Kotlin Multiplatform (KMP/CMP) + Shared Rust Core (UniFFI)** | Objective Evidence & Brutally Honest Trade-Offs |
|---|---|---|---|---|---|
| **1. Open-Source & Sovereignty (15%)** | **4.5** | **3.6** | **4.9** | **4.7** | **A:** BSD-3 + MIT Rust; 100% de-Googled APK (`--split-per-abi`), official FOSS `unifiedpush` Dart plugin, reproducible Docker builds; `-0.5` for Google primary stewardship & F-Droid Flutter recipe care.<br>**B:** MIT, but massive `node_modules` supply chain hinders reproducible F-Droid audits; RN UnifiedPush less mature; Expo EAS cloud gravity.<br>**C:** MIT/Apache-2.0, independent Commons Conservancy governance (highest FOSS score).<br>**D:** Apache-2.0, cleanest native F-Droid reproducible APK & Android UnifiedPush. |
| **2. Phase 1–2 & Expansion Fit (15%)** | **4.8** | **4.0** | **2.7** | **3.9** | **A:** True **`1` UI codebase** (Android, iOS, Desktop, GA Web WASM); AOT Impeller excels on `$60` `2–3 GB` RAM Android; mature lock-screen offline audio (`just_audio`/`audio_service`), voice record, offline PDF, FOSS ZXing QR; `-0.2` for Web WASM initial payload (`~3–5 MB` brotli).<br>**B:** Forces **`2` UI layers** (RN mobile vs. React DOM web/desktop) or fragile `react-native-web` shims; Hermes + Rust dual-runtime RAM pressure.<br>**C:** **Severe 2026 mobile WebView risks:** background Classroom audio halts on screen-lock without bespoke Kotlin/Swift plugins, Android System WebView fragmentation on budget phones, edge-to-edge `safe-area-inset` & link-overlay bugs.<br>**D:** Leanest Android APK (`~12–18 MB`), stable iOS/Desktop, **but Compose Web (Kotlin/Wasm) is still Beta** & audio/QR/PDF need heavy `expect`/`actual` Swift+Kotlin glue. |
| **3. Security & Safety (20%)** | **4.8** | **4.2** | **3.5** | **4.8** | **A & D:** Battle-tested Android Keystore/StrongBox, iOS Secure Enclave, Desktop Keychain, native `FLAG_SECURE`, Rust `zeroize`, compile-time Cargo crate isolation for `Workshop`/`AiAssistantPort`, Web companion-only (`0` `IndexedDB` seeds).<br>**B:** Strong native keystore, but wide npm supply-chain & JS/JSI serialization surface.<br>**C:** Mobile `tauri-plugin-keystore`/biometrics/`FLAG_SECURE` ecosystem less field-proven across budget African/Pakistani OEMs; WebView DOM XSS requires aggressive CSP. |
| **4. R3 Static Typing & Boundaries (15%)** | **4.8** | **3.7** | **4.0** | **4.8** | **A:** Sound null-safe Dart (`dart analyze --fatal-infos`) + strict Rust + Cargo acyclic crate DAG + `flutter_rust_bridge` typed codegen.<br>**B & C:** Rust core is strict, but TypeScript erases types at runtime (`any` escape hatches).<br>**D:** Sound Kotlin K2 + Rust UniFFI + Gradle module visibility. |
| **5. R3 Deterministic Test Harness (15%)** | **4.9** | **3.8** | **3.7** | **4.3** | **A:** Millisecond `cargo test` + sub-second headless **`flutter test`** verifying 6-state UI, Urdu RTL & golden tests with zero emulator.<br>**B:** Heavy RN Jest native-module mocking + duplicate Web test suite.<br>**C:** Rust/Vitest fast, but mobile WebView native-plugin regressions hard to test deterministically.<br>**D:** Fast Rust + JVM Compose tests, heavier multi-target Gradle CI (`Android`/`iOS`/`JVM`/`Wasm`). |
| **6. R3 Observability & Migrations (5%)** | **4.5** | **4.2** | **4.3** | **4.5** | All 4 delegate structured `tracing`, R3.3 redaction & SQLite migrations to the Rust Core; JS stack-trace source-mapping slightly lowers B/C. |
| **7. UX, WCAG AA, Urdu RTL & Ergonomics (10%)** | **4.3** | **4.4** | **3.9** | **3.8** | **A:** First-class native Urdu RTL (`Directionality`, `EdgeInsetsDirectional`) + LTR isolation islands + WCAG semantics; `-0.7` for Web canvas accessibility vs. native DOM and translating Google Stitch HTML mockups to Dart.<br>**B:** Best Web DOM + 1:1 Stitch Tailwind mapping, **but RN `I18nManager` Urdu RTL switch requires full app restart**.<br>**C:** Great Desktop/Web CSS RTL & Stitch fidelity, hurt by mobile WebView gesture/keyboard quirks.<br>**D:** Great mobile Compose, hurt by Beta Web Urdu RTL/IME & accessibility maturity. |
| **8. Ops Simplicity & Portability (5%)** | **4.4** | **3.5** | **4.0** | **3.8** | **A:** Single UI codebase + single Rust Core (`--split-per-abi` APKs ~22–32 MB); dual Rust+Flutter CI toolchain.<br>**B:** 2 UI stacks + Metro/npm/Gradle/CocoaPods/Rust.<br>**C:** `1` codebase eroded by maintaining bespoke Kotlin/Swift mobile plugins.<br>**D:** Gradle + Xcode Kotlin Native + Rust UniFFI + ~60–80 MB Desktop JRE bundle. |
| **Disqualifier Gate Check** | **PASS (0/12)** | **PASS (0/12)** | **PASS (0/12)** *(High Mobile Risk)* | **PASS (0/12)** | All 4 pass hard disqualifiers when paired with Rust Core + companion-only Web (`0` `IndexedDB` seeds). |
| **Weighted Total (100%)** | **`4.69 / 5.00`** *(Recommended)* | **`3.93 / 5.00`** | **`3.80 / 5.00`** | **`4.41 / 5.00`** *(Runner-Up)* | **Winner: Option A (`4.69`)** — best emerging-market mobile reliability, single codebase across 4 surfaces, FOSS APK/UnifiedPush parity, and sub-second R3 testing, while Rust Core keeps Flutter cleanly replaceable. |

---

### 4.2 Layer 2 — Non-Custodial Wallet & Nostr Protocol Stack (`ADR-0003`)

| Criterion (Weight) | **Option A: `breez-sdk-spark` (MIT, Rust) + `rust-nostr` (`nostr-sdk`, MIT, Rust) behind `WalletPaymentPort`** | **Option B: Direct Lightspark Spark JS/Rust SDK + `nostr-tools` (MIT, TypeScript)** | **Option C: Traditional Self-Hosted LDK / CLN Node Wallet (No Spark) + `rust-nostr` (MIT, Rust)** | Objective Evidence & Brutally Honest Sovereignty Trade-Offs |
|---|---|---|---|---|
| **1. Open-Source & Sovereignty (15%)** | **4.1** | **4.0** | **4.9** | **A:** 100% MIT open source (`breez/spark-sdk` + `nostrdevkit/nostr`), permissionless L1 unilateral exit, `NIP-47` NWC opt-in, **strict `WalletPaymentPort` exit seam** (swappable to Ark/LDK/Cashu). **Honest `-0.9` Sovereignty Deduction:** Spark relies on a **`1-of-N` honest Spark Operator (SO) FROST quorum** for off-chain state transitions and faces an **L1 dust-exit fee floor** on tiny fragmented leaf balances (`SEC-P1-007`).<br>**B:** Identical Spark `1-of-N` trade-off + tighter direct coupling to Lightspark SSP plumbing.<br>**C:** Purest trustless HTLC Bitcoin sovereignty (zero SO quorum; `-0.1` for mobile LSP inbound liquidity/async wake). |
| **2. Phase 1–2 & Expansion Fit (15%)** | **4.9** | **3.7** | **2.6** | **A:** Instant Spark/LN/Zaps, zero channel-open fees on `$2–$15` maternal/merchant balances, offline receive, built-in on-chain L1 deposit/withdraw (`FE-04`), full 27-NIP + `NIP-52` + double-ephemeral `NIP-59` + WASM support.<br>**B:** Forces custom SSP/LNURL/POS plumbing; JS crypto slower on budget Android.<br>**C:** **Severe emerging-market UX mismatch:** L1 channel-open fees wipe out small balances, inbound liquidity friction, watchtower requirement, and 2G/3G gossip sync battery drain. |
| **3. Security & Safety (20%)** | **4.7** | **3.9** | **4.2** | **A:** Memory-safe Rust (`secp256k1`, `NIP-44`, `zeroize`), Decision A2 Hard Backup Gate, `NIP-44`-only NWC, stablecoin/EVM modules disabled in MVP; `-0.3` for SO liveness/dust-exit monitoring.<br>**B:** JS heap lacks deterministic `zeroize`; wider npm supply chain.<br>**C:** Trustless HTLCs, **but stale channel-state backup restores risk penalty loss of 100% of funds** — unacceptable hazard for non-technical users on shared phones! |
| **4. R3 Static Typing & Boundaries (15%)** | **5.0** | **3.6** | **4.9** | **A & C:** Single zero-I/O Rust Cargo workspace, exhaustive typed errors, strict trait ports.<br>**B:** Splits TypeScript Nostr protocol from Spark SDK; runtime type erasure. |
| **5. R3 Deterministic Test Harness (15%)** | **4.9** | **4.0** | **4.2** | **A:** Millisecond zero-network `cargo test` over `MockWalletPaymentAdapter` covering `NEG-01`–`NEG-14`.<br>**B:** Split TS/Rust test harnesses.<br>**C:** LDK regtest/channel-state simulation is slower and heavier in CI. |
| **6. R3 Observability & Migrations (5%)** | **4.7** | **3.8** | **3.8** | **A:** Unified Rust `tracing`, R3.3 redaction, encrypted recovery-bundle versioning.<br>**B:** Fragmented TS/Rust logs.<br>**C:** Channel-state database rollbacks carry catastrophic force-close/penalty risk (`R3.6`). |
| **7. UX, Accessibility & Ergonomics (10%)** | **4.8** | **3.8** | **2.4** | **A:** Seamless 2-tap Contacts, Zaps, POS & transparent `> 20%` L1 dust-exit warning.<br>**B:** Higher team effort to match Breez's LNURL/receive UX.<br>**C:** Channel reserve/liquidity/force-close concepts overwhelm everyday neighborhood members and cashiers. |
| **8. Ops Simplicity & Portability (5%)** | **4.6** | **3.5** | **2.8** | **A:** Zero community Lightning node/liquidity ops required; `WalletPaymentPort` preserves clean future migration to Ark/LDK.<br>**B:** Custom SSP/LNURL infra burden.<br>**C:** Requires funding/operating LSP liquidity & watchtowers. |
| **Disqualifier Gate Check** | **PASS (0/12)** | **PASS (0/12)** | **PASS (0/12)** | All pass; **Option A** mitigates Spark's `1-of-N` & dust-exit trade-offs explicitly via `WALLET_DUST_EXIT_WARNING`, encrypted recovery bundles, Decision A2 gate, and strict `WalletPaymentPort` portability. |
| **Weighted Total (100%)** | **`4.72 / 5.00`** *(Recommended)* | **`3.82 / 5.00`** | **`3.90 / 5.00`** *(Future Optional Adapter)* | **Winner: Option A (`4.72`)** — only viable non-custodial rail for `$2–$15` emerging-market circular economies today, with Spark sovereignty risks documented transparently and bounded behind `WalletPaymentPort`. |

---

### 4.3 Layer 3 — Community Relay, Dual Persistence & Embedded Blossom (`ADR-0004`)

| Criterion (Weight) | **Option A: Go (`Khatru` / `Khatru29` + `eventstore` [SQLite BYOR / PostgreSQL Managed] + `khatru/blossom`)** | **Option B: Rust (`Axum` + `rust-nostr` + `sqlx` [SQLite BYOR / PostgreSQL Managed] + Embedded Blossom — Shared `CoreProtocolEngine`)** | **Option C: TypeScript / Node.js (`Fastify` + `nostr-tools` + PostgreSQL)** | Objective Evidence & Brutally Honest Trade-Offs |
|---|---|---|---|---|
| **1. Open-Source & Sovereignty (15%)** | **4.9** | **4.9** | **3.8** | **A (`The Unlicense`) & B (`MIT`/`Apache-2.0`):** Both produce a single ultra-lean static binary (`~15–25 MB`) running cleanly inside `$5/mo` `1 vCPU / 1 GB RAM` BYOR VPS, Start9, or Umbrel with zero proprietary cloud DB dependency (`SQLite` BYOR / `PostgreSQL` Managed).<br>**C:** V8 heap + mandatory PostgreSQL strains `1 GB` grassroots BYOR nodes. |
| **2. Phase 1–2 & Expansion Fit (15%)** | **4.4** | **4.5** | **3.2** | **A:** Battle-tested Nostr relay hooks (`NIP-42`, `relay29`, `NIP-86`, `khatru/blossom`, `eventstore`) speed up day-1 relay bring-up; `-0.6` because custom `NIP-43` WoT/QR, Decision A1 `shop_manager` delegation, Decision A5 quotas, `SEC-EXP-01` `d`-tag `kind:39000–39003` ACL + live `CLOSED` revocation, `uploader_pubkey: null` Class B-2, and PDF flattening still require heavy custom code.<br>**B:** Exact fit for every custom circular-economy rule, pure-Rust EXIF/`lopdf`+`qpdf` PDF gate & live WS revocation registry; **honest `-0.5` deduction:** team must author & test the ~1,500–2,500 LOC `Axum` WS/subscription/SQL-filter relay shell ourselves rather than inheriting `khatru29`'s relay plumbing.<br>**C:** Poor low-RAM WS concurrency & slow JS Schnorr checks. |
| **3. Security & Safety (20%)** | **4.2** | **4.9** | **3.4** | **A:** Strong Go runtime, **but re-implementing 15+ Tier-1 security invariants in Go creates structural Client (Rust) vs. Relay (Go) policy-drift risk** (`SEC-P2-004` payout cross-check, `SEC-EXP-01` ACLs, `NIP-70` firewall, `NIP-42` `±300s`, R3.3 redactor).<br>**B:** **Eliminates cross-language security drift completely** — the exact same `CoreProtocolEngine` & `core-redaction` Rust crates execute on BOTH Client and Relay! Compile-time parameterized `sqlx` queries, memory safety, zero GC stalls.<br>**C:** Cross-language drift + npm supply-chain risk. |
| **4. R3 Static Typing & Boundaries (15%)** | **4.0** | **5.0** | **3.3** | **A:** Static Go types, but weaker discriminated unions/enums and splits repo across 3 languages (`Dart` + `Rust` + `Go`) requiring JSON golden vectors to prevent drift.<br>**B:** Single Cargo workspace across Client Core + Relay + Blossom + Services! Exhaustive `ErrorCode` enums & compile-time acyclic boundaries (`Dart` + `Rust` only).<br>**C:** Runtime-erased TS + 3rd language. |
| **5. R3 Deterministic Test Harness (15%)** | **4.3** | **4.9** | **3.9** | **A:** Fast `go test -race`, but `NEG-01`–`NEG-14` must be implemented and maintained twice (Rust client + Go relay).<br>**B:** **Single `cargo test --workspace`** runs `NEG-01`–`NEG-14` directly against the real Rust Relay Policy Engine + `InMemoryEventStore` + ephemeral SQLite/PostgreSQL with `VirtualClock`!<br>**C:** Duplicates negative suites outside Rust. |
| **6. R3 Observability & Migrations (5%)** | **4.4** | **4.8** | **4.0** | **A:** Clean `slog` JSON + `goose`, separate Go R3.3 redactor.<br>**B:** Shares exact `TelemetryAndRedactionPort` crate + `sqlx migrate` reversible SQLite/Postgres migrations.<br>**C:** Separate TS logger/redactor. |
| **7. UX / Contributor & Agent Ergonomics (10%)** | **4.4** | **4.3** | **4.0** | **A:** Near-instant `go build` & proven `khatru` recipes; `-0.6` for 3-language monorepo overhead.<br>**B:** 2-language monorepo (`Rust` + `Dart`) boosts R3 agent accuracy; `-0.7` for slower Rust clean builds & writing the Axum relay WS loop.<br>**C:** Easy JS ergonomics, undermined by 3rd language. |
| **8. Ops Simplicity, Cost & Portability (5%)** | **4.8** | **4.6** | **3.3** | **A:** Tiny static Go binary, mature `eventstore` SQLite/Postgres drivers, trivial cross-compilation.<br>**B:** Tiny static Rust binary (`~20–50 MB` RAM), SQLite/Postgres parity; `-0.4` for maintaining dual `sqlx` SQLite/Postgres filter tests + custom WS relay loop.<br>**C:** Heavy Node + Postgres stack unsuitable for tiny BYOR nodes. |
| **Disqualifier Gate Check** | **PASS (0/12)** | **PASS (0/12)** | **PASS (0/12)** | All pass hard disqualifiers. |
| **Weighted Total (100%)** | **`4.38 / 5.00`** *(Strong Pre-Validated Fallback)* | **`4.78 / 5.00`** *(Recommended)* | **`3.58 / 5.00`** | **Winner: Option B (`4.78`)** — single-source-of-truth Rust `CoreProtocolEngine` sharing eliminates security policy drift & cuts monorepo languages to 2 (`Rust` + `Dart`). **Note for Human Operator:** Option A (`Khatru`/`Khatru29`, `4.38`) remains a clean, pre-validated fallback if faster day-1 relay bootstrap outweighs single-language crate sharing. |

---

### 4.4 Layer 4 — Supporting Services: Blind Push, Media Scanning, Fiat Rates, Distribution, CI/CD & Observability (`ADR-0005`)

| Criterion (Weight) | **Option A: Sovereign FOSS-First Self-Hostable Bundle (UnifiedPush/`ntfy` + Dual-Flavor FCM/APNs, Self-Hosted ClamAV + Meta PDQ HMA, `lopdf`+`qpdf`, Rust Fiat Aggregator, Reproducible Signed APK, OCI/Caddy, OTel + Loki/VictoriaLogs)** | **Option B: Hybrid Open-Core + Managed Cloud SaaS (FCM/APNs-Primary Push, Commercial Cloud Scanner SaaS API, Sentry/Datadog Cloud, Managed Cloud PaaS)** | **Option C: All-In Proprietary Cloud Ecosystem (Firebase FCM, Cloud Functions, Firestore/Cloud Storage, Crashlytics, Play-Store-Only)** | Objective Evidence & Brutally Honest Sovereignty Trade-Offs |
|---|---|---|---|---|
| **1. Open-Source & Sovereignty (15%)** | **5.0** | **2.8** | **DISQUALIFIED (`BLOCKED`)** | **A:** 100% open-source & self-hostable! De-Googled Android FOSS APK + UnifiedPush (`ntfy`) + Zapstore/Obtainium/F-Droid; local zero-retention ClamAV + PDQ HMA (raw family photos never leave host!); portable OCI + Caddy + Linux VPS/Start9/Umbrel; self-hosted OTel/VictoriaLogs/Loki.<br>**B:** External SaaS scanning & cloud telemetry subprocessor exposure; FCM-first push weakens de-Googled sovereignty; PaaS lock-in.<br>**C:** Violates Disqualifiers #3, #9, #10, #11 (repeats legacy Firebase/Firestore failure class). |
| **2. Phase 1–2 & Expansion Fit (15%)** | **4.7** | **4.3** | `BLOCKED` | **A:** Meets every `INT-02`, `INT-03`, `INT-04c` (`Yadio.io` + `CoinGecko` covering `KSH`/`BIF`/`PKR`), `INT-06`, `INT-07`, `INT-08` SLA with identical BYOR & Managed container parity.<br>**B:** Strong SaaS uptime, diverges from grassroots BYOR footprint. |
| **3. Security & Safety (20%)** | **4.8** | **3.6** | `BLOCKED` | **A:** Zero raw Class B-1 photos sent to third-party SaaS; isolated `qpdf`+`lopdf` PDF sanitizer; reproducible `minisign`/PGP-signed APKs (`SEC-EXP-04`); two-stage 16-class R3.3 redaction + Halt-on-Leak.<br>**B:** Third-party SaaS data-retention/subprocessor risk on sensitive maternal/community photos & telemetry breadcrumbs. |
| **4. R3 Static Typing & Boundaries (15%)** | **4.8** | **4.2** | `BLOCKED` | **A:** Rust `push-bridge`, `rate-aggregator`, and `scan-worker` reuse the exact Cargo workspace `TelemetryAndRedactionPort` & typed errors.<br>**B:** Proprietary SaaS SDK wrappers add boundary glue. |
| **5. R3 Deterministic Test Harness (15%)** | **4.8** | **4.0** | `BLOCKED` | **A:** 100% zero-network local mocks (`MockPushAdapter`, `MockMediaScanAdapter`, `MockExchangeRateAdapter`, `MockRedactingLogger`); containerized CI builds.<br>**B:** Extra emulation/stubbing needed around cloud SaaS behaviors. |
| **6. R3 Observability & Migrations (5%)** | **4.8** | **4.4** | `BLOCKED` | **A:** Native OTel `trace_id` propagation + VictoriaLogs/Loki/Prometheus self-hosted stack with zero R3.3 SaaS breadcrumb leakage.<br>**B:** Rich SaaS UI, higher risk of default SDK PII capture (`R3.3`). |
| **7. UX / Ops Ergonomics (10%)** | **4.3** | **4.5** | `BLOCKED` | **A:** Clean FOSS vs. Standard flavor split; `-0.7` honest deduction for modest initial self-hosted ops setup (ClamAV/PDQ/VictoriaLogs containers) vs. turnkey SaaS.<br>**B:** Lower day-1 ops setup. |
| **8. Ops Simplicity, Cost & Portability (5%)** | **4.6** | **3.2** | `BLOCKED` | **A:** Predictable flat VPS pricing (`$5–$10/mo` BYOR, low-cost Hetzner/bare-metal Managed), portable OCI scripts across GitHub Actions / Forgejo / Woodpecker.<br>**B:** Unpredictable per-seat/per-GB SaaS billing curves & vendor lock-in. |
| **Disqualifier Gate Check** | **PASS (0/12)** | **PASS (0/12)** *(High Sovereignty Penalty)* | **`BLOCKED` (Fails #3, #9, #10, #11)** | Mandatory Sovereignty Disqualifiers reject Option C automatically. |
| **Weighted Total (100%)** | **`4.76 / 5.00`** *(Recommended)* | **`3.85 / 5.00`** | **`BLOCKED`** | **Winner: Option A (`4.76`)** — uncompromised open-source, self-hostable sovereignty across push, scanning, PDF sanitization, reproducible APKs, hosting, and R3.3 observability. |

---

## 5. Summary of Recommended Cohesive Open-Source Stack (2 Languages Only: `Rust` + `Dart`)

| Layer | Recommended Selection (`Status: Proposed`) | Weighted Score | License | Target ADR |
|---|---|---|---|---|
| **Layer 1: Client & Shared Core** | **Flutter (Dart UI) + Shared Zero-I/O Rust Core (`flutter_rust_bridge` v2)** — Mobile (FOSS APK + Play + iOS), Desktop (Native Keychain), Web Companion (WASM, `NIP-46`/`NIP-07` only, `0` `IndexedDB` seeds) | **`4.69 / 5.00`** | BSD-3 + MIT | [`ADR-0002`](../adr/ADR-0002-client-platform-and-shared-core.md) |
| **Layer 2: Wallet & Nostr Protocol** | **`breez-sdk-spark` (Rust) + `rust-nostr` (`nostr-sdk`, Rust)** strictly behind `WalletPaymentPort` & `RelayTransportPort` *(Spark `1-of-N` & L1 dust-exit risks documented & bounded)* | **`4.72 / 5.00`** | MIT + MIT | [`ADR-0003`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md) |
| **Layer 3: Community Relay & Blossom** | **Rust (`Axum` + `Tokio` + `rust-nostr` + `sqlx` [SQLite BYOR / PostgreSQL Managed] + Embedded Blossom)** sharing `CoreProtocolEngine` directly *(Go `Khatru`/`Khatru29` [`4.38`] documented as clean fallback)* | **`4.78 / 5.00`** | MIT / Apache-2.0 / Public Domain | [`ADR-0004`](../adr/ADR-0004-community-relay-and-blossom-stack.md) |
| **Layer 4: Supporting Services & Ops** | **UnifiedPush (`ntfy`) + Dual-Flavor FCM/APNs Blind Bridge, Self-Hosted ClamAV + Meta PDQ HMA, `lopdf`+`qpdf` PDF Gate, Rust Fiat Aggregator (`Yadio`+`CoinGecko`), Reproducible Signed APKs (Zapstore/Obtainium/F-Droid/Play), OCI + Caddy, Portable CI, Self-Hosted OTel + VictoriaLogs/Loki** | **`4.76 / 5.00`** | MIT / Apache-2.0 / GPLv2 / BSD | [`ADR-0005`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md) |

---

## 6. Phase 3 Gate Sign-Off (`author != verifier`)

- **Target ADRs (`Status: Proposed`):**
  - [`docs/adr/ADR-0002-client-platform-and-shared-core.md`](../adr/ADR-0002-client-platform-and-shared-core.md)
  - [`docs/adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md)
  - [`docs/adr/ADR-0004-community-relay-and-blossom-stack.md`](../adr/ADR-0004-community-relay-and-blossom-stack.md)
  - [`docs/adr/ADR-0005-supporting-services-push-scanning-and-cicd.md`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md)
- **Companion Architecture & Tier Map:** [`docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`](../architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md)
- **`architect` Recommendation *(Author)*:** **Layer 1: Option A (`4.69`) • Layer 2: Option A (`4.72`) • Layer 3: Option B (`4.78`, Fallback: Option A `4.38`) • Layer 4: Option A (`4.76`)**
- **`security-auditor` Verdict *(Independent Verifier — Veto Holder)*:** `PENDING`
- **`qa-strategist` Verdict *(Independent Verifier — Veto Holder)*:** `PENDING`
- **`deploy-ops` Verdict *(Independent Verifier)*:** `PENDING`
- **`design` Verdict *(Independent Verifier — UX/RTL/Web Onboarding)*:** `PENDING`
- **`code-reviewer` Verdict *(Independent Verifier — Docs-Only & ADR Audit)*:** `PENDING`
- **Human Operator Decision:** `PENDING` *(Required before transitioning `ADR-0002`–`ADR-0005` to `Accepted` and opening Phase 4)*
