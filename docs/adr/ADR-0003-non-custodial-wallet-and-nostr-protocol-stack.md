# ADR-0003: Non-Custodial Wallet & Nostr Protocol Stack

- **Status:** `Accepted` *(Phase 3 Gate Unanimous PASS; Approved by Human Operator Ramon Korpel — 2026-12-10)*
- **Date:** `2026-12-10`
- **Authors:** `architect`
- **Reviewers:** `security-auditor`, `qa-strategist`, `deploy-ops`, `code-reviewer`
- **Phase:** `Phase 3 (Architecture & Tech-Stack Decision Gates)`

---

## 1. Context

`Project_Communty_App` combines a **non-custodial circular-economy Bitcoin wallet** (instant daily payments, `NIP-57` Zaps, offline HTTPS `LNURL-pay`, Decision A1 delegated `shop_manager`/`cashier_pos` Merchant POS, local `WalletContacts`, `SatsFiatCalculator`, optional `NIP-47` NWC, and Advanced On-Chain L1 Deposit/Withdraw) with a **full 27-NIP + `NIP-52` Nostr protocol engine** (closed `NIP-42`/`NIP-43` communities, `NIP-29` channels, `NIP-70` anti-leak firewall, double-ephemeral `NIP-59` reporter-blind moderation fan-out, and private LMS Homework).

Everyday users in Kenya, Burundi, and Pakistan hold small working balances (`$2–$25` equivalent) on intermittent 3G connections where traditional Lightning channel-open fees and inbound liquidity management would break adoption. At the same time, user sovereignty and zero custodial lock-in are non-negotiable. This ADR locks the wallet SDK and Nostr protocol library stack evaluated in [`PHASE_3_STACK_EVALUATION_MATRIX.md`](../planning/PHASE_3_STACK_EVALUATION_MATRIX.md) §4.2, while explicitly documenting Spark's sovereignty trade-offs and closing `P3-CARRY-02`, `SEC-EXP-02`, `SEC-EXP-03`, `SEC-EXP-04` (`NIP-46`), `SEC-EXP-05` (`OQ-EXP-03`), `SEC-P3-05`, `CR-P3-07`, and `QA-P3-01`.

> **Precedence Note (`PHASE_2_INTEGRATION_CONTRACTS.md` §5):** Upon acceptance, **`ADR-0003` and `ADR-0004` formally supersede earlier pre-Phase-3 wording in [`PHASE_2_INTEGRATION_CONTRACTS.md`](../architecture/PHASE_2_INTEGRATION_CONTRACTS.md) §5** wherever Phase 3 security closures (`SEC-EXP-01`–`SEC-EXP-05`) tighten or refine the pre-Phase-3 Feature Expansion Addendum (including `SEC-EXP-01` `d`-tag/cohort/live-revocation ACLs, `SEC-EXP-02` drip trust boundary & drip-only relay clock floor, `SEC-EXP-03` AI firewall & plain-text output, `SEC-EXP-04` `NIP-46`/Web companion hardening, and `SEC-EXP-05` `OQ-EXP-03` multi-educator fan-out, `OQ-EXP-01` canonical Homework quotas/zero-correlation deletion, `#merchants` `shop_manager` policy, and `NIP-52` Zero-GPS coordinate-URL rules).

---

## 2. Decision Drivers

- **Core Values (Open-Source, Decentralization & Sovereignty):** Permissive MIT open-source crypto & wallet libraries; non-custodial user seed control with unilateral L1 exit; strict adapter seam (`WalletPaymentPort`) guaranteeing future portability to Ark, LDK, or Cashu if Spark's decentralization or economics ever degrade.
- **Emerging-Market Circular-Economy Fit (`P3-REQ-03/04`, `INT-04`, `FE-04`):** Zero channel-open fee friction for small balances, instant offline receive (`LNURL-pay` / Spark), Advanced L1 Deposit/Withdraw, and complete support for all mandatory NIPs (`1, 2, 9, 10/22, 11, 17, 23, 25, 29, 40, 42, 43, 44, 46, 47, 49, 50, 51, 52, 55, 56, 57, 58, 59, 65, 70, 78, 86, 92, 98, 99`).
- **Security Conditions Closed (`SEC-P1-007`, `SEC-EXP-02`, `SEC-EXP-03`, `SEC-EXP-04`, `SEC-EXP-05`):**
  - Transparent mitigation of Spark's `1-of-N` operator model & L1 dust-exit fee floor (`L1_EXIT_FEE_RATIO_WARN = 0.20`).
  - `SEC-EXP-02`: Explicit non-cryptographic trust boundary for Classroom drip schedules + backward clock-drift safety.
  - `SEC-EXP-04`: `NIP-46` companion signing strictly `NIP-44`-only with mobile human-readable confirmation, Spend PIN on Tier-1 actions, and 1-tap session revoke.
  - `SEC-EXP-05` / `OQ-EXP-03`: Zero-shared-key multi-Educator Homework fan-out, `NIP-52` Zero-GPS (`g`-tag & coord-URL ban) + client publisher-role check, and L1 network-prefix validation + chunked address confirmation.
- **R3 Determinism:** Pure Rust zero-I/O `CoreProtocolEngine` + mockable `WalletPaymentPort` & `RelayTransportPort` passing `NEG-01`–`NEG-14` offline in seconds.

---

## 3. Options Considered

Evaluated transparently in [`PHASE_3_STACK_EVALUATION_MATRIX.md`](../planning/PHASE_3_STACK_EVALUATION_MATRIX.md) §4.2:

- **Option A — `breez-sdk-spark` (MIT, Rust) + `rust-nostr` (`nostr-sdk`, MIT, Rust) inside Shared Zero-I/O Rust Core: `4.72 / 5.00`**
  - *Pros:* Both MIT-licensed native Rust crates compiling into one memory-safe workspace with `zeroize`; solves emerging-market Lightning liquidity/channel-fee UX completely while supporting instant Lightning/Zaps, offline receive, and L1 deposit/withdraw; `rust-nostr` covers all required NIPs (`NIP-42/44/46/47/49/52/57/58/59/65/70/98/99`) + WASM (`wasm32-unknown-unknown`) for Web Companion; strict `WalletPaymentPort` preserves exit portability.
  - *Cons:* **Honest Sovereignty Trade-Offs:** (1) Spark is a collaborative statechain requiring a **`1-of-N` honest Spark Operator (SO) FROST quorum** for off-chain transfers and can incur elevated L1 miner fees during unilateral exits of deeply split small leaves (`SEC-P1-007`); (2) **`breez-sdk-spark` free runtime API key (`config.apiKey`) (`CR-P3-07`):** Breez's hosted SSP/Spark integration requires a free runtime API key, which MUST never be committed to Git (injected/overridable outside Git for reproducible FOSS / F-Droid builds; `NIP-47` NWC and `WalletPaymentPort` exit parity remain intact if omitted).
- **Option B — Direct Lightspark Spark JS/Rust SDK + `nostr-tools` (MIT, TypeScript): `3.82 / 5.00`**
  - *Pros:* Direct upstream Spark protocol access; well-known JS Nostr library.
  - *Cons:* Identical Spark `1-of-N` trade-off; splits protocol logic into runtime-erased JS/TS (no `zeroize`, slower mobile crypto); leaves SSP/LNURL/recovery-bundle plumbing to our small team.
- **Option C — Traditional Self-Hosted LDK / CLN Node Wallet (No Spark) + `rust-nostr`: `3.90 / 5.00`**
  - *Pros:* Highest theoretical Bitcoin trustlessness (`4.9` sovereignty — pure HTLC channels without Spark Operator quorum).
  - *Cons:* **Unviable for `$2–$15` MVP 1.0 emerging-market balances:** L1 channel-open fees wipe out small balances, requires centralized LSP inbound liquidity + watchtowers anyway, 2G/3G gossip sync drains budget phones, and restoring stale channel-state backups risks catastrophic penalty loss of `100%` of funds. Retained as a clean future optional adapter behind `WalletPaymentPort` (alongside Ark).

---

## 4. Decision

**Adopt Option A: `breez-sdk-spark` (MIT, Rust) inside `crates/adapter-wallet-spark` behind `WalletPaymentPort` + `rust-nostr` (`nostr` / `nostr-sdk`, MIT, Rust) inside `crates/core-protocol-engine` & `crates/adapter-relay-sync`, with strict sovereignty guardrails and all protocol security conditions locked below.**

### 4.1 Explicit Spark Sovereignty Guardrails & Exit Portability (`P3-CARRY-02` / `SEC-P1-007` / `SEC-P3-05` / `CR-P3-07`)
1. **Strict `WalletPaymentPort` Abstraction (`QA-P3-01`):** No UI screen, use-case, or `CoreProtocolEngine` module may import `breez_sdk_spark` types directly. Every wallet operation crosses `WalletPaymentPort`, guaranteeing: (a) 100% offline **`DeterministicMockWalletRail`** testing, and (b) **zero permanent lock-in** — if Spark Operator decentralization, licensing, or economics ever compromise sovereignty, a community or future release can plug in an **Ark**, **LDK**, or **Cashu** adapter without changing Nostr identities, Marketplace, Classroom, or UI.
2. **Bitcoin-Only Surface Hygiene & CI Feature-Flag Assertion (`SEC-P3-05`):** All optional non-Bitcoin, stablecoin, token, or EVM/bridge features inside `breez-sdk-spark` are **explicitly disabled/unwired in MVP 1.0** (`default-features = false` + minimal Bitcoin/Spark/LN features only) to keep the attack surface minimal and focused strictly on Bitcoin circular economies. A mandatory **CI Cargo feature-flag assertion** (`cargo metadata` / `cargo tree -e features`) fails the build immediately if any non-Bitcoin, stablecoin, or EVM module/feature of `breez-sdk-spark` becomes enabled transitively or directly.
3. **Reproducible FOSS / F-Droid `breez-sdk-spark` Runtime API Key Hygiene (`CR-P3-07`):** Because `breez-sdk-spark` accepts a free Breez runtime API key (`config.apiKey`), **zero API keys may EVER be committed to Git, checked into source trees, or hardcoded in documentation** (strict compliance with `.agents/rules/10-security-invariants.md` #1; templates use `<REDACTED_SECRET>`). Official reproducible FOSS builds and community/F-Droid rebuilds inject `config.apiKey` strictly outside Git via build-time configuration AND allow users/communities to override or supply their own key at runtime. Builds compiled without a pre-injected `config.apiKey` remain fully reproducible and retain **100% `NIP-47` NWC** (`NIP-44`-only) and **`WalletPaymentPort` exit parity** (Ark/LDK/Cashu).
4. **Honest Dust-Exit & Backup Enforcement:**
   - **Decision A2 Hard Backup Gate** (`WALLET_ACTIVATION_BACKUP_REQUIRED = true`) blocks BOTH Receive (incl. L1 Deposit) and Send (incl. L1 Withdraw) until 12-word BIP-39 + 3-word quiz succeeds.
   - **L1 Dust-Exit Warning (`L1_EXIT_FEE_RATIO_WARN = 0.20`):** `estimateOnChainWithdrawFee` and balance health checks emit `WALLET_DUST_EXIT_WARNING` whenever estimated unilateral/cooperative L1 exit fees exceed `20%` of balance (or `balance < fee + 546`), educating users honestly about small-balance L1 fee floors.
   - **Encrypted Recovery-Bundle Durability:** Spark recovery bundles are AEAD-encrypted strictly with a seed-derived key on-device before any sync (`0` plaintext state leaves device).
   - **L1 Address Hygiene (`SEC-EXP-05`):** `CoreProtocolEngine` validates exact Bitcoin network prefix (`bc1` / `1` / `3` on Mainnet; rejects `tb1`/`bcrt1` with `WALLET_ONCHAIN_ADDRESS_INVALID`), rejects sub-dust `< 546 sats` (`WALLET_ONCHAIN_DUST_BELOW_MIN`), mandates Spend PIN/Biometrics (never `QUICK_ZAP_CAP_SATS` bypass), and emits chunked 4-char full-address confirmation tokens for UI verification.
   - **Optional `NIP-47` NWC Fallback:** Supported behind `WalletPaymentPort` using **`NIP-44` encryption strictly** (`NIP-04` hard-rejected: `NWC_LEGACY_NIP04_REJECTED`), letting power users connect their own sovereign node/wallet at any time.

### 4.2 Protocol Security Closures (`SEC-EXP-02`, `SEC-EXP-03`, `SEC-EXP-04`, `SEC-EXP-05`, `SEC-P3-05` & `OQ-EXP-03`)
1. **Classroom Drip-Schedule Trust Boundary & Strict Drip-Only Clock-Drift Scope (`SEC-EXP-02` / `SEC-P3-05`):**
   - `CoreProtocolEngine` formally classifies `CLASSROOM_DRIP_LOCKED` as a **non-cryptographic educational pacing guide only**. Truly embargoed lessons or future financial/quiz incentives MUST NEVER rely on client drip checks — embargoed content stays unpublished (`kind:30024` draft) or relay-gated until release.
   - To prevent backward-drifted offline budget Android clocks from falsely locking learners out of already-released lessons, `CoreProtocolEngine` maintains a monotonically non-decreasing `last_verified_relay_time_unix` sourced **exclusively from authenticated (`NIP-42`) Community Relay responses** (never unauthenticated HTTP/public relays) and evaluates `drip_effective_now_unix = max(clock_port.now_unix(), last_verified_relay_time_unix)` — remaining `100%` deterministic under injected `ClockPort`.
   - **Strict Security-Timer Isolation (`SEC-P3-05`):** `last_verified_relay_time_unix` is scoped **STRICTLY to Classroom drip-schedule pacing** and MUST **NEVER** override `ClockPort` on ANY security-critical timer — specifically **`NIP-42` `±300s` auth skew (`NIP42_MAX_SKEW_SECONDS = 300`)**, **`72h` merchant payout-target-change warning (`MERCHANT_PAYOUT_TARGET_CHANGED_WARN_HOURS = 72`)**, or **`> 24h` (`> 86400s`) stale fiat-rate suppression (`EXCHANGE_RATE_SUPPRESSED_24H`)** (nor `SPEND_PIN_AUTOLOCK_SECONDS`, `NIP-40` expiry, or `PAYMENT_DUPLICATE_WINDOW_SECONDS`). A compromised or drifted relay MUST NEVER be able to bypass security freshness windows!
2. **Zero-Shared-Key Multi-Educator Homework Fan-Out (`OQ-EXP-03` / `SEC-EXP-05`):**
   - Mirrors `SEC-P2-001` without losing learner grading attribution: client fetches the course's Board-allowlisted `educator_pubkeys[]` (max `10`/course), verifies every recipient locally (`CLASSROOM_HOMEWORK_RECIPIENT_INVALID` on mismatch), signs the inner `NIP-59` **`kind:13` seal with the learner's real `nsec`** (so Educators cryptographically verify which learner earned a `NIP-58` badge), attaches a shared `["submission_nonce", "<uuid>"]` for Educator Review Queue deduplication, and fans out independent **ephemeral `kind:1059` wraps** to each pubkey in `educator_pubkeys[]` while Class B-2 Blossom evidence retains **`uploader_pubkey: null`**! Revoking an Educator from `educator_pubkeys[]` yields instant forward secrecy on all future homework.
   - *(Distinct from confidential `NIP-56` moderation reports, which MUST retain **double-ephemeral** `kind:1984` + `kind:13` + `kind:1059` sealing with `0` real reporter pubkeys per `SEC-P2-002`!)*
3. **`NIP-46` Mobile Companion Hardening (`SEC-EXP-04`):**
   - `rust-nostr` `nip46` enforces **`NIP-44`-only** transport encryption (`NIP-04` rejected fail-closed), exact relay URL verification (`SIGNER_RELAY_URL_MISMATCH`), mandatory human-readable mobile confirmation + Spend PIN/Biometrics for all Tier-1 actions (payments, payout-target edits, `NIP-86` admin/bans, role changes, sovereign export), and 1-tap instant session revocation from Mobile Settings.
4. **`NIP-52` Zero-GPS & Client-Side Publisher Role Verification (`SEC-EXP-05`):**
   - `CoreProtocolEngine` rejects `NIP-52` `["g", ...]` geohash tags outright AND rejects coordinate URL patterns (`geo:`, `maps.google.com`, `openstreetmap.org/#map=`, raw `lat,lon` pairs) with `ZERO_GPS_VIOLATION`.
   - Defense-in-depth against a compromised relay: `CoreProtocolEngine` verifies author pubkeys on incoming `NIP-23` `community-news` (`owner`/`board_admin`/`educator`) and `NIP-52` `kind:31922/31923/31924` events against the locally verified `NIP-43` roster before rendering official badges/cards.
5. **Release 1.1 `AiAssistantPort` Egress Firewall (`SEC-EXP-03`):**
   - `CoreProtocolEngine`'s Tier-1 AI Privacy Firewall strips all member `npub`s, rejects `kind:31925` RSVPs, and blocks any cohort-private or `NIP-70`-restricted private lesson/channel from leaving the runtime to an external third-party AI adapter (`AI_PRIVACY_FIREWALL_BLOCKED`), routing every prompt through `core-redaction`'s 16-class R3.3 scrubber first.

---

## 5. Consequences

- **Positive:** Seamless `$2–$15` circular-economy payments without channel-liquidity collapse; 100% MIT open-source Rust protocol & wallet core shared across all client surfaces; memory-safe `zeroize` custody; millisecond offline `NEG-01`–`NEG-14` testing; clean future exit path to Ark/LDK via `WalletPaymentPort`.
- **Negative / Trade-Offs:** Accepts Spark's `1-of-N` SO collaborative liveness/honesty model and L1 dust-exit fee floor on tiny balances (explicitly mitigated via UI transparency, recovery bundles, `NIP-47` NWC, and `WalletPaymentPort` portability); `breez-sdk-spark` requires a free runtime `config.apiKey` injected/overridable outside Git for reproducible FOSS / F-Droid builds (`CR-P3-07`); `breez-sdk-spark` dependency upgrades must be audited carefully in CI (`cargo-audit`, Cargo feature-flag assertion, pinned `Cargo.lock`).
- **Follow-Up Actions:** Monitor Spark Operator diversity & protocol audits continuously (quarterly `security-auditor` check); evaluate Ark/LDK secondary adapter feasibility in Release 1.2+.

---

## 6. Security, Privacy & Operational Impact

- **Security & Privacy (`security-auditor`):** Preserves separated key custody (`D5`), Decision A2 Backup Gate, `SEC-P2-001`/`002`/`004`, and closes `SEC-EXP-02`, `SEC-EXP-03` (protocol firewall), `SEC-EXP-04` (`NIP-46`), `SEC-EXP-05` (`OQ-EXP-03`, `NIP-52` Zero-GPS + client publisher check, L1 prefix check), and `SEC-P3-05` (`last_verified_relay_time_unix` strictly scoped to Classroom drip pacing, never overriding `ClockPort` security timers; CI Cargo feature-flag assertion locking non-Bitcoin/stablecoin/EVM modules disabled). Zero `NIP-04` anywhere in runtime; zero `config.apiKey` secrets in Git (`CR-P3-07`).
- **Operational Impact (`deploy-ops`):** Eliminates community-managed Lightning node/LSP/watchtower ops; Spark SO/SSP reachability monitored via non-spending synthetic canary (§5.2 of `PHASE_2_INTEGRATION_OPS_AND_SLAS.md`); wallet CB degrades gracefully while preserving balance view, Receive QR, and `PENDING_VERIFICATION` reconciliation.
- **Blast-Radius Tier Impact (`R3.4`):** `crates/core-protocol-engine`, `crates/core-custody`, `crates/adapter-wallet-spark`, `crates/adapter-merchant-delegation`, `crates/adapter-moderation`, and `crates/adapter-ai-firewall` are **Tier 1 (Immutable — `HITL_REQUIRED` Always)**.

---

## 7. Verification Criteria

1. **Zero-Network Wallet & Protocol Negative Suite (`NEG-01`–`NEG-14`, `QA-P3-01`):** `cargo test --workspace --offline` (using **`DeterministicMockWalletRail`** behind `WalletPaymentPort`) passes 100% of `NEG-01`–`NEG-14` across 3 consecutive runs (`0` flakes), including Decision A2 Receive+Send block (`NEG-09`), `PENDING_VERIFICATION` crash-restart (`NEG-07`), `> 20%` dust-exit warning, Mainnet/Testnet prefix check, and `> 24h` (`> 86400s`) sats-only suppression (`EXCHANGE_RATE_SUPPRESSED_24H`).
2. **Drip Clock-Drift & Security-Timer Isolation Tests (`SEC-EXP-02` / `SEC-P3-05`):** `VirtualClock` test proves backward device clock drift never re-locks a Classroom lesson once authenticated Community Relay `last_verified_relay_time_unix >= effective_unlock_at`, verifies `kind:30024` drafts are never exposed to non-educators, AND proves an adversarial/skewed `last_verified_relay_time_unix` **NEVER** overrides `ClockPort` on `NIP-42` `±300s`, `72h` merchant payout-change warnings, or `> 24h` stale-rate suppression.
3. **Homework Multi-Educator Fan-Out vs. Reporter-Blind Distinction (`OQ-EXP-03` / `NEG-12` / `NEG-13`):** Automated test confirms (a) `NIP-56` reports contain `0` real reporter pubkeys across `kind:1059`/`13`/`1984`, while (b) `FE-02` Homework seals `kind:13` with learner `nsec`, deduplicates via `submission_nonce`, excludes revoked educators immediately, and enforces `uploader_pubkey: null` on Class B-2 Blossom.
4. **`NIP-46` & `NIP-52` Hardening Tests (`SEC-EXP-04` / `SEC-EXP-05`):** Rejects `NIP-04` over `NIP-46`/`NIP-47`; rejects `NIP-52` `["g",...]` tags & coordinate URLs (`ZERO_GPS_VIOLATION`); rejects spoofed `NIP-23` `community-news` / `NIP-52` events inside `CoreProtocolEngine` even if emitted by a compromised mock relay.
5. **Port Isolation, Feature-Flag Hygiene & FOSS API Key Audit (`SEC-P3-05` / `CR-P3-07`):** `cargo-tree` confirms `breez-sdk-spark` is imported strictly inside `crates/adapter-wallet-spark` (zero leaks into `core-protocol-engine`, UI, or other adapters); CI Cargo feature-flag assertion (`cargo metadata` / `cargo tree -e features`) fails build if any non-Bitcoin, stablecoin, or EVM feature/module of `breez-sdk-spark` is enabled; `gitleaks` + FOSS build check confirm `0` `config.apiKey` secrets in Git and clean build/runtime override + `NIP-47` NWC / `WalletPaymentPort` parity when unset.
