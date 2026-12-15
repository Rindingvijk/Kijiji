# Phase 3 Bounded Contexts, Acyclic Dependency DAG & Blast-Radius Tier 1–3 Map (`Project_Communty_App`)

- **Document Status:** `Phase 3 Architecture Baseline (Proposed — Pending Multi-Role Phase 3 Gate & Human Operator Sign-Off)`
- **Owner Role:** `architect` (Exclusive Write Path: `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`)
- **Last Updated:** `2026-12-15` *(Phase 5 Slice 5.2 Tier-1 HITL update per `SEC-P5S2-SPEC-06`)*
- **Policy Compliance:**
  - **Docs-Only (Phases 0–3):** Structural blueprint only — zero application source code, package manifests (`Cargo.toml`, `pubspec.yaml`), build files, runnable scripts, or `.agents/hooks.json` exist or are created in Phase 3.
  - **Paired `Proposed` ADRs:** [`ADR-0002`](../adr/ADR-0002-client-platform-and-shared-core.md), [`ADR-0003`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md), [`ADR-0004`](../adr/ADR-0004-community-relay-and-blossom-stack.md), [`ADR-0005`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md) (all `Status: Proposed` until independent Phase 3 Gate + Human Operator acceptance).
  - **R3 Prerequisites Fulfilled:** Pillars **R3.2** (Determinism Ports), **R3.3** (Telemetry Redaction & Error Taxonomy), **R3.4** (Acyclic Modular Boundaries & Blast-Radius Tiers 1–3), and **R3.7** (Immutable Protected Paths incl. `.agents/skills/`).
- **Upstream Baselines:**
  - [`docs/architecture/PHASE_2_INTEGRATION_CONTRACTS.md`](PHASE_2_INTEGRATION_CONTRACTS.md) *(12 Domain Ports + Zero-I/O `CoreProtocolEngine` + 4 Determinism Ports + `NEG-01`–`NEG-14`)*
  - [`docs/planning/FEATURE_EXPANSION_ROADMAP.md`](../planning/FEATURE_EXPANSION_ROADMAP.md) *(`EXP-01`–`EXP-09`, `P3-REQ-01`–`09`)*
  - [`docs/reviews/sec-feature-expansion.md`](../reviews/sec-feature-expansion.md) *(`SEC-EXP-01`–`SEC-EXP-05`)*
  - [`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md) & [`docs/workflow/HOOKS_AND_SANDBOX_BLUEPRINT.md`](../workflow/HOOKS_AND_SANDBOX_BLUEPRINT.md)

---

## 1. Canonical Bounded Context Catalog (9 Contexts)

Every functional requirement (`FR-001`–`FR-010`), integration capability (`INT-01`–`INT-09`), and feature-expansion slice (`FE-01`–`FE-06`) maps cleanly to **one owning Bounded Context** with explicit data ownership, owning ports, and Blast-Radius Tier ceiling:

| Context ID | Bounded Context Name | Owned Domain Data & State Transitions | Owned Ports & Core Seams | Linked `INT`/`FE` | Highest Blast-Radius Tier |
|---|---|---|---|---|---|
| **`BC-01`** | **Identity & Key Custody** | Decoupled Personal vs. Business `nsec`, BIP-39 Bitcoin root seed, Decision A2 `LOCKED_UNBACKED -> ACTIVE` backup gate, Spend PIN/Biometric lock state (`300s` auto-lock, 5-attempt backoff), `NIP-49` `ncryptsec`, `NIP-46`/`55`/`07` companion/external signers. | `SignerAndKeyCustodyPort` *(+ `CoreProtocolEngine`)* | `INT-01`, `FE-04`, `FE-06` | **Tier 1 (Immutable)** |
| **`BC-02`** | **Admission & Public Directory** | 7-field non-PII `NIP-11` Directory Card, `NIP-05` resolution, `NIP-43` QR Invites (uniform `ADMISSION_INVITE_INVALID` wire error), Neighbor WoT Vouch state machine (`1` -> `probation_member`, `2` + `14d` -> `neighbor`), Probation Lobby, Zero-GPS schema guard, Managed/BYOR `INT-08` provisioning & 1-click sovereign exit manifest. | `AdmissionPort`, `CommunityDirectoryPort` | `INT-01`, `INT-08`, `INT-09` | **Tier 1** *(Admission/GPS/Export Crypto)* / **Tier 2** *(Directory Cache)* |
| **`BC-03`** | **Non-Custodial Wallet, Merchant POS & Rates** | Spark L2/Lightning sends/receives, `PENDING_VERIFICATION` reconciliation (`NEG-07`), `120s` duplicate guard, HTTPS `LNURL-pay`/`NIP-57` Zaps, Advanced On-Chain L1 Deposit/Withdraw (`> 20%` dust-exit warn, `>= 546 sats`, network prefix check), Decision A1 `merchant_owner`/`shop_manager`/`cashier_pos` delegation & instant revocation, `SatsFiatCalculator`, local `WalletContacts` anti-swap cross-check, cached fiat exchange rates (`> 60m` amber, `> 24h` sats-only, `> 5%` divergence hold), optional `NIP-44`-only `NIP-47` NWC. | `WalletPaymentPort`, `MerchantDelegationPort`, `ExchangeRatePort` *(+ `CoreProtocolEngine`)* | `INT-04`, `INT-09`, `FE-04` | **Tier 1** *(Wallet/POS/Anti-Swap/Calculator)* / **Tier 2** *(Rates/Contacts Index)* |
| **`BC-04`** | **Dual-Scope Relay Sync, Townsquare Channels & Home** | Closed Community Relay (`NIP-42` `REQ`+`EVENT` `±300s`, `NIP-29` open + role-gated channels `#general`, `#announcements`, `#discounts`, `#program-mothers`, `#merchants`, `#board-private` with **`h`-tag AND `d`-tag `kind:39000–39003` ACL + live `CLOSED` revocation** per `SEC-EXP-01`), Public International `NIP-65` pool (`3–5` relays), fail-closed `NIP-70` Scope Firewall, `NIP-04` ban, `NIP-99` `listing_type` discriminator & Decision A5 caps, Home `NIP-52` Events/Agenda & write-gated `NIP-23` `community-news`, subscribe-before-backfill & offline outbox drafts. | `RelayTransportPort` *(+ `CoreProtocolEngine`)* | `INT-05`, `INT-08`, `FE-01`, `FE-03` | **Tier 1** *(Policy/ACL/Firewall/Boot)* / **Tier 2** *(WS Transport/Sync/Filters)* |
| **`BC-05`** | **Hybrid Blossom Media & Sanitization** | Content-addressed (`SHA-256`) `BUD-01/02/03/04/09/11` across Class A (Public), Class B-1 (Auth-gated, no-mirror), and Class B-2 (Client-side E2EE, **`uploader_pubkey: null`**, no-mirror, zero-correlation `delete_token_hash = SHA256(random_256bit_token)` + `HOMEWORK_CLASS_B2_HARD_TTL_DAYS = 90`), EXIF/IPTC/XMP strip, magic-byte MIME allowlist, Classroom-only flattened static PDFs (`<= 15 MB`, **BOTH `lopdf` + `qpdf` strictly inside jailed `--network=none` `services/pdf-sanitizer-worker`**; zero in-process PDF parsing in `relay-server`), per-role & canonical `HOMEWORK_*` quotas, Orphan GC (`24h`+`7d`), offline blob integrity cache. | `MediaBlobPort` *(+ `CoreProtocolEngine` + `services/pdf-sanitizer-worker`)* | `INT-03`, `INT-06`, `FE-02` | **Tier 1** *(EXIF/MIME/Jailed PDF/E2EE/SSRF/ACL)* / **Tier 2** *(Offline Cache/GC)* |
| **`BC-06`** | **Federated Classroom LMS** | Multi-community `NIP-23`/`NIP-51` pull-mirroring from Board-allowlisted Canonical Educators, Decision A4 `"Upstream lesson updated"` provenance diff, offline audio/PDF download state, encrypted `NIP-78`/`44` progress, deterministic offline `quiz_schema_v1`, per-Classroom `NIP-29` Q&A ACLs, week-by-week `ClockPort` drip pacing (`SEC-EXP-02` / `SEC-P3-05` non-cryptographic boundary; `last_verified_relay_time_unix` strictly drip-only), private Homework E2EE multi-educator fan-out (`OQ-EXP-03` `NIP-17`/`59` + Class B-2 `delete_token_hash`) & Educator Review Queue, `NIP-58` completion certificates. | `ClassroomSyncPort` *(+ `CoreProtocolEngine`)* | `INT-05`, `FE-02` | **Tier 1** *(Allowlist/Homework E2EE/Quiz HTML Gate)* / **Tier 2** *(Mirror/Queue/Progress Sync)* |
| **`BC-07`** | **Moderation, Confidential Reporting & Safety** | Zero-Shared-Key Multi-Steward Fan-Out `NIP-56` (`kind:1984`) inside double-ephemeral `NIP-17`/`NIP-59` wraps (`SEC-P2-001`/`SEC-P2-002`), volatile `<= 24h` blind per-reporter HMAC rate bucket (`OQ-007`), Steward Desk `P0_URGENT` triage & bulk-action guard (`>= 10 / 10m`), `INT-06` async ClamAV (`1.0–1.4 GB` RAM; `>= 4 GB` BYOR opt-in, Managed mandatory) + local PDQ CSAM scanning + fail-safe `FF_INT06_STRICT_QUARANTINE`, `BUD-09` `< 15m` hide / `< 24h` purge, `SHA-256` deny-list, Immutable Backup Tombstone Ledger, `SHA-256` hash-chained audit log, Appeals. | `ModerationSafetyPort` *(+ `MediaBlobPort` scan hook)* | `INT-06` | **Tier 1 (Immutable)** |
| **`BC-08`** | **Blind Notifications & R3.3 Redacted Telemetry** | Per-community zero-content blind push wakeup listener (exact 3-field `INT-02` allowlist `{"type":"wake","wake_id","issued_at_bucket"}`, UnifiedPush/`ntfy` guarded by **Tier-1 outbound SSRF filter** in `crates/adapter-push-allowlist` + dual-flavor FCM/APNs), `30d` token TTL, `60s` burst coalescing, `0` IP logs; two-stage 16-class Pillar R3.3 PII/secret redaction pipeline (`TelemetryAndRedactionPort`) -> Managed default `VictoriaLogs` (OTLP-swappable to `Loki`) + BYOR zero-tax `stdout`/`journald <= 100 MB` & runtime `TELEMETRY_REDACTION_HALT` circuit breaker. | `PushNotificationPort`, `TelemetryAndRedactionPort` | `INT-02`, `INT-07` | **Tier 1** *(Blind Allowlist, UnifiedPush SSRF Guard & R3.3 Redaction Gate)* / **Tier 2** *(Coalesce/Batch Sink)* |
| **`BC-09`** | **Assistant & Community Tools *(Reserved Release 1.1 — Disabled in MVP 1.0)*** | Strictly opt-in Community AI Assistant (`AiAssistantPort`) reading ONLY allowlisted sanitized Class A curriculum/public directory/sanitized events + redacted user prompt (`0` cohort-private or `kind:31925` RSVP egress to external adapters, non-clickable plain-text output per `SEC-EXP-03`); Board-signed `https://`-only Sandboxed Tools Hub (`crates/tools-sandbox` + `lib/features/workshop`, `no-referrer`, zero user GPS, zero `NIP-07`/keystore/wallet bridge per `SEC-EXP-05`). | `AiAssistantPort` *(12th Domain Port, R1.1 Reserved)* + Tier-1 AI Privacy Firewall & `tools-sandbox` | `FE-05` | **Tier 1** *(AI Privacy Firewall & `tools-sandbox` Guard)* / **Tier 2** *(R1.1 Provider Adapter & Workshop UI)* |

---

## 2. Acyclic Layered Dependency DAG (Shared Rust Core + Dart UI)

Our Phase 3 architecture enforces a **strictly acyclic directed graph (DAG)** verified at compile time by Cargo workspace manifests (Rust) and static lint rules (Dart). **Zero** cyclic imports and **zero** upward dependencies are permitted.

```mermaid
flowchart TD
    subgraph UI["Tier 3: Flutter Presentation & L10n (apps/client_flutter/lib/presentation/**, l10n/**)"]
        Screens["6-Tab Mobile Dock / Desktop Sidebar & Multi-Pane Workspaces (6-State + Connectivity + Urdu RTL)"]
    end

    subgraph AppLayer["Tier 2: Flutter Application & R1.1 Workshop Controllers (lib/application/**, lib/features/workshop/**)"]
        Controllers["ViewModels / Outbox Draft Queues / Filter-Chip & Unified Search State"]
        WorkshopUI["Reserved R1.1 Workshop UI & Plain-Text AI View (lib/features/workshop/** — DAG-02 ZERO Tier-1 Custody/Wallet/DM Imports)"]
    end

    subgraph FFI["Tier 1/2 Boundary: Replaceable Dart Facade + Single Rust FFI Bridge (crates/app-runtime + flutter_rust_bridge)"]
        Facade["AppRuntimeFacade + Typed Command/Query Facade + Session-Scoped Web RAM Boundary (0 IndexedDB Seeds)"]
    end

    subgraph ServerBins["Server Binaries (services/** — Share CoreProtocolEngine Directly!)"]
        RelayBin["community-relay (Axum + Embedded Blossom + SQLite/Postgres — ZERO in-process PDF parsing)"]
        PdfWorker["Tier 1 Jailed Worker: services/pdf-sanitizer-worker (--network=none, uid=65534, seccomp-bpf, lopdf+qpdf)"]
        SupportBins["push-bridge | scan-worker (ClamAV/PDQ) | rate-aggregator"]
    end

    subgraph Adapters["Infrastructure Adapters (crates/adapter-*)"]
        T1Adapt["Tier 1 Adapters: core-custody | adapter-wallet-spark | adapter-merchant-delegation | adapter-admission | adapter-moderation | adapter-relay-policy | adapter-blossom-security | adapter-push-allowlist (incl. UnifiedPush SSRF) | adapter-ai-firewall"]
        ToolsGuard["Tier 1 Isolated Guard: crates/tools-sandbox (R1.1 — DAG-02 ZERO Custody/Wallet/DM/Homework Deps)"]
        T2Adapt["Tier 2 Adapters: adapter-relay-sync | adapter-blossom-cache | adapter-classroom-sync | adapter-directory-cache | adapter-exchange-rates | adapter-push-coalesce | adapter-local-index | adapter-ai-assistant (R1.1)"]
    end

    subgraph PureCore["Tier 1: Zero-I/O CoreProtocolEngine (crates/core-protocol-engine + core-redaction)"]
        CoreEngine["Pure Functions: NIP-42/70/29(h+d)/99/52/23 Policy | NIP-04 Ban | Anti-Swap Cross-Check | Quiz & Drip Eval | SatsFiatCalculator | Audit-Chain Verify | 16-Class R3.3 Redactor | AI Privacy Firewall"]
    end

    subgraph Foundation["Tier 1 Foundation (crates/core-types + crates/core-ports)"]
        Ports["12 Domain Port Traits + 4 Cross-Cutting Determinism Port Traits (ClockPort, EntropyPort, LocalPersistencePort, TelemetryAndRedactionPort) + Typed ErrorCode Enum"]
    end

    Screens --> Controllers
    WorkshopUI --> Controllers
    Controllers --> Facade
    Facade --> T1Adapt
    Facade --> ToolsGuard
    Facade --> T2Adapt
    RelayBin --> PdfWorker
    RelayBin --> T1Adapt
    RelayBin --> T2Adapt
    PdfWorker --> Foundation
    SupportBins --> T1Adapt
    SupportBins --> T2Adapt
    T1Adapt --> PureCore
    ToolsGuard --> Foundation
    T2Adapt --> PureCore
    PureCore --> Foundation
    T1Adapt --> Foundation
    T2Adapt --> Foundation
```

### 2.1 Compile-Time Forbidden Dependency Invariants (CI Enforced in Phase 4+)

| Rule ID | Forbidden Dependency Edge | Enforcement Mechanism | Security / R3 Rationale |
|---|---|---|---|
| **`DAG-01`** | `crates/core-protocol-engine` -> *any* network (`reqwest`, `tokio::net`, `axum`), filesystem (`std::fs`), OS clock (`SystemTime::now()`), or unseeded RNG (`rand::thread_rng`) | `Cargo.toml` allowlist + `cargo-deny` + Clippy `disallowed_methods` | Guarantees `100%` zero-I/O pure determinism across Client, Relay, and R3 `VirtualClock` harnesses (`R3.2`). |
| **`DAG-02`** | `crates/adapter-ai-assistant` or `crates/tools-sandbox` or `lib/features/workshop/**` -> `crates/core-custody`, `crates/adapter-wallet-spark`, `crates/adapter-merchant-delegation`, `crates/adapter-moderation`, or DM/Homework storage traits | Separate Cargo crates with `cargo-tree` negative assertion in CI + Dart `import_lint` | Physically impossible at compile time for Release 1.1 AI or Workshop tools to read seeds, `nsec`, transactions, DMs, or Homework (`FE-05` / `NEG-14`). |
| **`DAG-03`** | `apps/client_flutter/lib/presentation/**` -> `crates/app-runtime` raw FFI crypto/keystore/storage bindings directly | Dart analyzer custom lint / package boundary check | Forces all UI interactions through typed Application Controllers & Tier-1 security guards (Decision A2 backup gate, Spend PIN, anti-swap). |
| **`DAG-04`** | `apps/client_flutter` Web build (`kIsWeb`) -> `IndexedDB` / `localStorage` persistence for wallet seeds, `nsec`, `NIP-47` secrets, or private DM/cohort/homework caches | Conditional Dart compilation (`dart.library.js_interop`) + `NEG-09`/`SEC-EXP-04` Web spy test | Enforces zero browser seed custody (`OQ-008`) and volatile RAM-only sensitive Web caches (`SEC-EXP-04`). |
| **`DAG-05`** | Any crate -> `crates/core-redaction` bypass (raw `println!`, `eprintln!`, `dbg!`, unredacted `tracing` of raw Nostr JSON/HTTP headers) | Clippy `print_stdout`/`print_stderr` deny + R3.3 redaction fuzz CI gate | Prevents accidental R3.3 secret/PII leakage into logs or R3 triage packets. |

---

## 3. Phase 4 Concrete Repository Blueprint *(Docs-Only Specification — Zero Code Created in Phase 3)*

> **Phase 3 Docs-Only Guardrail:** The tree below defines the planned Phase 4 Walking Skeleton layout so Blast-Radius Tiers 1–3 and `.agents/hooks.json` path globs are exact and unambiguous **before** a single line of code is written. **None of these code directories or manifest files exist yet in Phase 3.**

```text
Project_Communty_App/
├── AGENTS.md, GEMINI.md                    # [Tier 1] Root Antigravity governance
├── Cargo.toml, Cargo.lock, deny.toml       # [Tier 1] Workspace manifests, pinned lockfile & cargo-deny policy
├── justfile                                # [Tier 1] Portable CI & verification command entrypoint
├── .agents/
│   ├── rules/**                            # [Tier 1] Immutable governance & security rules
│   ├── agents/**                           # [Tier 1] Least-privilege role definitions
│   ├── skills/**                           # [Tier 1] Canonical SOP slash skills (protected!)
│   └── hooks.json                          # [Tier 1 — Created Phase 4+] PreToolUse/Stop guards (default-deny -> Tier 1)
├── .ci/                                    # [Tier 1] Portable OCI security, lint & test gates
│   ├── security/                           # [Tier 1] SAST, secret scan, cargo-deny, DAG lint, feature-flag check
│   └── reproducible-apk/                   # [Tier 1] Hermetic --network=none reproducible FOSS APK builder
├── crates/                                 # Shared Rust Cargo Workspace (Client + Relay + Services; **/Cargo.toml = Tier 1)
│   ├── core-types/                         # [Tier 1] Canonical constants (§0.3 & HOMEWORK_*), ErrorCode enum, schemas
│   ├── core-ports/                         # [Tier 1] 12 Domain Ports + 4 Determinism Ports (traits only)
│   ├── core-protocol-engine/               # [Tier 1] Zero-I/O pure protocol, ACL, firewall, quiz, calc, drip-only clock
│   ├── core-redaction/                     # [Tier 1] 16-class Pillar R3.3 scrubber & Halt-on-Leak breaker
│   ├── core-custody/                       # [Tier 1] Separated key derivation, BIP-39, NIP-49, NIP-46/55, zeroize
│   ├── adapter-wallet-spark/               # [Tier 1] breez-sdk-spark behind WalletPaymentPort + L1 + NWC (Bitcoin-only)
│   ├── adapter-merchant-delegation/        # [Tier 1] Decision A1 shop_manager & cashier_pos delegation
│   ├── adapter-admission/                  # [Tier 1] NIP-43 QR invites, WoT vouching, Lobby, Zero-GPS
│   ├── adapter-moderation/                 # [Tier 1] Multi-Steward fan-out, double-ephemeral NIP-59, audit chain
│   ├── adapter-relay-policy/               # [Tier 1] NIP-42 ±300s, NIP-29 h+d-tag ACL, NIP-70, NIP-99/52/23 gates
│   ├── adapter-blossom-security/           # [Tier 1] EXIF strip, MIME pre-check, Class B-1/B-2 E2EE, delete_token_hash, SSRF, PDF worker RPC (ZERO in-process PDF parse)
│   ├── adapter-push-allowlist/             # [Tier 1] Exact 3-field INT-02 blind wakeup allowlist & UnifiedPush outbound SSRF guard
│   ├── adapter-ai-firewall/                # [Tier 1] R1.1 AI Privacy Firewall & pre-egress scrubber bridge
│   ├── tools-sandbox/                      # [Tier 1 — R1.1 Reserved] Board-signed https-only URL & zero-bridge sandbox guard (DAG-02 isolated)
│   ├── adapter-relay-sync/                 # [Tier 2] Dual-scope WS pools, subscribe-before-backfill, reconnect
│   ├── adapter-blossom-cache/              # [Tier 2] Offline blob cache, HTTP Range resume, Orphan & 90d Hard-TTL GC
│   ├── adapter-classroom-sync/             # [Tier 2] Federated pull-mirroring, Educator Review Queue sync
│   ├── adapter-directory-cache/            # [Tier 2] NIP-11 / Directory ETag fetch & offline snapshot
│   ├── adapter-exchange-rates/             # [Tier 2] Multi-source median rate cache & CB failover
│   ├── adapter-push-coalesce/              # [Tier 2] 30d token TTL store & 60s burst coalescing
│   ├── adapter-local-index/                # [Tier 2] Deterministic client-side SQLite search & WalletContacts
│   ├── adapter-ai-assistant/               # [Tier 2 — R1.1 Reserved] Opt-in provider adapter (DAG-02: zero Tier-1 custody/wallet/DM deps)
│   ├── test-doubles/                       # [Tier 2] VirtualClock, SeededRng, InMemoryFakeRelay, DeterministicMockWalletRail, MockPushBridgeAdapter, MockMediaScanAdapter (9/9 mocks)
│   └── app-runtime/                        # Single flutter_rust_bridge v2 / C-ABI FFI facade (Mobile/Desktop/Web)
│       ├── src/lib.rs                      # [Tier 1] FFI entrypoint & exported security boundary
│       ├── src/ffi_cabi.rs                 # [Tier 1] Localized C-ABI FFI marshal (sole `unsafe` module in workspace)
│       ├── src/security/                   # [Tier 1] Session RAM zeroization, PIN/Backup gate bridge
│       └── src/queries/                    # [Tier 2] Read-only projection/query DTO handlers
├── migrations/                             # [Tier 1] Expand-and-contract reversible SQLite & PostgreSQL migrations
│   ├── client_sqlite/                      # [Tier 1] Local device persistence schema migrations
│   ├── relay_sqlite/                       # [Tier 1] BYOR single-node SQLite WAL migrations (+ .sqlx/ offline cache)
│   └── relay_postgres/                     # [Tier 1] Managed multi-tenant PostgreSQL migrations (+ .sqlx/ offline cache)
├── services/                               # Lightweight Self-Hostable Rust Server Binaries
│   ├── relay-server/                       # Axum Community Relay + Embedded Blossom (BYOR & Managed parity; ZERO lopdf/in-process PDF parse)
│   │   ├── src/db.rs                       # [Tier 1] Dual SQLite/PostgreSQL pool, dialect rewriter & fail-closed DB URL/TLS gate
│   │   ├── src/startup_preflight.rs        # [Tier 1] 7-point fail-closed boot gate
│   │   ├── src/tombstone_ledger.rs         # [Tier 1] Immutable Backup Purge Tombstone Ledger
│   │   ├── src/sovereign_export.rs         # [Tier 1] 1-click signed Sovereign Exit Export & import verifier
│   │   ├── src/live_revocation.rs          # [Tier 1] Active WS subscription CLOSED teardown on role revoke
│   │   └── src/ws_transport/               # [Tier 2] Axum WS loop, CGNAT-safe rate-limiter, sqlx eventstore
│   ├── pdf-sanitizer-worker/               # [Tier 1] Jailed --network=none (uid=65534, readOnlyRootFilesystem, cap_drop: ALL, seccomp-bpf) lopdf+qpdf worker (<=200p, FlateDecode guard, 256 MB, 30 s, 1-job BYOR semaphore)
│   ├── push-bridge/                        # [Tier 2] Zero-content nostr-listener -> UnifiedPush / FCM / APNs (enforces Tier-1 adapter-push-allowlist)
│   ├── scan-worker/                        # [Tier 1/2] Async INT-06 worker -> local ClamAV (1.0–1.4 GB RAM) + Meta PDQ HMA
│   └── rate-aggregator/                    # [Tier 2] MIT Rust BTC/fiat median aggregator (external Yadio.io + CoinGecko APIs)
├── apps/
│   └── client_flutter/                     # Single Flutter UI Shell (**/pubspec.yaml & pubspec.lock = Tier 1)
│       ├── android/**/security/            # [Tier 1] Keystore/StrongBox, FLAG_SECURE, Biometric, FOSS flavor config
│       ├── ios/**/Security/                # [Tier 1] Secure Enclave/Keychain, Biometric, screenshot shield
│       ├── linux/**/security/              # [Tier 1] Linux libsecret / OS Keychain security glue
│       ├── macos/**/security/              # [Tier 1] macOS Keychain security glue (lowercase path)
│       ├── macos/**/Security/              # [Tier 1] macOS Keychain / Entitlements security glue (Apple casing)
│       ├── windows/**/security/            # [Tier 1] Windows Credential Manager security glue
│       ├── web/                            # [Tier 1] Web Companion shell: SRI hashes + strict CSP (default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; 0 unsafe-eval/unsafe-inline)
│       ├── lib/core/security/              # [Tier 1] Backup Gate guard, Spend PIN lock, Web companion guard
│       ├── lib/application/                # [Tier 2] Replaceable AppRuntimeFacade, Riverpod/ChangeNotifier controllers, outbox, search state
│       ├── lib/features/workshop/          # [Tier 2 — R1.1 Reserved] Workshop Tools Hub & non-clickable plain-text AI UI (DAG-02 isolated)
│       ├── lib/presentation/               # [Tier 3] 6-tab Pubky dock, Desktop multi-pane, 6-state & WCAG AA themes
│       └── l10n/                           # [Tier 3] en / fr / sw / ur (Urdu RTL) ARB translation catalogs (+ bundled Nastaliq/Naskh & Latin test fonts)
├── infra/                                  # Portable OCI Compose, Start9/Umbrel, OTel + VictoriaLogs (OTLP-swappable to Loki) & BYOR stdout/journald <= 100 MB
│   ├── caddy/                              # [Tier 1] ACME TLS, Web Companion strict CSP/SRI & isolated media-origin headers
│   ├── pdf-sandbox/                        # [Tier 1] Jailed pdf-sanitizer-worker container & cgroup confinement manifests
│   ├── seccomp/                            # [Tier 1] seccomp-bpf syscall allowlists for pdf-sanitizer-worker & hardened workers
│   └── compose/                            # [Tier 2] Non-secret BYOR / Managed OCI Compose, Start9/Umbrel, VictoriaLogs/Prometheus wiring
├── tests/
│   ├── neg_suites/                         # [Tier 1] Canonical NEG-01..NEG-14 deterministic security test suites
│   └── fixtures/                           # [Tier 3] Seeded synthetic test fixtures (0 real PII)
└── docs/                                   # Specs, ADRs, Threat Model, QA Strategy, Ops Runbooks, Reviews
```

---

## 4. Canonical Blast-Radius Tier 1 / Tier 2 / Tier 3 Ownership Map (Pillars R3.4 & R3.7)

This table serves as the **authoritative source of truth** for Phase 4+ `.agents/hooks.json` `PreToolUse` path enforcement and `bugfix-triage` eligibility routing (`/bugfix-triage-prep`):

| Tier | Exact Protected Path Globs (Phase 4+ Enforcement) | Automated Agent Action | Diff Cap | Mandatory Approval Gate |
|---|---|---|---|---|
| **Tier 1: Critical / Immutable (`HITL_REQUIRED` Always — Default-Deny Fallback)** | • **Antigravity Governance, CI Gates & Manifests/Lockfiles:** `AGENTS.md`, `GEMINI.md`, `.agents/rules/**`, `.agents/agents/**`, **`.agents/skills/**`**, `.agents/hooks.json`, **`.agents/hooks/**`**, `.ci/**`, `.github/workflows/**`, **`**/Cargo.toml`**, **`Cargo.lock`**, **`deny.toml`**, **`clippy.toml`**, **`**/clippy.toml`**, **`**/pubspec.yaml`**, **`**/pubspec.lock`**, **`justfile`**<br>• **Pure Protocol, Custody & Redaction Crates:** `crates/core-types/**`, `crates/core-ports/**`, `crates/core-protocol-engine/**`, `crates/core-redaction/**`, `crates/core-custody/**`<br>• **Security, Financial, Policy, Sandbox & FFI Entrypoints:** `crates/adapter-wallet-spark/**`, `crates/adapter-merchant-delegation/**`, `crates/adapter-admission/**`, `crates/adapter-moderation/**`, `crates/adapter-relay-policy/**`, `crates/adapter-blossom-security/**`, `crates/adapter-push-allowlist/**` *(incl. UnifiedPush outbound SSRF guard)*, `crates/adapter-ai-firewall/**`, **`crates/tools-sandbox/**`** *(R1.1)*, **`crates/app-runtime/src/lib.rs`**, **`crates/app-runtime/src/ffi_cabi.rs`**, `crates/app-runtime/src/security/**`<br>• **Schema Migrations, Jailed PDF Worker & Fail-Closed Server Core:** `migrations/**`, **`services/pdf-sanitizer-worker/**`**, **`services/relay-server/src/db.rs`**, `services/relay-server/src/startup_preflight.rs`, `services/relay-server/src/tombstone_ledger.rs`, `services/relay-server/src/sovereign_export.rs`, `services/relay-server/src/live_revocation.rs`, `services/scan-worker/src/quarantine_gate.rs`<br>• **Native Keystore, Desktop Security, Web CSP/SRI Shell, `FLAG_SECURE` & Tier-1 Negative Tests:** `apps/client_flutter/android/**/security/**`, `apps/client_flutter/ios/**/Security/**`, **`apps/client_flutter/{linux,macos,windows}/**/security/**`**, **`apps/client_flutter/macos/**/Security/**`**, **`apps/client_flutter/web/**`**, `apps/client_flutter/lib/core/security/**`, `tests/neg_suites/**`<br>• **Security Infrastructure & Sandbox Confinement:** **`infra/{caddy,pdf-sandbox,seccomp}/**`**<br>• **Accepted Security/Architecture Records:** `docs/security/**`, `docs/adr/ADR-*.md` *(once `Accepted`)*<br>• **Default-Deny Catch-All:** **Any unmapped path not explicitly listed in Tier 2 or Tier 3 below** | **`DENY` for autonomous bug-fix agents** (`PreToolUse` hard block; read-only inspection allowed for diagnosis only) | `0` autonomous LOC | **Human-only** authorship (or explicitly Human-directed `implementer` run) + `security-auditor` + `qa-strategist` + `code-reviewer` + **Human** merge |
| **Tier 2: Core Domain & Infrastructure Adapters** | • `crates/adapter-relay-sync/**`, `crates/adapter-blossom-cache/**`, `crates/adapter-classroom-sync/**`, `crates/adapter-directory-cache/**`, `crates/adapter-exchange-rates/**`, `crates/adapter-push-coalesce/**`, `crates/adapter-local-index/**`, `crates/adapter-ai-assistant/**` *(R1.1)*, `crates/test-doubles/**`, `crates/app-runtime/src/queries/**`<br>• `services/relay-server/src/ws_transport/**`, `services/push-bridge/**`, `services/scan-worker/src/queue/**`, `services/rate-aggregator/**`<br>• `apps/client_flutter/lib/application/**`, **`apps/client_flutter/lib/features/workshop/**`** *(R1.1 Reserved — `DAG-02` isolated)*<br>• **`infra/compose/**`** *(narrow non-secret BYOR/Managed OCI Compose wiring ONLY — all other `infra/**` paths including `infra/{caddy,pdf-sandbox,seccomp}/**` and any new `infra/<other>/**` directory default-deny to Tier 1 per `sec-phase3-gate.md §(d).1`)* | Scoped bug-fix proposal in isolated `git` worktree (`workspace: "branch"`) only after verified failing reproduction test (`R3.2`) | Max **`8` files / `300` LOC** per PR *(exceeding escalates to `architect` + Human)* | Full CI green + `qa-strategist` + `code-reviewer` + `security-auditor` + **Human** merge approval |
| **Tier 3: Isolated Leaf, UI Presentation, L10n & Docs** | • `apps/client_flutter/lib/presentation/**` *(6-state widgets, curated WCAG AA themes, formatting utilities — zero direct keystore/FFI)*<br>• `apps/client_flutter/l10n/**` *(`en`/`fr`/`sw`/`ur` localization strings)*<br>• `tests/fixtures/**` *(synthetic non-PII fixtures)*<br>• Non-security `docs/design/**`, `docs/qa/**` *(non-gate)*, `docs/ops/**` *(non-secret)* | Eligible for bounded automated fix PRs in Phase 5+ after R3 readiness checklist passes (`workspace: "branch"`) | Max **`5` files / `150` LOC** per PR *(retry budget max `2–3` attempts)* | Full CI green + failing-then-passing test (3x zero-flake) + `qa-strategist` (`PASS`) + `code-reviewer` (`PASS`) + policy review |

> **Default-Deny Path Classification Rule (`QA-P3-03`):** `.agents/hooks.json` and `bugfix-triage` MUST evaluate Tier globs **fail-closed**: **any unmapped or newly created path defaults automatically to Tier 1 (`HITL_REQUIRED` — `DENY` for autonomous bug-fix agents)** until explicitly assigned to Tier 2 or Tier 3 via a Human-approved update to this map.

---

## 5. Planned Phase 4 Single-Command Deterministic Verification Contract (R3.2 / R3.5 Preview)

Once Phase 3 ADRs are `Accepted` and Phase 4 stands up the Walking Skeleton, every local agent sandbox and CI pipeline will expose clean, hermetic, **zero-network** verification commands:

| Verification Target | Planned Single Command (Phase 4+) | Expected Runtime Budget | What It Verifies Offline / Staged |
|---|---|---|---|
| **Stage 3 — Rust Protocol, `NEG-01`–`NEG-14` & `sqlx` Offline** | `SQLX_OFFLINE=true cargo test --workspace --offline` | `<= 15 s` (targeted module `<= 2 s`) | 100% pure `CoreProtocolEngine`, real Relay Policy Engine over `InMemoryEventStore` + `sqlite::memory:`, `VirtualClock`, `SeededDeterministicRng`, `DeterministicMockWalletRail`, `MockPushBridgeAdapter` (3-field allowlist + UnifiedPush SSRF), `MockMediaScanAdapter` + pure `lopdf` (`NEG-04B` Stage 3), `NEG-13` synchronous `CLOSED`-before-`EVENT` proof (`0` sleeps), 16-class R3.3 redaction fuzz suite. |
| **Stage 3 — Flutter Widget, 6-State, Urdu RTL & FFI Parity** | `flutter test --no-pub --concurrency=4` *(pre-baked `PUB_CACHE`)* | `<= 20 s` (targeted screen `<= 3 s`) | Replaceable `AppRuntimeFacade` headless 6-state UI flows (+ dedicated host-dylib FFI parity test), Pubky dock `>= 44px` hit targets, WCAG AA contrast tokens, **bundled Urdu Nastaliq/Naskh + Latin test fonts (no `Ahem`)** + LTR isolation islands, `OQ-EXP-04` 6-state Web onboarding matrix & `DAG-04` Dart VM boundary assertions. |
| **Stage 3b / 6 — Web Companion Real-Browser `IndexedDB` Spy** | `flutter test --no-pub --platform chrome` *(offline headless Chromium)* | `<= 30 s` | Real browser-engine proof that `kIsWeb` writes **`0 bytes`** to `IndexedDB`/`localStorage`/Cache API for seeds, `nsec`, `NIP-47`, DMs, `#program-mothers`, `#board-private`, and Homework, wipes RAM on lock/unload, and obeys strict CSP + SRI (`SEC-P3-04`). |
| **Static Type, Lint, Feature-Flag & Acyclic DAG Gate** | `cargo clippy --workspace --all-targets -- -D warnings && cargo deny check && dart analyze --fatal-infos` | `<= 30 s` | Strict static typing, forbidden-import DAG rules (`DAG-01`–`DAG-05`), `breez-sdk-spark` Bitcoin-only Cargo feature-flag assertion (`SEC-P3-05`), `0` `lopdf` dep in `services/relay-server` (`SEC-P3-03`), license allowlist, zero `println!` bypasses. |
| **Stage 6 — Dual Persistence Parity, Jailed PDF & `clamd` / Load** | `just test-storage-parity` | `<= 45 s` | Runs identical `NEG-01`–`NEG-14` & Sovereign Export round-trip suites against loopback ephemeral **PostgreSQL 16+** and **SQLite WAL**; verifies jailed `--network=none` `services/pdf-sanitizer-worker` (`lopdf`+`qpdf`) + live `clamd` EICAR (`NEG-04B` Stage 6); benchmarks `NEG-13` live revocation (`p99 < 100 ms` @ `500` WS). |
| **Flakiness & Secret Gate (`R3.5`)** | `just verify-r3-gate` | `<= 90 s` | 3x repeated regression execution (`0` flakes), `gitleaks` secret scan (`0` `config.apiKey` or release signing keys in Git/CI), `cargo-audit` CVE check, and two-stage R3.3 telemetry redaction fuzz assertions. |

---

## 6. Independent Phase 3 Verification Sign-Off (`author != verifier`)

- **`architect` Author Status:** **`READY_FOR_GATE_REVIEW`** *(Bounded Contexts `BC-01`–`BC-09`, acyclic DAG `DAG-01`–`DAG-05`, Phase 4 folder blueprint, and exact Blast-Radius Tiers 1–3 [including `.agents/skills/**` in Tier 1] documented strictly docs-only.)*
- **`security-auditor` Tier-1 Boundary & DAG Audit:** `PENDING`
- **`qa-strategist` R3.2/R3.4 Determinism & Tier-Map Audit:** `PENDING`
- **`deploy-ops` Repo Layout & Migration-Tier Audit:** `PENDING`
- **`code-reviewer` Docs-Only & Consistency Audit:** `PENDING`
